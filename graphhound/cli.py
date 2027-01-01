"""graphhound command line interface."""

import argparse
import json
import math
import sys

from . import __version__
from .generate import generate
from .graph import DiGraph, choke_points, exposure, path_cost, path_nodes
from .model import ModelError, load_environment

EPILOG = """examples:
  graphhound analyze examples/corp.json
  graphhound paths examples/corp.json --from alice --to "Domain Admins"
  graphhound paths examples/corp.json --from alice --to "Domain Admins" --all
  graphhound paths examples/corp.json --from alice --to "Domain Admins" --max-cost 10
  graphhound choke examples/corp.json --top 5
  graphhound whatif examples/corp.json --remove-edge "Helpdesk->IT Support"
  graphhound whatif examples/corp.json --remove-node SRV-FILE01
  graphhound gen --seed 7 --out mylab.json

Defensive use only: analyze environments you own or are authorized
to assess. The model is only as good as the data you feed it.
"""


def _fmt_path(path, source):
    if path is None:
        return "(unreachable)"
    if not path:
        return "%s (already there)" % source
    parts = [path[0].source]
    for edge in path:
        parts.append("-[%s]-> %s" % (edge.type, edge.target))
    return " ".join(parts)


def _path_dict(path, source):
    if path is None:
        return None
    return {
        "nodes": path_nodes(path, source),
        "edges": [e.to_dict() for e in path],
        "hops": len(path),
        "cost": round(path_cost(path), 3),
    }


def _positive_cost(text):
    """argparse type for --max-cost: a positive, finite number."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "--max-cost must be a positive number, got %r" % text)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(
            "--max-cost must be a positive number, got %r" % text)
    return value


def _within_max_cost(path, max_cost):
    """True if path passes the --max-cost filter (boundary inclusive)."""
    if max_cost is None:
        return True
    return path_cost(path) <= max_cost + 1e-9


def _summary(env, sources, targets):
    exp = exposure(env, sources, targets)
    rows = []
    reachable = 0
    for source in sources:
        for target in targets:
            path = exp[source][target]
            if path is not None:
                reachable += 1
            rows.append({"source": source, "target": target,
                         "path": _path_dict(path, source)})
    return rows, reachable


def cmd_analyze(env, args):
    sources = ([env.resolve(s) for s in args.from_] if args.from_
               else env.sources())
    targets = ([env.resolve(t) for t in args.to] if args.to
               else env.targets())
    if not targets:
        raise ModelError("no targets: mark nodes high_value or pass --to")
    rows, reachable = _summary(env, sources, targets)
    choke = choke_points(env, sources, targets, top=args.top)
    data = {
        "environment": env.name,
        "nodes": len(env.nodes), "edges": len(env.edges),
        "sources": sources, "targets": targets,
        "reachable_pairs": reachable,
        "total_pairs": len(sources) * len(targets),
        "paths": rows,
        "choke_nodes": choke["nodes"],
        "choke_edges": choke["edges"],
    }
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print("environment : %s" % env.name)
    print("graph       : %d nodes, %d edges" % (len(env.nodes), len(env.edges)))
    print("sources     : %d (%s)" % (len(sources),
          "owned" if any(env.nodes[s].owned for s in sources) else "all users"))
    print("targets     : %s" % ", ".join(targets))
    print("exposure    : %d/%d source-target pairs reachable"
          % (reachable, len(sources) * len(targets)))
    print()
    print("shortest attack paths (weighted by abuse cost):")
    unreachable = 0
    for row in rows:
        if row["path"] is None:
            unreachable += 1
            continue
        exp = exposure(env, [row["source"]], [row["target"]])
        path = exp[row["source"]][row["target"]]
        label = "%s -> %s" % (row["source"], row["target"])
        print("  %-40s %d hops, cost %.1f" % (label, len(path),
                                              path_cost(path)))
        print("      %s" % _fmt_path(path, row["source"]))
    if unreachable:
        print("  (%d pair(s) unreachable)" % unreachable)
    print()
    _print_choke(choke)
    return 0


def _print_choke(choke):
    print("choke points (exact removal impact, %d/%d pairs reachable):"
          % (choke["reachable_pairs"], choke["total_pairs"]))
    print("  nodes:")
    for row in choke["nodes"]:
        print("    %-28s %-9s breaks %d pair(s), cost +%s, betweenness %.4f"
              % (row["node"], row["type"], row["pairs_broken"],
                 row["cost_increase"], row["betweenness"]))
    print("  edges:")
    for row in choke["edges"]:
        print("    %s -[%s]-> %s   breaks %d pair(s), cost +%s"
              % (row["source"], row["type"], row["target"],
                 row["pairs_broken"], row["cost_increase"]))


def cmd_paths(env, args):
    source = env.resolve(args.from_)
    target = env.resolve(args.to)
    graph = DiGraph(env)
    if args.all:
        paths, truncated = graph.all_paths(source, target,
                                           max_depth=args.max_depth,
                                           limit=args.limit)
        paths = [p for p in paths if _within_max_cost(p, args.max_cost)]
        data = {"source": source, "target": target,
                "paths": [_path_dict(p, source) for p in paths],
                "truncated": truncated,
                "max_depth": args.max_depth, "limit": args.limit,
                "max_cost": args.max_cost}
        if args.json:
            print(json.dumps(data, indent=2))
            return 0 if paths else 1
        if not paths:
            if args.max_cost is not None:
                print("no path from %s to %s with cost <= %g "
                      "within depth %d"
                      % (source, target, args.max_cost, args.max_depth))
            else:
                print("no path from %s to %s within depth %d"
                      % (source, target, args.max_depth))
            return 1
        print("%d path(s) from %s to %s%s%s:"
              % (len(paths), source, target,
                 " with cost <= %g" % args.max_cost
                 if args.max_cost is not None else "",
                 " (truncated)" if truncated else ""))
        for i, path in enumerate(paths, 1):
            print("  %2d. [%d hops, cost %.1f] %s"
                  % (i, len(path), path_cost(path), _fmt_path(path, source)))
        return 0
    path = graph.shortest_path(source, target, weighted=not args.hops)
    if path is not None and not _within_max_cost(path, args.max_cost):
        path = None
    data = {"source": source, "target": target,
            "weighted": not args.hops, "max_cost": args.max_cost,
            "path": _path_dict(path, source)}
    if args.json:
        print(json.dumps(data, indent=2))
        return 0 if path is not None else 1
    if path is None:
        if args.max_cost is not None:
            print("no path from %s to %s with cost <= %g"
                  % (source, target, args.max_cost))
        else:
            print("no path from %s to %s" % (source, target))
        return 1
    print("%s" % _fmt_path(path, source))
    print("%d hops, weighted cost %.1f" % (len(path), path_cost(path)))
    return 0


def cmd_choke(env, args):
    sources = ([env.resolve(s) for s in args.from_] if args.from_
               else env.sources())
    targets = ([env.resolve(t) for t in args.to] if args.to
               else env.targets())
    if not targets:
        raise ModelError("no targets: mark nodes high_value or pass --to")
    choke = choke_points(env, sources, targets, top=args.top)
    if args.json:
        print(json.dumps(choke, indent=2))
        return 0
    _print_choke(choke)
    return 0


def cmd_whatif(env, args):
    sources = env.sources()
    targets = env.targets()
    if not targets:
        raise ModelError("no targets: mark nodes high_value or pass --to")
    remove_nodes = [env.resolve(n) for n in (args.remove_node or [])]
    remove_edges = []
    for spec in args.remove_edge or []:
        if "->" not in spec:
            raise ModelError("--remove-edge expects 'A->B', got %r" % spec)
        left, right = spec.split("->", 1)
        remove_edges.append((env.resolve(left.strip()),
                             env.resolve(right.strip())))
    if not remove_nodes and not remove_edges:
        raise ModelError("whatif needs --remove-node and/or --remove-edge")
    reduced = env.without(remove_nodes=remove_nodes,
                          remove_edges=remove_edges)
    # Sources/targets may themselves have been removed.
    sources_after = [s for s in sources if s in reduced.nodes]
    targets_after = [t for t in targets if t in reduced.nodes]
    before_rows, before = _summary(env, sources, targets)
    after_rows, after = _summary(reduced, sources_after, targets_after)
    before_cost = sum(r["path"]["cost"] for r in before_rows if r["path"])
    after_cost = sum(r["path"]["cost"] for r in after_rows if r["path"])
    data = {
        "removed_nodes": remove_nodes,
        "removed_edges": ["%s->%s" % e for e in remove_edges],
        "before": {"reachable_pairs": before,
                   "total_pairs": len(sources) * len(targets),
                   "total_cost": round(before_cost, 3)},
        "after": {"reachable_pairs": after,
                  "total_pairs": len(sources) * len(targets),
                  "total_cost": round(after_cost, 3)},
        "pairs_broken": before - after,
    }
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print("removing: %s" % ", ".join(
        remove_nodes + ["%s->%s" % e for e in remove_edges]))
    print("before  : %d/%d pairs reachable, total shortest-path cost %.1f"
          % (before, len(sources) * len(targets), before_cost))
    print("after   : %d/%d pairs reachable, total shortest-path cost %.1f"
          % (after, len(sources) * len(targets), after_cost))
    print("effect  : %d pair(s) broken" % (before - after))
    return 0


def cmd_gen(args):
    data = generate(seed=args.seed, users=args.users,
                    computers=args.computers)
    text = json.dumps(data, indent=2)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
        except OSError as exc:
            raise ModelError("cannot write %s: %s"
                             % (args.out, exc.strerror or exc))
        if not args.json:
            print("wrote %s (%d nodes, %d edges)"
                  % (args.out, len(data["nodes"]), len(data["edges"])))
    if args.json or not args.out:
        print(text)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="graphhound",
        description="Attack-path graph analysis for your own environment: "
                    "shortest paths to high-value targets, choke points, "
                    "and remediation what-if simulation.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="graphhound %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    def add_file(p):
        p.add_argument("file", help="environment JSON file")
        p.add_argument("--json", action="store_true", help="JSON output")

    p = sub.add_parser("analyze", help="exposure report + choke points")
    add_file(p)
    p.add_argument("--from", dest="from_", action="append",
                   help="source node (repeatable; default: owned or all users)")
    p.add_argument("--to", action="append",
                   help="target node (repeatable; default: high_value nodes)")
    p.add_argument("--top", type=int, default=5,
                   help="choke points to show (default 5)")

    p = sub.add_parser("paths", help="shortest or all paths between two nodes")
    add_file(p)
    p.add_argument("--from", dest="from_", required=True, help="start node")
    p.add_argument("--to", required=True, help="target node")
    p.add_argument("--all", action="store_true",
                   help="enumerate simple paths (bounded)")
    p.add_argument("--hops", action="store_true",
                   help="fewest hops (BFS) instead of lowest cost (Dijkstra)")
    p.add_argument("--max-depth", type=int, default=8,
                   help="max path length for --all (default 8)")
    p.add_argument("--limit", type=int, default=100,
                   help="max paths for --all (default 100)")
    p.add_argument("--max-cost", type=_positive_cost, default=None,
                   metavar="N",
                   help="only show paths with total weighted cost <= N "
                        "(positive number; applies to --all too)")

    p = sub.add_parser("choke", help="rank choke-point nodes and edges")
    add_file(p)
    p.add_argument("--from", dest="from_", action="append", help="source node")
    p.add_argument("--to", action="append", help="target node")
    p.add_argument("--top", type=int, default=10,
                   help="entries per list (default 10)")

    p = sub.add_parser("whatif", help="simulate removing nodes/edges")
    add_file(p)
    p.add_argument("--remove-node", action="append", help="node to remove")
    p.add_argument("--remove-edge", action="append",
                   help="edge to remove, as 'A->B'")

    p = sub.add_parser("gen", help="generate a synthetic environment")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--users", type=int, default=24)
    p.add_argument("--computers", type=int, default=14)
    p.add_argument("--out", help="write to file instead of stdout")
    p.add_argument("--json", action="store_true", help="JSON output")

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    try:
        if args.command == "gen":
            if args.users < 1 or args.computers < 5:
                parser.error("--users must be >= 1 and --computers >= 5")
            return cmd_gen(args)
        env = load_environment(args.file)
        handler = {"analyze": cmd_analyze, "paths": cmd_paths,
                   "choke": cmd_choke, "whatif": cmd_whatif}[args.command]
        return handler(env, args)
    except ModelError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1

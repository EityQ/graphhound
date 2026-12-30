"""Directed graph algorithms: shortest paths, path enumeration,
betweenness centrality (Brandes), and choke-point scoring.

All algorithms are implemented from scratch on adjacency lists.
Complexities are documented per function; the choke-point analysis
deliberately uses exact removal simulation (recompute reachability
after deleting each candidate) rather than a centrality proxy,
because remediation decisions need the true marginal effect.
"""

import heapq
from collections import deque


class DiGraph:
    def __init__(self, env):
        self.env = env
        self.nodes = list(env.nodes)
        self.out = {n: [] for n in self.nodes}   # node -> [Edge]
        self.into = {n: [] for n in self.nodes}  # node -> [Edge]
        for edge in env.edges:
            self.out[edge.source].append(edge)
            self.into[edge.target].append(edge)
        for adj in list(self.out.values()) + list(self.into.values()):
            adj.sort(key=lambda e: (e.target, e.source, e.type))

    # -- shortest paths -------------------------------------------------

    def bfs(self, source):
        """Unweighted shortest paths. Returns (dist, parent_edge)."""
        dist = {source: 0}
        parent = {}
        queue = deque([source])
        while queue:
            node = queue.popleft()
            for edge in self.out[node]:
                if edge.target not in dist:
                    dist[edge.target] = dist[node] + 1
                    parent[edge.target] = edge
                    queue.append(edge.target)
        return dist, parent

    def dijkstra(self, source):
        """Weighted shortest paths (edge cost = abuse effort)."""
        dist = {source: 0.0}
        parent = {}
        heap = [(0.0, source)]
        settled = set()
        while heap:
            cost, node = heapq.heappop(heap)
            if node in settled:
                continue
            settled.add(node)
            for edge in self.out[node]:
                new = cost + edge.weight
                if edge.target not in dist or new < dist[edge.target] - 1e-12:
                    dist[edge.target] = new
                    parent[edge.target] = edge
                    heapq.heappush(heap, (new, edge.target))
        return dist, parent

    @staticmethod
    def _reconstruct(parent, source, target):
        if target == source:
            return []
        if target not in parent:
            return None
        path = []
        node = target
        while node != source:
            edge = parent[node]
            path.append(edge)
            node = edge.source
        path.reverse()
        return path

    def shortest_path(self, source, target, weighted=True):
        """One shortest path as a list of edges, or None if unreachable."""
        if weighted:
            _, parent = self.dijkstra(source)
        else:
            _, parent = self.bfs(source)
        return self._reconstruct(parent, source, target)

    def reachable(self, source):
        dist, _ = self.bfs(source)
        return set(dist)

    # -- enumeration ----------------------------------------------------

    def all_paths(self, source, target, max_depth=8, limit=100):
        """Enumerate simple paths source -> target (bounded DFS).

        Path enumeration is exponential in the worst case, so both a
        depth cap and a result limit are mandatory; results are
        returned shortest-first. Returns (paths, truncated).
        """
        found = []
        truncated = False
        stack = [(source, [], {source})]
        while stack:
            node, path, seen = stack.pop()
            if node == target and path:
                found.append(path)
                if len(found) >= limit:
                    truncated = bool(stack)
                    break
                continue
            if len(path) >= max_depth:
                continue
            for edge in reversed(self.out[node]):
                if edge.target not in seen:
                    stack.append((edge.target, path + [edge],
                                  seen | {edge.target}))
        found.sort(key=lambda p: (len(p), sum(e.weight for e in p)))
        return found, truncated

    def count_shortest_paths(self, source):
        """Number of distinct shortest (fewest-hop) paths to each node,
        via dynamic programming over the BFS DAG (sigma values)."""
        dist, _ = self.bfs(source)
        sigma = {source: 1}
        for node in sorted(dist, key=lambda n: dist[n]):
            for edge in self.out[node]:
                if dist.get(edge.target) == dist[node] + 1:
                    sigma[edge.target] = sigma.get(edge.target, 0) + sigma[node]
        return dist, sigma

    # -- centrality -----------------------------------------------------

    def betweenness(self):
        """Directed betweenness centrality, Brandes' algorithm O(V*E).

        For each node, the fraction of all-pairs shortest paths that
        pass through it. Normalized by (n-1)(n-2) for directed graphs.
        """
        centrality = {n: 0.0 for n in self.nodes}
        for source in self.nodes:
            stack = []
            predecessors = {n: [] for n in self.nodes}
            sigma = dict.fromkeys(self.nodes, 0)
            sigma[source] = 1
            dist = dict.fromkeys(self.nodes, -1)
            dist[source] = 0
            queue = deque([source])
            while queue:
                node = queue.popleft()
                stack.append(node)
                for edge in self.out[node]:
                    nxt = edge.target
                    if dist[nxt] < 0:
                        dist[nxt] = dist[node] + 1
                        queue.append(nxt)
                    if dist[nxt] == dist[node] + 1:
                        sigma[nxt] += sigma[node]
                        predecessors[nxt].append(node)
            dependency = dict.fromkeys(self.nodes, 0.0)
            while stack:
                node = stack.pop()
                for pred in predecessors[node]:
                    dependency[pred] += (sigma[pred] / sigma[node]) * (
                        1.0 + dependency[node])
                if node != source:
                    centrality[node] += dependency[node]
        n = len(self.nodes)
        if n > 2:
            scale = 1.0 / ((n - 1) * (n - 2))
            for node in centrality:
                centrality[node] *= scale
        return centrality


def path_nodes(path, source=None):
    if not path:
        return [source] if source else []
    return [path[0].source] + [e.target for e in path]


def path_cost(path):
    return sum(e.weight for e in path)


def exposure(env, sources=None, targets=None):
    """For every source, the shortest weighted path to each target.

    Returns dict source -> {target: path-or-None}.
    """
    graph = DiGraph(env)
    sources = env.sources() if sources is None else sources
    targets = env.targets() if targets is None else targets
    result = {}
    for source in sources:
        _, parent = graph.dijkstra(source)
        result[source] = {
            t: DiGraph._reconstruct(parent, source, t) for t in targets
        }
    return result


def _pair_state(env, sources, targets):
    """{(source, target): cost} for reachable pairs."""
    exp = exposure(env, sources, targets)
    state = {}
    for source, per_target in exp.items():
        for target, path in per_target.items():
            if path is not None:
                state[(source, target)] = path_cost(path)
    return state


def _impact(base, reduced):
    """(pairs_broken, reroute_cost_increase) of a removal.

    Cost increase is summed only over pairs reachable in both
    states, so breaking pairs never masquerades as a cost saving.
    """
    broken = sum(1 for pair in base if pair not in reduced)
    increase = sum(reduced[pair] - base[pair]
                   for pair in reduced if pair in base)
    return broken, round(increase, 3)


def choke_points(env, sources=None, targets=None, top=10):
    """Rank nodes and edges by exact remediation impact.

    For every candidate node (excluding sources and targets) and
    every edge, the element is removed and source->target exposure
    is recomputed. Ranking key: pairs of (source, target) that
    become unreachable, then increase in total shortest-path cost,
    then betweenness centrality as a tie-breaker. This is exact
    marginal analysis, O((V+E) * S * (E log V)) for S sources --
    appropriate for the environment sizes this tool targets, and
    far more decision-relevant than centrality alone.
    """
    sources = env.sources() if sources is None else list(sources)
    targets = env.targets() if targets is None else list(targets)
    base = _pair_state(env, sources, targets)
    base_pairs, base_cost = len(base), sum(base.values())
    centrality = DiGraph(env).betweenness()
    protected = set(sources) | set(targets)

    node_rows = []
    for node in env.nodes:
        if node in protected:
            continue
        reduced = env.without(remove_nodes=[node])
        broken, increase = _impact(base, _pair_state(reduced, sources, targets))
        node_rows.append({
            "node": node,
            "type": env.nodes[node].type,
            "pairs_broken": broken,
            "cost_increase": increase,
            "betweenness": round(centrality.get(node, 0.0), 6),
        })
    node_rows.sort(key=lambda r: (-r["pairs_broken"],
                                  -r["cost_increase"],
                                  -r["betweenness"], r["node"]))

    edge_rows = []
    for edge in env.edges:
        reduced = env.without(remove_edges=[edge.key()])
        broken, increase = _impact(base, _pair_state(reduced, sources, targets))
        edge_rows.append({
            "source": edge.source, "target": edge.target,
            "type": edge.type,
            "pairs_broken": broken,
            "cost_increase": increase,
        })
    edge_rows.sort(key=lambda r: (-r["pairs_broken"],
                                  -r["cost_increase"],
                                  r["source"], r["target"], r["type"]))

    return {
        "sources": sources,
        "targets": targets,
        "reachable_pairs": base_pairs,
        "total_pairs": len(sources) * len(targets),
        "total_cost": round(base_cost, 3),
        "nodes": node_rows[:top],
        "edges": edge_rows[:top],
    }

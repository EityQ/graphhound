<div align="center">

# graphhound

**Attack-path graph analysis for your own environment — find every route to Domain Admin, then break the ones that matter most.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-38%2F38%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

Privilege escalation in a real network is rarely a single
misconfiguration — it is a *path*: a helpdesk user nested into IT
support, a password-reset right over a server operator, a service
account session left behind on an application server, replication
rights nobody remembers granting. Each step looks harmless in
isolation; composed, they are domain compromise.

graphhound models your environment as a directed graph of
principals and permission edges — the same abstraction BloodHound
popularised — and answers the defensive questions: which accounts
can reach high-value targets, by which routes, at what cost, and
which single remediation breaks the most paths. Pure Python
standard library, terminal output, JSON everywhere.

This is a defensive analysis tool. Feed it environments you own or
are authorised to assess; it collects nothing and touches no
network.

## Overview

- `graphhound analyze env.json` — exposure report: shortest attack
  path from every source account to every high-value target, plus
  the top choke points.
- `graphhound paths env.json --from alice --to "Domain Admins"` —
  one shortest path, or `--all` to enumerate simple paths
  (depth- and count-bounded). `--max-cost N` keeps only paths
  whose total weighted cost is at most N (boundary included).
- `graphhound choke env.json` — rank nodes and edges by exact
  remediation impact: how many source→target pairs each removal
  disconnects.
- `graphhound whatif env.json --remove-node "IT Support"` —
  simulate a remediation before you apply it.
- `graphhound gen --seed 7 --out lab.json` — seeded synthetic
  AD-like environment generator for labs and testing.

## Methodology

### Graph model

The environment is a directed weighted graph G = (V, E). Vertices
are principals and assets (users, groups, computers, domains,
service accounts). A directed edge A → B asserts that controlling A
yields a route to controlling B, following BloodHound's convention:
`MemberOf` is user → group, `AdminTo` is principal → computer,
`HasSession` is computer → user (the session token is harvestable
from the machine), `GenericAll`/`Owns`/`WriteDacl` model ACL abuse,
`DCSync` models replication rights. 21 edge types are recognised;
unknown types are rejected at load time rather than silently
dropped, because a silently dropped edge is a silently missed
attack path.

Each edge type carries a default traversal cost — a heuristic
estimate of abuse effort (1.0 for membership inheritance and full
control, 1.5 for password reset and attribute write, 2.0 for local
admin and session harvest, 3.0 for interactive RDP) — overridable
per edge. Costs exist so that "shortest" can mean *easiest*, not
merely *fewest hops*: a 3-hop path through RDP and session theft is
operationally longer than a 5-hop chain of group nesting.

### Pathfinding

Weighted shortest paths use Dijkstra's algorithm with a binary heap,
O(E log V) per source; unweighted fewest-hop paths use BFS,
O(V + E). Exposure analysis runs one Dijkstra per source account
and reconstructs paths to all targets from the predecessor tree.
Full simple-path enumeration is exponential in the worst case, so
`--all` is a bounded DFS with mandatory depth cap (default 8) and
result limit (default 100), returning shortest-first and reporting
truncation explicitly. The number of distinct shortest paths to
each node (sigma values) is computed by dynamic programming over
the BFS DAG, which distinguishes a target reachable by one fragile
route from one reachable by fifty.

### Choke-point scoring

Centrality alone is a poor remediation guide: a node can sit on
many shortest paths yet be trivially routed around. graphhound
therefore scores choke points by *exact marginal impact*: for every
candidate node (excluding sources and targets) and every edge, the
element is deleted and source→target exposure is recomputed from
scratch. Candidates rank by (1) source–target pairs disconnected,
then (2) reroute cost increase summed only over pairs reachable in
both states — so breaking a pair never masquerades as a cost
saving — then (3) directed betweenness centrality (Brandes'
algorithm, O(V·E), normalised by (n−1)(n−2)) as a tie-breaker.
The exact simulation costs O((V+E) · S · E log V) for S sources,
which is the right trade at environment-model scale: seconds of
compute for remediation decisions that are actually correct.

### Limitations

- **The model is only as good as the input data.** graphhound
  analyses the graph you give it. Missing ACLs, stale session data,
  or unmodelled trust relationships produce false negatives — a
  clean report means "no path in this model", never "this network
  is safe".
- Edge costs are heuristics, not measurements; they encode relative
  abuse effort, not exploit probability or detection risk.
- The graph is static. It does not model credential rotation,
  logon hours, MFA, tiering enforcement, or an attacker's need for
  valid credentials at each hop beyond the edge semantics.
- Choke-point analysis is single-removal marginal analysis; it does
  not search for optimal *sets* of remediations (a minimum-cut /
  set-cover problem), though iterating it after each applied fix is
  a sound greedy approximation.
- Path enumeration bounds mean `--all` may truncate in dense
  graphs; truncation is always reported.

## Input schema

Canonical form — explicit nodes and edges:

```json
{
  "name": "corp.local",
  "nodes": [
    {"id": "alice", "type": "user"},
    {"id": "Helpdesk", "type": "group"},
    {"id": "WS01", "type": "computer"},
    {"id": "Domain Admins", "type": "group", "high_value": true}
  ],
  "edges": [
    {"source": "alice", "target": "Helpdesk", "type": "MemberOf"},
    {"source": "Helpdesk", "target": "WS01", "type": "AdminTo"}
  ]
}
```

Shorthand form — sections per type, group `members` expanded to
`MemberOf` edges, `permissions` accepted as an alias for `edges`
with `from`/`to` keys:

```json
{
  "users": ["alice", "bob"],
  "groups": [
    {"name": "Helpdesk", "members": ["alice"]},
    {"name": "Domain Admins", "high_value": true, "members": ["bob"]}
  ],
  "computers": ["WS01"],
  "permissions": [
    {"from": "WS01", "to": "bob", "type": "HasSession"}
  ]
}
```

Node fields: `id`/`name`, `type` (`user`, `group`, `computer`,
`domain`, `service`, `other`), `high_value` (marks a target),
`owned` (marks a known-compromised starting point; when any node
is owned, sources default to owned nodes instead of all users),
free-form `properties`. An explicit top-level `targets` list
overrides `high_value` marking. Edge fields: `source`/`from`,
`target`/`to`, `type` (21 recognised types: MemberOf, GenericAll,
GenericWrite, Owns, WriteDacl, WriteOwner, AddMember,
ForceChangePassword, AdminTo, HasSession, CanRDP, CanPSRemote,
ExecuteDCOM, ReadLAPSPassword, AllowedToDelegate, SQLAdmin,
DCSync, GetChangesAll, GPLink, Contains, TrustedBy), optional
positive `weight`. Names resolve case-insensitively; duplicate
nodes, self-loops, unknown references and unknown edge types are
load-time errors with precise messages.

## Quick start

```bash
git clone https://github.com/EityQ/graphhound
cd graphhound

# Analyse the bundled synthetic environment
python3 -m graphhound analyze examples/corp.json

# One account's route to Domain Admins
python3 -m graphhound paths examples/corp.json --from mallory --to "Domain Admins"

# What breaks the most paths?
python3 -m graphhound choke examples/corp.json --top 5

# Simulate a fix before applying it
python3 -m graphhound whatif examples/corp.json --remove-node "IT Support"

# Generate your own lab environment
python3 -m graphhound gen --seed 7 --out lab.json
```

## Example output

Real captured runs against `examples/corp.json` (synthetic,
seed 42; 53 nodes, 55 edges, 34/50 source–target pairs reachable):

```text
$ python3 -m graphhound paths examples/corp.json --from mallory --to "Domain Admins"
mallory -[MemberOf]-> Helpdesk -[MemberOf]-> IT Support -[ForceChangePassword]-> bob -[MemberOf]-> Server Operators -[AdminTo]-> SRV-APP01 -[HasSession]-> svc_backup -[DCSync]-> Domain Admins
7 hops, weighted cost 9.5

$ python3 -m graphhound choke examples/corp.json --top 5
choke points (exact removal impact, 34/50 pairs reachable):
  nodes:
    Server Operators             group     breaks 30 pair(s), cost +0.0, betweenness 0.0611
    SRV-APP01                    computer  breaks 30 pair(s), cost +0.0, betweenness 0.0392
    IT Support                   group     breaks 28 pair(s), cost +0.0, betweenness 0.0995
    Operations Users             group     breaks 18 pair(s), cost +0.0, betweenness 0.0833
    WS05                         computer  breaks 18 pair(s), cost +0.0, betweenness 0.0826
  edges:
    svc_backup -[DCSync]-> Domain Admins   breaks 34 pair(s), cost +0
    SRV-APP01 -[HasSession]-> svc_backup   breaks 30 pair(s), cost +0.0
    Server Operators -[AdminTo]-> SRV-APP01   breaks 30 pair(s), cost +0.0
    bob -[MemberOf]-> Server Operators   breaks 30 pair(s), cost +0.0
    IT Support -[ForceChangePassword]-> bob   breaks 28 pair(s), cost +0.0

$ python3 -m graphhound whatif examples/corp.json --remove-node "IT Support"
removing: IT Support
before  : 34/50 pairs reachable, total shortest-path cost 450.0
after   : 6/50 pairs reachable, total shortest-path cost 24.0
effect  : 28 pair(s) broken
```

The story the numbers tell: one service account with DCSync rights
and a session left on SRV-APP01 is the whole ballgame — removing
that session edge alone disconnects 30 of 34 reachable pairs.

## Commands and flags

| Command / flag | What it does |
| --- | --- |
| `graphhound analyze FILE` | Exposure report + top choke points |
| `graphhound paths FILE --from A --to B` | Shortest path (weighted) |
| `--all` | Enumerate simple paths (`--max-depth`, `--limit`) |
| `--hops` | Fewest hops (BFS) instead of lowest cost (Dijkstra) |
| `--max-cost N` | Only show paths with total cost ≤ N (positive number; works with `--all`/`--json`) |
| `graphhound choke FILE` | Choke-point ranking (`--top N`) |
| `graphhound whatif FILE --remove-node X` | Simulate node removal |
| `--remove-edge "A->B"` | Simulate edge removal (repeatable) |
| `graphhound gen` | Synthetic environment (`--seed`, `--users`, `--computers`, `--out`) |
| `--from` / `--to` on analyze/choke | Override sources/targets (repeatable) |
| `--json` | JSON output (every command) |
| `--version` | Print version |

Exit codes: `0` success, `1` runtime error (unreadable/invalid
environment, unknown node, no path found), `2` usage error.

## Tests

Full list of every test case: [TESTS.md](TESTS.md)

```bash
python3 -m unittest discover -s tests -t .
```

38/38 tests passing. Coverage includes schema parsing (both forms,
case-insensitive resolution, rejection of unknown nodes/edge types,
duplicates, self-loops, bad weights), Dijkstra vs BFS path choice,
bounded path enumeration, sigma counting, Brandes betweenness on a
known graph, exact choke-point ranking including reroute cost, the
seeded generator's determinism, the `--max-cost` path filter
(including boundary and invalid-value handling), and every CLI
command against the bundled example dataset.

## Project layout

```text
graphhound/
  model.py      schema parsing/validation, edge-type cost table
  graph.py      Dijkstra, BFS, path enumeration, Brandes betweenness,
                exact choke-point removal simulation
  generate.py   seeded synthetic environment generator
  cli.py        analyze / paths / choke / whatif / gen commands
examples/
  corp.json     synthetic environment (seed 42), used above
tests/
  test_model.py
  test_graph.py
  test_cli.py
```

## Roadmap

- BloodHound JSON import (SharpHound collector output) so real
  collections can be analysed without hand-writing the schema
- Minimum-cut remediation sets: smallest set of edges whose removal
  disconnects all sources from all targets
- Temporal session modelling: HasSession edges with expiry, and
  path validity windows

Found a bug? DM `80qo` on Discord.

---

Built by EityQ. Discord: `80qo`

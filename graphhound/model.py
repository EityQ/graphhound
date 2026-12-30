"""Environment model: schema parsing and validation.

An environment is a JSON document describing principals (users,
groups, computers, domains, service accounts) and directed
permission edges between them. Two equivalent spellings are accepted:

Canonical form::

    {
      "name": "corp.local",
      "nodes": [
        {"id": "alice", "type": "user"},
        {"id": "Domain Admins", "type": "group", "high_value": true}
      ],
      "edges": [
        {"source": "alice", "target": "Domain Admins", "type": "MemberOf"}
      ]
    }

Shorthand form (users/groups/computers sections, group members
expanded to MemberOf edges, "permissions" as an alias for "edges")::

    {
      "users": ["alice"],
      "groups": [{"name": "Domain Admins", "high_value": true,
                  "members": []}],
      "computers": ["WS01"],
      "permissions": [{"from": "alice", "to": "Domain Admins",
                       "type": "MemberOf"}]
    }

Edge direction follows attacker movement: an edge A -> B means
"controlling A gives a route to controlling B". For example
MemberOf is user -> group, AdminTo is principal -> computer, and
HasSession is computer -> user (a session token for that user can
be harvested from the machine).
"""

import json

NODE_TYPES = ("user", "group", "computer", "domain", "service", "other")

# Default traversal cost per edge type: a heuristic estimate of the
# effort/privilege needed to abuse the relationship. Lower is easier.
# Costs are only used by weighted (Dijkstra) pathfinding; unweighted
# BFS treats every hop equally. Any edge may override with "weight".
EDGE_TYPES = {
    "MemberOf": (1.0, "principal inherits the group's privileges"),
    "GenericAll": (1.0, "full control over the target object"),
    "Owns": (1.0, "owner can rewrite the target's ACL"),
    "WriteDacl": (1.0, "can grant itself rights on the target"),
    "WriteOwner": (1.0, "can take ownership of the target"),
    "DCSync": (1.0, "can replicate domain secrets (effectively domain compromise)"),
    "GetChangesAll": (1.0, "replication rights including secret attributes"),
    "AddMember": (1.5, "can add principals to the target group"),
    "GenericWrite": (1.5, "can modify target attributes (e.g. logon script, SPN)"),
    "ForceChangePassword": (1.5, "can reset the target account's password"),
    "AdminTo": (2.0, "local administrator on the target computer"),
    "HasSession": (2.0, "target user's session token is present on this computer"),
    "ReadLAPSPassword": (2.0, "can read the target computer's LAPS password"),
    "AllowedToDelegate": (2.0, "constrained delegation to the target service"),
    "SQLAdmin": (2.0, "sysadmin on the target SQL instance"),
    "CanPSRemote": (2.5, "WinRM / PowerShell remoting access"),
    "ExecuteDCOM": (2.5, "DCOM execution on the target computer"),
    "CanRDP": (3.0, "interactive Remote Desktop logon"),
    "GPLink": (2.0, "GPO linked to the target container"),
    "Contains": (1.0, "container contains the target object"),
    "TrustedBy": (3.0, "domain trust relationship"),
}


class ModelError(ValueError):
    """Raised for any invalid environment document."""


class Node:
    __slots__ = ("id", "type", "high_value", "owned", "properties")

    def __init__(self, node_id, node_type="other", high_value=False,
                 owned=False, properties=None):
        self.id = node_id
        self.type = node_type
        self.high_value = bool(high_value)
        self.owned = bool(owned)
        self.properties = dict(properties or {})

    def to_dict(self):
        return {"id": self.id, "type": self.type,
                "high_value": self.high_value, "owned": self.owned,
                "properties": self.properties}


class Edge:
    __slots__ = ("source", "target", "type", "weight")

    def __init__(self, source, target, edge_type, weight=None):
        self.source = source
        self.target = target
        self.type = edge_type
        if weight is None:
            weight = EDGE_TYPES.get(edge_type, (2.0, ""))[0]
        self.weight = float(weight)

    def key(self):
        return (self.source, self.target, self.type)

    def to_dict(self):
        return {"source": self.source, "target": self.target,
                "type": self.type, "weight": self.weight}


class Environment:
    def __init__(self, name, nodes, edges, targets=None):
        self.name = name
        self.nodes = nodes          # id -> Node (insertion ordered)
        self.edges = edges          # list[Edge]
        self._targets = targets     # explicit target ids or None
        self._fold = {}
        for node_id in nodes:
            self._fold.setdefault(node_id.casefold(), node_id)

    def resolve(self, name):
        """Resolve a user-supplied name to a node id (case-insensitive)."""
        if name in self.nodes:
            return name
        hit = self._fold.get(str(name).casefold())
        if hit is None:
            raise ModelError("unknown node: %r" % (name,))
        return hit

    def targets(self):
        if self._targets is not None:
            return list(self._targets)
        return [n.id for n in self.nodes.values() if n.high_value]

    def sources(self):
        """Default attack starting points: owned nodes, else all users."""
        owned = [n.id for n in self.nodes.values() if n.owned]
        if owned:
            return owned
        return [n.id for n in self.nodes.values()
                if n.type in ("user", "service")]

    def without(self, remove_nodes=(), remove_edges=()):
        """Return a copy with nodes/edges removed (what-if analysis)."""
        drop_nodes = set(remove_nodes)
        drop_edges = set(remove_edges)  # (source, target) or full key
        nodes = {i: n for i, n in self.nodes.items() if i not in drop_nodes}
        edges = []
        for e in self.edges:
            if e.source in drop_nodes or e.target in drop_nodes:
                continue
            if e.key() in drop_edges or (e.source, e.target) in drop_edges:
                continue
            edges.append(e)
        targets = None
        if self._targets is not None:
            targets = [t for t in self._targets if t not in drop_nodes]
        return Environment(self.name, nodes, edges, targets)

    def to_dict(self):
        return {
            "name": self.name,
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges],
            "targets": self.targets(),
        }


def _node_from_entry(entry, default_type):
    if isinstance(entry, str):
        return Node(entry, default_type), []
    if not isinstance(entry, dict):
        raise ModelError("node entry must be a string or object: %r" % (entry,))
    node_id = entry.get("id") or entry.get("name")
    if not node_id or not isinstance(node_id, str):
        raise ModelError("node entry missing string 'id'/'name': %r" % (entry,))
    node_type = entry.get("type", default_type)
    if node_type not in NODE_TYPES:
        raise ModelError("node %r has unknown type %r (expected one of %s)"
                         % (node_id, node_type, ", ".join(NODE_TYPES)))
    node = Node(node_id, node_type,
                high_value=entry.get("high_value", False),
                owned=entry.get("owned", False),
                properties=entry.get("properties"))
    members = entry.get("members") or []
    if not isinstance(members, list):
        raise ModelError("group %r: 'members' must be a list" % node_id)
    return node, members


def parse_environment(data):
    if not isinstance(data, dict):
        raise ModelError("environment document must be a JSON object")
    nodes = {}
    pending_members = []  # (member, group)

    def add_node(node):
        if node.id in nodes:
            raise ModelError("duplicate node id: %r" % node.id)
        nodes[node.id] = node

    for entry in data.get("nodes") or []:
        node, members = _node_from_entry(entry, "other")
        add_node(node)
        pending_members.extend((m, node.id) for m in members)
    for section, ntype in (("users", "user"), ("groups", "group"),
                           ("computers", "computer"),
                           ("domains", "domain"), ("services", "service")):
        for entry in data.get(section) or []:
            node, members = _node_from_entry(entry, ntype)
            add_node(node)
            pending_members.extend((m, node.id) for m in members)
    if not nodes:
        raise ModelError("environment has no nodes")

    fold = {}
    for node_id in nodes:
        fold.setdefault(node_id.casefold(), node_id)

    def resolve(name, what):
        if name in nodes:
            return name
        hit = fold.get(str(name).casefold())
        if hit is None:
            raise ModelError("%s references unknown node: %r" % (what, name))
        return hit

    raw_edges = list(data.get("edges") or []) + list(data.get("permissions") or [])
    edges = []
    seen = set()

    def add_edge(source, target, edge_type, weight, what):
        source = resolve(source, what)
        target = resolve(target, what)
        if source == target:
            raise ModelError("%s is a self-loop on %r" % (what, source))
        if weight is not None:
            try:
                weight = float(weight)
            except (TypeError, ValueError):
                raise ModelError("%s has non-numeric weight %r" % (what, weight))
            if weight <= 0:
                raise ModelError("%s weight must be positive" % what)
        edge = Edge(source, target, edge_type, weight)
        if edge.key() in seen:
            return  # exact duplicate: silently dedupe
        seen.add(edge.key())
        edges.append(edge)

    for member, group in pending_members:
        add_edge(member, group, "MemberOf", None,
                 "members of group %r" % group)
    for i, entry in enumerate(raw_edges):
        what = "edge #%d" % (i + 1)
        if not isinstance(entry, dict):
            raise ModelError("%s must be an object" % what)
        source = entry.get("source") or entry.get("from")
        target = entry.get("target") or entry.get("to")
        edge_type = entry.get("type") or entry.get("kind")
        if not source or not target or not edge_type:
            raise ModelError(
                "%s needs source/from, target/to and type: %r" % (what, entry))
        if edge_type not in EDGE_TYPES:
            raise ModelError(
                "%s has unknown type %r (known: %s)"
                % (what, edge_type, ", ".join(sorted(EDGE_TYPES))))
        add_edge(source, target, edge_type, entry.get("weight"), what)

    targets = data.get("targets")
    if targets is not None:
        if not isinstance(targets, list) or not targets:
            raise ModelError("'targets' must be a non-empty list when present")
        targets = [resolve(t, "targets") for t in targets]

    return Environment(data.get("name") or "environment", nodes, edges, targets)


def load_environment(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise ModelError("cannot read %s: %s" % (path, exc.strerror or exc))
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ModelError("%s is not valid JSON: %s" % (path, exc))
    return parse_environment(data)

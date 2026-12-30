"""Seeded synthetic environment generator.

Produces a plausible, deliberately imperfect Active-Directory-like
environment: nested groups, stale sessions on servers, an over-
privileged helpdesk, a service account with replication rights.
Deterministic for a given seed so examples and tests are stable.
All names are invented; no real environment data is involved.
"""

import random

FIRST = ["alice", "bob", "carol", "dave", "erin", "frank", "grace",
         "heidi", "ivan", "judy", "karl", "laura", "mallory", "niaj",
         "olivia", "peggy", "quentin", "rupert", "sybil", "ted",
         "uma", "victor", "wendy", "xavier", "yvonne", "zeke"]
DEPARTMENTS = ["Finance", "HR", "Engineering", "Sales", "Marketing",
               "Support", "Operations"]
TIER_GROUPS = ["Helpdesk", "IT Support", "Server Operators",
               "Workstation Admins", "Backup Operators"]


def generate(seed=42, users=24, computers=14):
    rng = random.Random(seed)
    names = list(FIRST)
    rng.shuffle(names)
    user_ids = []
    for i in range(users):
        base = names[i % len(names)]
        user_ids.append(base if i < len(names) else "%s%d" % (base, i))

    nodes = [{"id": u, "type": "user"} for u in user_ids]
    nodes.append({"id": "svc_backup", "type": "service"})
    dept_groups = ["%s Users" % d for d in DEPARTMENTS]
    for group in dept_groups + TIER_GROUPS:
        nodes.append({"id": group, "type": "group"})
    nodes.append({"id": "Domain Admins", "type": "group",
                  "high_value": True})
    nodes.append({"id": "Enterprise Admins", "type": "group",
                  "high_value": True})

    computer_ids = ["WS%02d" % (i + 1) for i in range(max(2, computers - 4))]
    computer_ids += ["SRV-FILE01", "SRV-APP01", "SRV-SQL01", "DC01"]
    for comp in computer_ids:
        nodes.append({"id": comp, "type": "computer"})

    edges = []

    def edge(source, target, edge_type):
        edges.append({"source": source, "target": target, "type": edge_type})

    # Department membership; a few users land in tier groups.
    for user in user_ids:
        edge(user, rng.choice(dept_groups), "MemberOf")
    tier_members = rng.sample(user_ids, k=min(6, len(user_ids)))
    for user in tier_members[:3]:
        edge(user, "Helpdesk", "MemberOf")
    for user in tier_members[3:5]:
        edge(user, "IT Support", "MemberOf")
    if len(tier_members) > 5:
        edge(tier_members[5], "Server Operators", "MemberOf")

    # Nested privilege: helpdesk escalates into IT support, which can
    # reset passwords; server operators administer the file server.
    edge("Helpdesk", "IT Support", "MemberOf")
    edge("IT Support", "Workstation Admins", "MemberOf")
    edge("Backup Operators", "svc_backup", "GenericAll")
    edge("svc_backup", "Domain Admins", "DCSync")
    edge("Server Operators", "SRV-FILE01", "AdminTo")
    edge("Server Operators", "SRV-APP01", "AdminTo")
    edge("Workstation Admins", "SRV-SQL01", "CanRDP")
    edge("Domain Admins", "DC01", "AdminTo")
    edge("Domain Admins", "Enterprise Admins", "MemberOf")

    # A couple of individual misconfigurations.
    if user_ids:
        edge(user_ids[0], "Backup Operators", "AddMember")
    if len(tier_members) > 5:
        # IT support can reset a server operator's password: the
        # nested-group chain that makes helpdesk dangerous.
        edge("IT Support", tier_members[5], "ForceChangePassword")

    # Sessions: ordinary users on workstations, one privileged
    # session left behind on a server (the classic finding).
    workstations = [c for c in computer_ids if c.startswith("WS")]
    for user in rng.sample(user_ids, k=min(len(user_ids), len(workstations))):
        edge(rng.choice(workstations), user, "HasSession")
    if tier_members:
        edge("SRV-FILE01", tier_members[3] if len(tier_members) > 3
             else tier_members[0], "HasSession")
    edge("SRV-APP01", "svc_backup", "HasSession")

    # RDP rights sprinkled around.
    for group in rng.sample(dept_groups, k=2):
        edge(group, rng.choice(workstations), "CanRDP")

    return {"name": "synthetic.local (seed %d)" % seed,
            "nodes": nodes, "edges": edges}

import unittest

from graphhound.model import ModelError, parse_environment


def env(**kw):
    base = {"users": ["alice", "bob"],
            "groups": [{"name": "Domain Admins", "high_value": True,
                        "members": ["bob"]}],
            "computers": ["WS01"],
            "permissions": [{"from": "alice", "to": "WS01", "type": "CanRDP"},
                            {"from": "WS01", "to": "bob", "type": "HasSession"}]}
    base.update(kw)
    return parse_environment(base)


class ModelTests(unittest.TestCase):
    def test_shorthand_members_expand(self):
        e = env()
        kinds = {(x.source, x.target, x.type) for x in e.edges}
        self.assertIn(("bob", "Domain Admins", "MemberOf"), kinds)
        self.assertEqual(e.targets(), ["Domain Admins"])
        self.assertEqual(sorted(e.sources()), ["alice", "bob"])

    def test_canonical_form_and_case_insensitive_resolve(self):
        e = parse_environment({
            "nodes": [{"id": "Alice", "type": "user"},
                      {"id": "DA", "type": "group", "high_value": True}],
            "edges": [{"source": "alice", "target": "da", "type": "MemberOf"}]})
        self.assertEqual(e.resolve("ALICE"), "Alice")
        self.assertEqual(e.edges[0].source, "Alice")

    def test_unknown_node_rejected(self):
        with self.assertRaises(ModelError):
            env(permissions=[{"from": "alice", "to": "ghost",
                              "type": "CanRDP"}])

    def test_unknown_edge_type_rejected(self):
        with self.assertRaises(ModelError):
            env(permissions=[{"from": "alice", "to": "bob",
                              "type": "MindControl"}])

    def test_duplicate_node_rejected(self):
        with self.assertRaises(ModelError):
            parse_environment({"users": ["alice", "alice"]})

    def test_self_loop_rejected(self):
        with self.assertRaises(ModelError):
            env(permissions=[{"from": "alice", "to": "alice",
                              "type": "GenericAll"}])

    def test_bad_weight_rejected(self):
        with self.assertRaises(ModelError):
            env(permissions=[{"from": "alice", "to": "bob",
                              "type": "GenericAll", "weight": 0}])

    def test_duplicate_edges_deduped(self):
        e = env(permissions=[{"from": "alice", "to": "bob",
                              "type": "GenericAll"}] * 3)
        self.assertEqual(len([x for x in e.edges if x.type == "GenericAll"]), 1)

    def test_owned_sources_take_precedence(self):
        e = parse_environment({
            "nodes": [{"id": "alice", "type": "user", "owned": True},
                      {"id": "bob", "type": "user"}],
            "edges": []})
        self.assertEqual(e.sources(), ["alice"])

    def test_explicit_targets_override(self):
        e = env(targets=["WS01"])
        self.assertEqual(e.targets(), ["WS01"])

    def test_without_removes_incident_edges(self):
        e = env().without(remove_nodes=["WS01"])
        self.assertNotIn("WS01", e.nodes)
        self.assertTrue(all("WS01" not in (x.source, x.target)
                            for x in e.edges))


if __name__ == "__main__":
    unittest.main()

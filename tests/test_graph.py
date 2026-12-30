import unittest

from graphhound.graph import DiGraph, choke_points, exposure, path_nodes
from graphhound.model import parse_environment


def diamond():
    # a -> b -> d (cheap), a -> c -> d (expensive), a -> d direct pricey
    return parse_environment({
        "nodes": [{"id": n, "type": "user"} for n in "abc"] +
                 [{"id": "d", "type": "group", "high_value": True}],
        "edges": [
            {"source": "a", "target": "b", "type": "MemberOf", "weight": 1},
            {"source": "b", "target": "d", "type": "MemberOf", "weight": 1},
            {"source": "a", "target": "c", "type": "CanRDP", "weight": 5},
            {"source": "c", "target": "d", "type": "CanRDP", "weight": 5},
            {"source": "a", "target": "d", "type": "CanRDP", "weight": 9},
        ]})


class GraphTests(unittest.TestCase):
    def test_dijkstra_prefers_cheap_route(self):
        g = DiGraph(diamond())
        path = g.shortest_path("a", "d", weighted=True)
        self.assertEqual(path_nodes(path), ["a", "b", "d"])

    def test_bfs_prefers_fewest_hops(self):
        g = DiGraph(diamond())
        path = g.shortest_path("a", "d", weighted=False)
        self.assertEqual(path_nodes(path), ["a", "d"])

    def test_unreachable_returns_none(self):
        g = DiGraph(diamond())
        self.assertIsNone(g.shortest_path("d", "a"))

    def test_all_paths_enumerates_and_sorts(self):
        g = DiGraph(diamond())
        paths, truncated = g.all_paths("a", "d")
        self.assertEqual(len(paths), 3)
        self.assertFalse(truncated)
        self.assertEqual(len(paths[0]), 1)

    def test_all_paths_respects_limit_and_depth(self):
        g = DiGraph(diamond())
        paths, truncated = g.all_paths("a", "d", limit=2)
        self.assertEqual(len(paths), 2)
        self.assertTrue(truncated)
        paths, _ = g.all_paths("a", "d", max_depth=1)
        self.assertEqual(len(paths), 1)

    def test_count_shortest_paths_sigma(self):
        e = parse_environment({
            "nodes": [{"id": n, "type": "other"} for n in "abcd"],
            "edges": [{"source": s, "target": t, "type": "MemberOf"}
                      for s, t in [("a", "b"), ("a", "c"),
                                   ("b", "d"), ("c", "d")]]})
        dist, sigma = DiGraph(e).count_shortest_paths("a")
        self.assertEqual(dist["d"], 2)
        self.assertEqual(sigma["d"], 2)

    def test_betweenness_line_graph(self):
        e = parse_environment({
            "nodes": [{"id": n, "type": "other"} for n in "abcd"],
            "edges": [{"source": s, "target": t, "type": "MemberOf"}
                      for s, t in [("a", "b"), ("b", "c"), ("c", "d")]]})
        cent = DiGraph(e).betweenness()
        self.assertEqual(cent["a"], 0.0)
        self.assertGreater(cent["b"], 0)
        self.assertAlmostEqual(cent["b"], cent["c"])

    def test_exposure(self):
        exp = exposure(diamond(), sources=["a", "b"], targets=["d"])
        self.assertIsNotNone(exp["a"]["d"])
        self.assertIsNotNone(exp["b"]["d"])


class ChokeTests(unittest.TestCase):
    def test_choke_ranks_critical_node_first(self):
        # Every route to DA funnels through "bridge".
        e = parse_environment({
            "users": ["u1", "u2"],
            "groups": [{"name": "bridge"}, {"name": "side"},
                       {"name": "DA", "high_value": True}],
            "permissions": [
                {"from": "u1", "to": "bridge", "type": "MemberOf"},
                {"from": "u2", "to": "bridge", "type": "MemberOf"},
                {"from": "u1", "to": "side", "type": "MemberOf"},
                {"from": "bridge", "to": "DA", "type": "GenericAll"},
            ]})
        result = choke_points(e, top=5)
        self.assertEqual(result["reachable_pairs"], 2)
        self.assertEqual(result["nodes"][0]["node"], "bridge")
        self.assertEqual(result["nodes"][0]["pairs_broken"], 2)
        self.assertEqual(result["edges"][0]["pairs_broken"], 2)

    def test_choke_cost_increase_on_reroute(self):
        result = choke_points(diamond(), sources=["a"], targets=["d"],
                              top=5)
        b_row = [r for r in result["nodes"] if r["node"] == "b"][0]
        self.assertEqual(b_row["pairs_broken"], 0)
        self.assertEqual(b_row["cost_increase"], 7.0)  # 2 -> 9 direct


if __name__ == "__main__":
    unittest.main()

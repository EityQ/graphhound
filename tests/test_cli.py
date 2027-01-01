import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from graphhound.cli import main
from graphhound.generate import generate
from graphhound.model import load_environment, parse_environment

EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples",
                       "corp.json")


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_example_dataset_loads_and_has_exposure(self):
        env = load_environment(EXAMPLE)
        self.assertIn("Domain Admins", env.targets())
        code, out, _ = run(["analyze", EXAMPLE, "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertGreater(data["reachable_pairs"], 0)
        self.assertTrue(data["choke_nodes"])

    def test_paths_command(self):
        code, out, _ = run(["paths", EXAMPLE, "--from", "mallory",
                            "--to", "Domain Admins"])
        self.assertEqual(code, 0)
        self.assertIn("Helpdesk", out)

    def test_paths_unreachable_exit_1(self):
        code, out, _ = run(["paths", EXAMPLE, "--from", "Domain Admins",
                            "--to", "mallory"])
        self.assertEqual(code, 1)

    def test_paths_all_json(self):
        code, out, _ = run(["paths", EXAMPLE, "--from", "bob",
                            "--to", "Domain Admins", "--all",
                            "--max-depth", "10", "--json"])
        self.assertEqual(code, 0)
        self.assertGreaterEqual(len(json.loads(out)["paths"]), 1)

    def test_choke_json(self):
        code, out, _ = run(["choke", EXAMPLE, "--top", "3", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data["nodes"]), 3)
        self.assertGreater(data["nodes"][0]["pairs_broken"], 0)

    def test_whatif_remove_edge(self):
        code, out, _ = run(["whatif", EXAMPLE, "--remove-edge",
                            "SRV-APP01->svc_backup", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertGreater(data["pairs_broken"], 0)
        self.assertLess(data["after"]["reachable_pairs"],
                        data["before"]["reachable_pairs"])

    def test_whatif_remove_node(self):
        code, out, _ = run(["whatif", EXAMPLE, "--remove-node",
                            "IT Support"])
        self.assertEqual(code, 0)
        self.assertIn("pair(s) broken", out)

    def test_missing_file_exit_1(self):
        code, _, err = run(["analyze", "/nonexistent/nope.json"])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)

    def test_unknown_node_exit_1(self):
        code, _, err = run(["paths", EXAMPLE, "--from", "ghost",
                            "--to", "Domain Admins"])
        self.assertEqual(code, 1)
        self.assertIn("unknown node", err)

    def test_no_command_exit_2(self):
        code, _, _ = run([])
        self.assertEqual(code, 2)

    def test_gen_deterministic_and_valid(self):
        a, b = generate(seed=7), generate(seed=7)
        self.assertEqual(a, b)
        env = parse_environment(a)
        self.assertIn("Domain Admins", env.targets())

    def test_gen_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "lab.json")
            code, out, _ = run(["gen", "--seed", "3", "--out", path])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(path))
            load_environment(path)


class MaxCostTests(unittest.TestCase):
    """--max-cost filter on the paths command.

    Synthetic graph with two routes alice -> Domain Admins:
    via mid (cost 2.0) and direct (cost 5.0).
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env_file = os.path.join(self.tmp.name, "env.json")
        with open(self.env_file, "w", encoding="utf-8") as fh:
            json.dump({
                "nodes": [
                    {"id": "alice", "type": "user"},
                    {"id": "mid", "type": "group"},
                    {"id": "Domain Admins", "type": "group",
                     "high_value": True},
                ],
                "edges": [
                    {"source": "alice", "target": "mid",
                     "type": "MemberOf", "weight": 1.0},
                    {"source": "mid", "target": "Domain Admins",
                     "type": "MemberOf", "weight": 1.0},
                    {"source": "alice", "target": "Domain Admins",
                     "type": "GenericAll", "weight": 5.0},
                ],
            }, fh)

    def tearDown(self):
        self.tmp.cleanup()

    def paths(self, *extra):
        return run(["paths", self.env_file, "--from", "alice",
                    "--to", "Domain Admins"] + list(extra))

    def test_max_cost_filters_all_paths(self):
        code, out, _ = self.paths("--all", "--max-cost", "3", "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual([p["cost"] for p in data["paths"]], [2.0])

    def test_max_cost_boundary_equal_included(self):
        code, out, _ = self.paths("--all", "--max-cost", "2", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["paths"]), 1)
        code, out, _ = self.paths("--max-cost", "2")
        self.assertEqual(code, 0)
        self.assertIn("weighted cost 2.0", out)

    def test_max_cost_excludes_shortest_path(self):
        code, out, _ = self.paths("--max-cost", "1.5")
        self.assertEqual(code, 1)
        self.assertIn("no path from alice to Domain Admins "
                      "with cost <= 1.5", out)

    def test_max_cost_json_reports_filter(self):
        code, out, _ = self.paths("--max-cost", "1.5", "--json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["max_cost"], 1.5)
        self.assertIsNone(data["path"])
        code, out, _ = self.paths("--all", "--max-cost", "10", "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["max_cost"], 10.0)
        self.assertEqual(sorted(p["cost"] for p in data["paths"]),
                         [2.0, 5.0])

    def test_max_cost_invalid_values_exit_2(self):
        for bad in ("0", "-1", "abc", "nan", "inf"):
            with self.subTest(value=bad):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    with self.assertRaises(SystemExit) as ctx:
                        main(["paths", self.env_file, "--from", "alice",
                              "--to", "Domain Admins",
                              "--max-cost", bad])
                self.assertEqual(ctx.exception.code, 2)
                self.assertIn("--max-cost", err.getvalue())


if __name__ == "__main__":
    unittest.main()

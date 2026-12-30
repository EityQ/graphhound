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


if __name__ == "__main__":
    unittest.main()

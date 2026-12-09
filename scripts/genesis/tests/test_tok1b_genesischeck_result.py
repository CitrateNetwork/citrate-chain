"""Tests for scripts/genesis/tok1b_genesischeck_result.py (run: python3 -m unittest discover -s scripts/genesis/tests)."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tok1b_genesischeck_result as g  # noqa: E402

# The same vector core/economics tok1b.rs pins (the_book_hash_is_canonical_and_excludes_the_state_dump).
VECTOR = (
    '{"profile":"tok1b","format":"tok1b-genesis-alloc/4","contracts":{"Treasury":'
    '"0x00000000000000000000000000000000000000e1","EntryPoint":"0x00000000000000000000000000000000000000c3"},'
    '"team_vesting":{"start":1800000000,"beneficiary":"0x01"},"accounts":[{"address":"0x01"}],"validators":[]}'
)
VECTOR_BOOK = "6cb7c0e4b6e14a79f92537578e2c72c50e42dd7d171f1b5bb79b4298b647aa57"
COMMIT = "84ead25b6853e77a367de810eb76c4060d68fc05"
ROOT = "0x" + "ab" * 32


class BookHash(unittest.TestCase):
    def test_matches_the_rust_vector(self):
        self.assertEqual(g.book_sha256(VECTOR.encode()), VECTOR_BOOK)

    def test_ignores_the_state_dump_and_key_order(self):
        v = json.loads(VECTOR)
        v["accounts"].append({"address": "0x02"})
        reordered = json.dumps(dict(reversed(list(v.items()))), indent=2).encode()
        self.assertEqual(g.book_sha256(reordered), VECTOR_BOOK)
        v["team_vesting"]["start"] += 1
        self.assertNotEqual(g.book_sha256(json.dumps(v).encode()), VECTOR_BOOK)


class Render(unittest.TestCase):
    def kv(self, text):
        return dict(l.split("=", 1) for l in text.splitlines() if l and not l.startswith("#"))

    def test_pass_has_every_key_the_builder_reads(self):
        text, ok = g.render(VECTOR.encode(), {"checks": 61, "failures": 0, "failed": ""}, COMMIT, ROOT)
        self.assertTrue(ok)
        kv = self.kv(text)
        self.assertEqual(kv["schema"], "1")
        self.assertEqual(kv["alloc_sha256"], hashlib.sha256(VECTOR.encode()).hexdigest())
        self.assertEqual(kv["book_sha256"], VECTOR_BOOK)
        self.assertEqual(kv["script_commit"], COMMIT)
        self.assertEqual(kv["state_root"], ROOT)
        self.assertEqual((kv["checks"], kv["failures"], kv["result"]), ("61", "0", "PASS"))

    def test_failures_or_no_checks_are_a_fail_on_record(self):
        text, ok = g.render(VECTOR.encode(), {"checks": 61, "failures": 2, "failed": "a; b"}, COMMIT, ROOT)
        self.assertFalse(ok)
        self.assertEqual(self.kv(text)["result"], "FAIL")
        self.assertIn("# failed: a; b", text)
        _, ok = g.render(VECTOR.encode(), {"checks": 0, "failures": 0}, COMMIT, ROOT)
        self.assertFalse(ok)

    def test_malformed_counts_are_refused(self):
        for bad in ({"checks": "61", "failures": 0}, {"checks": 1}, {"checks": -1, "failures": 0}):
            with self.assertRaises(g.Fail):
                g.render(VECTOR.encode(), bad, COMMIT, ROOT)


class StateRootAndMinimum(unittest.TestCase):
    """REVIEWER-X on #566: the PASS names the checked block-0 state root; a run with fewer
    checks than the ceremony checklist's minimum is a FAIL."""

    def test_a_malformed_state_root_is_refused(self):
        for bad in ("", "0x12", "ab" * 32, "0x" + "AB" * 32):
            with self.assertRaises(g.Fail):
                g.render(VECTOR.encode(), {"checks": 61, "failures": 0}, COMMIT, bad)

    def test_fewer_checks_than_the_minimum_is_a_fail(self):
        text, ok = g.render(VECTOR.encode(), {"checks": 60, "failures": 0}, COMMIT, ROOT, min_checks=61)
        self.assertFalse(ok)
        self.assertIn("result=FAIL", text)
        self.assertIn("below the checklist minimum 61", text)
        _, ok = g.render(VECTOR.encode(), {"checks": 61, "failures": 0}, COMMIT, ROOT, min_checks=61)
        self.assertTrue(ok)


class Commit(unittest.TestCase):
    def test_dirty_sources_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: subprocess.run(["git", "-C", d, *a], check=True, capture_output=True)
            run("init", "-q")
            p = Path(d) / "scripts/genesis/tok1b_genesischeck_result.py"
            p.parent.mkdir(parents=True)
            p.write_text("v1\n")
            run("add", "-A")
            run("-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "commit", "-qm", "t")
            self.assertEqual(len(g.script_commit(Path(d))), 40)
            p.write_text("v2\n")
            with self.assertRaises(g.Fail):
                g.script_commit(Path(d))
            p.write_text("v1\n")
            self.assertEqual(len(g.script_commit(Path(d))), 40)
            # REVIEWER-X: ANY uncommitted change under contracts/ or scripts/genesis/ is refused,
            # tracked or not, not only the GenesisCheck files.
            for rel in ("contracts/src/Other.sol", "contracts/test/New.t.sol", "scripts/genesis/x.py"):
                q = Path(d) / rel
                q.parent.mkdir(parents=True, exist_ok=True)
                q.write_text("new\n")
                with self.assertRaises(g.Fail, msg=rel):
                    g.script_commit(Path(d))
                q.unlink()
            # Outside those trees it does not matter.
            (Path(d) / "docs.md").write_text("x\n")
            self.assertEqual(len(g.script_commit(Path(d))), 40)


if __name__ == "__main__":
    unittest.main()

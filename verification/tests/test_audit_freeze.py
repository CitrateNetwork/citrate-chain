"""TOK1B A1-4: the audit-freeze tripwire fails on each seeded violation and passes on a clean tree.

Each case builds a throwaway git repo in a temp dir (no network, no signing key: the "signed" tag
carries a signature-shaped block, which is what the offline check can see; real signer
verification runs only when the manifest sets `allowed_signers`).
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_audit_freeze as caf  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SIG = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"
H = "0x" + "ab" * 32


def git(root: Path, *args: str) -> str:
    env = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null", "PATH": "/usr/bin:/bin:/usr/local/bin"}
    out = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env=env, check=True)
    return out.stdout.strip()


class Fixture:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        git(self.root, "init", "-q", "-b", "main")
        git(self.root, "config", "user.email", "t@example.invalid")
        git(self.root, "config", "user.name", "t")
        git(self.root, "config", "commit.gpgsign", "false")
        git(self.root, "config", "tag.gpgsign", "false")
        (self.root / "audits").mkdir()
        (self.root / "frozen").mkdir()
        (self.root / "tests").mkdir()
        (self.root / "frozen/A.sol").write_text("a\n")
        (self.root / "tests/red.t.sol").write_text("t\n")
        self.man = {"freeze": {"tag": "audit-freeze/x", "commit": None, "scope": ["frozen/"]},
                    "allowed_signers": None, "genesis": {"hash": None, "pins": []}}
        self.reg = {"findings": []}
        self.write()
        self.commit("base")

    def write(self) -> None:
        (self.root / "audits/AUDIT_FREEZE.json").write_text(json.dumps(self.man))
        (self.root / "audits/REMEDIATION_REGISTER.json").write_text(json.dumps(self.reg))

    def commit(self, msg: str) -> str:
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", msg)
        return git(self.root, "rev-parse", "HEAD")

    def freeze(self, signed: bool = True) -> str:
        sha = git(self.root, "rev-parse", "HEAD")
        git(self.root, "tag", "-a", "audit-freeze/x", "-m", "freeze\n\n" + (SIG if signed else ""))
        self.man["freeze"]["commit"] = sha
        self.write()
        self.commit("record the freeze commit")
        return sha

    def errs(self, gate: bool = False) -> list[str]:
        return caf.run(self.root, gate)


def row(**kw):
    base = {"id": "TOK1B-AUD-001", "title": "t", "source": "A2-1", "severity": "high", "status": "open"}
    base.update(kw)
    return base


class AuditFreezeTripwire(unittest.TestCase):
    def setUp(self) -> None:
        self.f = Fixture()

    def tearDown(self) -> None:
        self.f.tmp.cleanup()

    def test_clean_unfrozen_tree_passes_check_and_fails_gate(self):
        self.assertEqual(self.f.errs(), [])
        self.assertTrue(any("freeze.commit is null" in e for e in self.f.errs(gate=True)))

    def test_the_committed_files_pass_check(self):
        self.assertEqual(caf.run(REPO, False), [])

    def test_malformed_rows_fail(self):
        self.f.reg["findings"] = [row(id="bad"), row(severity="huge", id="TOK1B-AUD-002"),
                                  row(id="TOK1B-AUD-003", status="fixed", red_test="tests/none.sol", fix_commit="x"),
                                  row(id="TOK1B-AUD-004", status="accepted", accepted_by="lead", evidence="e"),
                                  row(id="TOK1B-AUD-004")]
        self.f.write()
        e = " | ".join(self.f.errs())
        for want in ("id must look like", "severity 'huge'", "red_test that exists", "40-hex fix_commit",
                     "accepted only by the owner", "duplicate id"):
            self.assertIn(want, e)

    def test_open_high_finding_fails_gate_only(self):
        self.f.freeze()
        self.f.reg["findings"] = [row()]
        self.f.write()
        self.assertEqual(self.f.errs(), [])
        self.assertTrue(any("still open" in e for e in self.f.errs(gate=True)))

    def test_fixed_high_with_red_test_passes_gate(self):
        self.f.freeze()
        self.f.reg["findings"] = [row(status="fixed", red_test="tests/red.t.sol::test_x", fix_commit="a" * 40)]
        self.f.write()
        self.f.commit("register")
        self.assertEqual(self.f.errs(gate=True), [])

    def test_unsigned_or_moved_tag_fails(self):
        self.f.freeze(signed=False)
        self.assertTrue(any("annotated, signed tag" in e for e in self.f.errs()))
        self.f.man["freeze"]["commit"] = "b" * 40
        self.f.write()
        self.assertTrue(any("points at" in e for e in self.f.errs()))

    def test_missing_tag_fails(self):
        self.f.man["freeze"]["commit"] = git(self.f.root, "rev-parse", "HEAD")
        self.f.write()
        self.assertTrue(any("not found" in e for e in self.f.errs()))

    def test_post_freeze_change_needs_a_register_trailer(self):
        self.f.freeze()
        (self.f.root / "frozen/A.sol").write_text("b\n")
        self.f.commit("sneak a change in")
        self.assertTrue(any("without a `Remediates" in e for e in self.f.errs()))

    def test_post_freeze_change_naming_an_unknown_id_fails_and_a_known_id_passes(self):
        self.f.freeze()
        (self.f.root / "frozen/A.sol").write_text("b\n")
        self.f.commit("fix\n\nRemediates: TOK1B-AUD-009")
        self.assertTrue(any("not in the register" in e for e in self.f.errs()))
        self.f.reg["findings"] = [row(id="TOK1B-AUD-009", status="fixed", red_test="tests/red.t.sol",
                                      fix_commit=git(self.f.root, "rev-parse", "HEAD"))]
        self.f.write()
        self.f.commit("register the fix")
        self.assertEqual(self.f.errs(), [])

    def test_out_of_scope_change_after_freeze_passes(self):
        self.f.freeze()
        (self.f.root / "tests/red.t.sol").write_text("u\n")
        self.f.commit("test only")
        self.assertEqual(self.f.errs(), [])

    def test_genesis_pin_mismatch_fails_and_match_passes(self):
        (self.f.root / "book.json").write_text(json.dumps({"genesisHash": "0x" + "cd" * 32}))
        (self.f.root / "consts.rs").write_text(f'pub const GENESIS: &str = "{H}";\n')
        self.f.man["genesis"] = {"hash": H, "pins": [{"file": "book.json", "json_path": "genesisHash"},
                                                     {"file": "consts.rs", "regex": r'GENESIS: &str = "(0x[0-9a-f]+)"'}]}
        self.f.write()
        e = self.f.errs()
        self.assertEqual(len(e), 1)
        self.assertIn("book.json has 0xcdcd", e[0])
        (self.f.root / "book.json").write_text(json.dumps({"genesisHash": H}))
        self.assertEqual(self.f.errs(), [])

    def test_pins_without_a_hash_fail(self):
        self.f.man["genesis"] = {"hash": None, "pins": [{"file": "book.json", "json_path": "genesisHash"}]}
        self.f.write()
        self.assertTrue(any("pins are listed" in e for e in self.f.errs()))

    def test_tag_must_follow_the_cv13_convention(self):
        self.f.man["freeze"]["tag"] = "v060-contracts-freeze"
        self.f.write()
        self.assertTrue(any("audit-freeze/<name>" in e for e in self.f.errs()))


if __name__ == "__main__":
    unittest.main()

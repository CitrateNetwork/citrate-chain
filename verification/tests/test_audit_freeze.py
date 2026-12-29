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
        """Tag HEAD. The freeze is the tag; the manifest does not need the commit recorded."""
        sha = git(self.root, "rev-parse", "HEAD")
        git(self.root, "tag", "-a", "audit-freeze/x", "-m", "freeze\n\n" + (SIG if signed else ""))
        return sha

    def edit_frozen(self, msg: str, text: str = "b\n") -> str:
        (self.root / "frozen/A.sol").write_text(text)
        return self.commit(msg)

    def add_row(self, **kw) -> None:
        self.reg["findings"].append(row(**kw))
        self.write()
        self.commit("register " + kw.get("id", "TOK1B-AUD-001"))

    def errs(self, gate: bool = False, **kw) -> list[str]:
        return caf.run(self.root, gate, **kw)


def row(**kw):
    base = {"id": "TOK1B-AUD-001", "title": "t", "source": "A2-1", "severity": "high", "status": "open"}
    base.update(kw)
    return base


def has(errs, text):
    return any(text in e for e in errs)


class AuditFreezeTripwire(unittest.TestCase):
    def setUp(self) -> None:
        self.f = Fixture()

    def tearDown(self) -> None:
        self.f.tmp.cleanup()

    def test_clean_unfrozen_tree_passes_check_and_fails_gate(self):
        self.assertEqual(self.f.errs(), [])
        g = self.f.errs(gate=True)
        self.assertTrue(has(g, "no active freeze tag"))
        self.assertTrue(has(g, "allowed_signers is null"))

    def test_the_committed_files_pass_check(self):
        self.assertEqual(caf.run(REPO, False), [])

    def test_malformed_rows_fail(self):
        self.f.reg["findings"] = [row(id="bad"), row(severity="huge", id="TOK1B-AUD-002"),
                                  row(id="TOK1B-AUD-003", status="fixed", red_test="tests/none.sol", fix_commit="x"),
                                  row(id="TOK1B-AUD-004", status="accepted", severity="info", accepted_by="lead", evidence="e"),
                                  row(id="TOK1B-AUD-004")]
        self.f.write()
        e = " | ".join(self.f.errs())
        for want in ("id must look like", "severity 'huge'", "red_test that exists", "40-hex fix_commit",
                     "accepted only by the owner", "duplicate id"):
            self.assertIn(want, e)

    def test_open_high_finding_fails_gate_only(self):
        self.f.add_row()
        self.f.freeze()
        self.assertEqual(self.f.errs(), [])
        self.assertTrue(has(self.f.errs(gate=True), "still open"))

    def test_fixed_high_does_not_block_the_gate(self):
        self.f.add_row(status="fixed", red_test="tests/red.t.sol::test_x", fix_commit="a" * 40)
        self.f.freeze()
        g = self.f.errs(gate=True)
        self.assertFalse(has(g, "still open") or has(g, "no active freeze"))

    def test_unsigned_or_moved_tag_fails(self):
        self.f.freeze(signed=False)
        self.assertTrue(has(self.f.errs(), "annotated, signed tag"))
        self.f.man["freeze"]["commit"] = "b" * 40
        self.f.write()
        self.assertTrue(has(self.f.errs(), "points at"))

    def test_missing_tag_fails(self):
        self.f.man["freeze"]["commit"] = git(self.f.root, "rev-parse", "HEAD")
        self.f.write()
        self.assertTrue(has(self.f.errs(), "not found"))

    def test_post_freeze_change_needs_a_register_trailer(self):
        self.f.freeze()
        self.f.edit_frozen("sneak a change in")
        self.assertTrue(has(self.f.errs(), "without a `Remediates"))

    def test_trailer_must_name_a_row_that_predates_the_commit(self):
        self.f.freeze()
        self.f.edit_frozen("fix\n\nRemediates: TOK1B-AUD-009")
        self.assertTrue(has(self.f.errs(), "not in the register before that commit"))

    def test_row_registered_first_then_fix_passes(self):
        self.f.freeze()
        self.f.add_row(id="TOK1B-AUD-009")
        self.f.edit_frozen("fix\n\nRemediates: TOK1B-AUD-009")
        self.assertEqual(self.f.errs(), [])

    def test_dodge_self_issued_row_in_the_same_commit_fails(self):
        self.f.freeze()
        self.f.reg["findings"] = [row(id="TOK1B-AUD-010", severity="info", status="open")]
        self.f.write()
        self.f.edit_frozen("fix\n\nRemediates: TOK1B-AUD-010")
        self.assertTrue(has(self.f.errs(), "not in the register before that commit"))

    def test_dodge_citing_an_accepted_row_fails(self):
        self.f.freeze()
        self.f.add_row(id="TOK1B-AUD-011", severity="info", status="accepted", accepted_by="owner", evidence="e")
        self.f.edit_frozen("change\n\nRemediates: TOK1B-AUD-011")
        self.assertTrue(has(self.f.errs(), "not open or fixed"))

    def test_dodge_nulling_or_renaming_the_freeze_at_head_fails(self):
        self.f.freeze()
        self.f.man["freeze"]["tag"] = "audit-freeze/other"
        self.f.write()
        self.f.edit_frozen("reopen")
        e = self.f.errs()
        self.assertTrue(has(e, "manifest at HEAD names"))
        self.assertTrue(has(e, "without a `Remediates"))

    def test_dodge_shrinking_the_scope_fails(self):
        self.f.freeze()
        self.f.man["freeze"]["scope"] = ["elsewhere/"]
        self.f.write()
        self.f.edit_frozen("reopen")
        e = self.f.errs()
        self.assertTrue(has(e, "dropped frozen paths"))
        self.assertTrue(has(e, "without a `Remediates"))

    def test_editing_the_checker_after_the_freeze_needs_a_trailer(self):
        self.f.freeze()
        (self.f.root / "verification").mkdir()
        (self.f.root / "verification/check_audit_freeze.py").write_text("print('ok')\n")
        self.f.commit("weaken the checker")
        self.assertTrue(has(self.f.errs(), "without a `Remediates"))

    def test_out_of_scope_change_after_freeze_passes(self):
        self.f.freeze()
        (self.f.root / "tests/red.t.sol").write_text("u\n")
        self.f.commit("test only")
        self.assertEqual(self.f.errs(), [])

    def test_freeze_off_the_branch_fails_unless_allowed(self):
        git(self.f.root, "checkout", "-q", "-b", "side")
        (self.f.root / "side.txt").write_text("s\n")
        self.f.commit("side")
        self.f.freeze()
        git(self.f.root, "checkout", "-q", "main")
        self.assertTrue(has(self.f.errs(), "not an ancestor"))
        self.assertFalse(has(self.f.errs(allow_unrelated=True), "not an ancestor"))

    def test_head_override_limits_the_history_checked(self):
        self.f.freeze()
        good = git(self.f.root, "rev-parse", "HEAD")
        self.f.edit_frozen("unregistered change")
        self.assertTrue(has(self.f.errs(), "without a `Remediates"))
        self.assertEqual(self.f.errs(head=good), [])

    def test_genesis_coverage_flags_a_deployed_contract_outside_scope(self):
        (self.f.root / "contracts/src/x").mkdir(parents=True)
        (self.f.root / "contracts/src/x/Foo.sol").write_text("pragma solidity ^0.8.0;\ncontract Foo {}\n")
        (self.f.root / "spec.sol").write_text("bytes memory c = type(Foo).creationCode;\n")
        self.f.man["genesis"]["deploy_specs"] = ["spec.sol"]
        self.f.write()
        self.assertTrue(has(self.f.errs(), "deploys Foo (contracts/src/x/Foo.sol), outside freeze.scope"))
        self.f.man["freeze"]["scope"].append("contracts/src/x/")
        self.f.write()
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
        self.assertTrue(has(self.f.errs(), "pins are listed"))

    def test_tag_must_follow_the_cv13_convention(self):
        self.f.man["freeze"]["tag"] = "v060-contracts-freeze"
        self.f.write()
        self.assertTrue(has(self.f.errs(), "audit-freeze/<name>"))


if __name__ == "__main__":
    unittest.main()

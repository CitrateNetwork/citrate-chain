"""The root address book (contracts/addresses/40204.json) is the TOK1B root book.

The TOK1B network cut (scripts/genesis/tok1b/network_cut.py) writes it from the final genesis run.
Every consumer reads it, and citrate-core takes it only in the TOK1B shape core#1680 (CUTOVER B-13)
recognises: scripts/sync-addresses.py, network-profile.py check_book and src-tauri addresses.rs.
These tests restate those rules on the committed file, so a book core would refuse fails here
first (go-day runbook F2 step c):

  * `regenerator` == contracts/script/DeployTok1bGenesis.s.sol (the marker), chainId 40204;
  * chainName, deployer, contracts, genesis present; no aaStack section;
  * every value in contracts and genesis is a 20-byte address (check_book);
  * the names core reads from a TOK1B book present and non-zero, exactly one *Paymaster*;
  * none of the r1007-only contracts;
  * genesisHash is the compiled TOK1B genesis (core/consensus/src/tok1b_cut.rs), and the book
    equals the generator's output for the recorded run (`network_cut.py check`).
The r1007 root book is archived at contracts/addresses/r1007/40204.root.json (test_root_book.py).
"""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BOOK = ROOT / "contracts" / "addresses" / "40204.json"
CUT = ROOT / "core" / "consensus" / "src" / "tok1b_cut.rs"
ADDR = re.compile(r"0x[0-9a-fA-F]{40}")
TOK1B_REGENERATOR = "contracts/script/DeployTok1bGenesis.s.sol"
# core#1680 scripts/sync-addresses.py TOK1B_REQUIRED and R1007_ONLY.
CORE_TOK1B_REQUIRED = ["MemberSBTv2", "AttestorRegistry", "ValidatorRegistryV2", "PQAccountFactory", "PQAccount",
                       "EntryPoint", "ModelRegistry"]
R1007_ONLY = ["CitrateMemberSBT", "MembershipStakeVault", "ValidatorRegistry", "CitrateWalletFactory",
              "ContributionAccounting", "CitratePaymaster", "SkillRegistry"]


def compiled_genesis() -> str:
    src = CUT.read_text()
    m = re.search(r"pub const GENESIS: \[u8; 32\] = \[([^\]]*)\];", src)
    assert m, "tok1b_cut.rs has no GENESIS"
    return "0x" + "".join(f"{int(b, 16):02x}" for b in m.group(1).split(",") if b.strip())


class Tok1bRootBook(unittest.TestCase):
    def setUp(self):
        self.book = json.loads(BOOK.read_text())

    def test_is_a_tok1b_root_book_core_takes(self):
        b = self.book
        self.assertEqual(b.get("regenerator"), TOK1B_REGENERATOR)
        self.assertEqual(b.get("chainId"), 40204)
        for k in ("chainName", "deployer", "contracts", "genesis"):
            self.assertIn(k, b)
        self.assertNotIn("aaStack", b)
        self.assertTrue(ADDR.fullmatch(b["deployer"]))
        for section in ("contracts", "genesis"):
            for name, a in b[section].items():
                self.assertTrue(isinstance(a, str) and ADDR.fullmatch(a), f"{section}.{name} = {a!r}")
        for name in CORE_TOK1B_REQUIRED:
            self.assertIn(name, b["contracts"])
            self.assertNotEqual(int(b["contracts"][name], 16), 0, name)
        paymasters = [n for n in b["contracts"] if "paymaster" in n.lower()]
        self.assertEqual(len(paymasters), 1, paymasters)
        self.assertEqual([n for n in R1007_ONLY if n in b["contracts"]], [])

    def test_keeps_the_fields_consumers_read(self):
        b = self.book
        self.assertTrue(b["rpcUrl"].startswith("https://"))
        self.assertTrue(b["explorerUrl"].startswith("https://"))
        self.assertEqual(b["governance"]["GOVERNANCE"], b["contracts"]["GovernanceTimelock"])
        self.assertEqual(b["governance"]["GUARDIAN"], b["accounts"]["role:Guardian"])
        # The TOK1B precompile set: r1007's minus the retired pairing verifier 0x0108, plus the
        # post-quantum pair 0x0123 / 0x0131 (core/execution/src/precompiles/mod.rs).
        r1007 = json.loads((ROOT / "contracts/addresses/r1007/40204.root.json").read_text())["precompiles"]
        want = {k: v for k, v in r1007.items() if int(v, 16) != 0x108}
        want["Mldsa65Verify"] = "0x" + "00" * 18 + "0123"
        want["StarkVerify"] = "0x" + "00" * 18 + "0131"
        self.assertEqual(b["precompiles"], want)
        src = (ROOT / "core/execution/src/precompiles/mod.rs").read_text()
        self.assertIn("verify::addresses::INFERENCE_PROOF_VERIFY, // 0x0108", src)
        self.assertIn("mldsa65::MLDSA65_VERIFY,    // 0x0123", src)
        self.assertIn("stark_verify::STARK_VERIFY, // 0x0131", src)

    def test_names_the_compiled_tok1b_genesis(self):
        self.assertEqual(self.book["genesisHash"], compiled_genesis())

    def test_equals_the_generator_output_for_the_recorded_run(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts/genesis/tok1b/network_cut.py"), "check",
                            "--final", str(ROOT / "core/economics/assets/tok1b")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)


if __name__ == "__main__":
    unittest.main()

"""Tests for scripts/genesis/tok1b/network_cut.py (run: python3 -m unittest discover -s scripts/genesis/tests).

A synthetic final run (every cross-checked value consistent) is written to a temp dir; the tool's
ROOT is pointed at another temp dir, so nothing in the checkout is touched.
"""
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("network_cut", HERE / "tok1b" / "network_cut.py")
nc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nc)

G = "0x" + "30" * 32
ROOT_HASH = "0x" + "0b" * 32
POOL = "0x000000000000000000000000000000c17a7ee001"


def a(n):
    return "0x" + f"{n:02x}" * 20


def book_doc(contracts, **over):
    b = {"chainId": 40204, "chainName": "Citrate Network", "deployer": "0x00000000000000000000000000000000000ce2e0",
         "regenerator": "contracts/script/DeployTok1bGenesis.s.sol", "comment": "TOK1B block-0 book (X22 shape).",
         "contracts": contracts,
         "genesis": {"ArachnidDeterministicDeployer": "0x4e59b44847b379578588920cA78FbF26c0B4956C", "keepProfile": "soak"}}
    b.update(over)
    return b


def write_run(d: Path, **over):
    alloc = json.dumps({"format": "tok1b-genesis-alloc/4", "inputs_status": "final",
                        "genesis_timestamp": 1796932056, "accounts": []}).encode()
    contracts = {"ValidatorRegistryV2": a(1), "MemberSBTv2": a(2), "EntryPoint": a(3), "PQAccountFactory": a(4),
                 "Treasury": a(5), "PQAccount": a(6), "AttestorRegistry": a(7), "ModelRegistry": a(8),
                 "Paymaster": a(9), "GovernanceTimelock": a(0x0a)}
    holders = {f"producer:{i}": a(0x10 + i) for i in range(7)}
    holders.update({"role:FLCoordinator": a(0x20), "role:FLCommitter": a(0x21), "role:InitialAttestor": a(0x22),
                    "role:Guardian": a(0x23)})
    tables = {"format": "tok1b-genesis-tables/1", "chain_id": 40204, "genesis_hash": G,
              "TOK1B_HARDENED_GENESES": [[40204, G]], "TOK1B_GENESIS_HASH_RECORDERS": [[40204, G, a(1)]],
              "TOK1B_MEMBERSHIP_MINT": a(2), "TOK1B_ENTRY_POINT": a(3),
              "TOK1B_EMISSION_PROFILE_D1": {"validator_registry_v2": a(1), "emission_pool_holder": POOL},
              "PRODUCER_COINBASES": [[i, a(0x10 + i)] for i in range(7)],
              "TOK1B_SYSTEM_TABLES": [{"chain_id": 40204, "genesis_hash": G, "factory": a(4), "entry_point": a(3),
                                       "exempt_holders": [POOL]}]}
    files = {
        "builder-1.txt": (f"ALLOC_STATE_ROOT={ROOT_HASH}\nBUILDER_ACCEPTED accounts=59\nGENESIS_TIMESTAMP=1796932056\n"
                          f"TOK1B_DRYRUN_GENESIS={G}\nTABLES={json.dumps(tables)}\n").encode(),
        "tok1b-alloc.json": alloc,
        "tok1b-genesischeck.result": (f"schema=1\nalloc_sha256={hashlib.sha256(alloc).hexdigest()}\n"
                                      f"book_sha256={'ab' * 32}\nscript_commit={'cd' * 20}\n"
                                      f"state_root={ROOT_HASH}\nchecks=237\nfailures=0\nresult=PASS\n").encode(),
        "pins.json": json.dumps({
            "PQAccount": {"len": 10, "full_keccak": "0x" + "11" * 32, "masked_keccak": "0x" + "11" * 32, "immutables": []},
            "PQAccountFactory": {"len": 11, "full_keccak": "0x" + "12" * 32, "masked_keccak": "0x" + "12" * 32,
                                 "immutables": []},
            "Treasury": {"len": 12, "full_keccak": "0x" + "13" * 32, "masked_keccak": "0x" + "14" * 32,
                         "immutables": [["owner", 7]]}}).encode(),
        "book.json": json.dumps(book_doc(contracts)).encode(),
        "holders-out.json": json.dumps(holders).encode(),
        "prior-r1007.json": json.dumps({"schema": "tok1b-nonce-floor-snapshot/1", "chain_id": 40204,
                                        "genesis": "0x" + "cf" * 32, "head_height": 5, "head_hash": "0x" + "01" * 32,
                                        "accounts": [{"address": a(0x40), "nonce": 3, "has_code": False}]}).encode(),
        "bootnodes.txt": ("noise_" + "f3" * 32 + "@boot1.citrate.ai:30303\n").encode(),
        "LABEL": b"REHEARSAL synthetic\n",
    }
    files.update(over)
    for name, raw in files.items():
        if raw is not None:
            (d / name).write_bytes(raw)


class NetworkCut(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.run_dir, self.root = base / "run", base / "root"
        self.run_dir.mkdir()
        self.root.mkdir()
        self.old_root = nc.ROOT
        nc.ROOT = self.root
        (self.root / "consensus").mkdir()
        (self.root / nc.TRANSFERS_RESULT).write_text("schema=1\nfailures=0\nresult=PASS\n")

    def tearDown(self):
        nc.ROOT = self.old_root
        self.tmp.cleanup()

    def test_apply_then_check_round_trips_and_check_sees_a_hand_edit(self):
        write_run(self.run_dir)
        self.assertEqual(nc.main(["apply", "--final", str(self.run_dir)]), 0)
        self.assertEqual(nc.main(["check", "--final", str(self.run_dir)]), 0)
        cut = (self.root / nc.OUT_CONSENSUS).read_text()
        self.assertIn("pub const PLACEHOLDER: bool = true;", cut)
        self.assertIn("pub const GENESIS_TIMESTAMP: u64 = 1796932056;", cut)
        self.assertIn("[0x30, 0x30", cut)
        econ = (self.root / nc.OUT_ECONOMICS).read_text()
        self.assertIn('ContractPin { name: "Treasury", len: 12', econ)
        self.assertIn('ImmutableRef { name: "owner", offset: 7 }', econ)
        self.assertIn('include_str!("../assets/tok1b/prior-r1007.json")', econ)
        self.assertNotIn('name: "PQAccount"', econ)
        book = json.loads((self.root / nc.OUT_BOOK).read_text())
        self.assertEqual(nc.OUT_BOOK, "contracts/addresses/40204.json")
        self.assertEqual(book["genesisHash"], G)
        # core#1680 TOK1B root book shape: the marker, no aaStack, genesis holds addresses only.
        self.assertEqual(book["regenerator"], "contracts/script/DeployTok1bGenesis.s.sol")
        self.assertNotIn("aaStack", book)
        self.assertEqual(book["keepProfile"], "soak")
        self.assertNotIn("keepProfile", book["genesis"])
        # Fields consumers read (REVIEWER-C4 item 2): rpcUrl, explorerUrl, precompiles, governance.
        self.assertEqual(book["rpcUrl"], "https://rpc.citrate.ai")
        self.assertEqual(book["explorerUrl"], "https://explorer.citrate.ai")
        self.assertEqual(book["precompiles"]["StarkVerify"], "0x0000000000000000000000000000000000000131")
        self.assertNotIn("InferenceProofVerify", book["precompiles"])
        self.assertEqual(book["governance"], {"GOVERNANCE": a(0x0a), "GUARDIAN": a(0x23)})
        self.assertEqual(book["accounts"]["role:FLCoordinator"], a(0x20))
        self.assertIn('genesis_profile = "tok1b"', (self.root / nc.OUT_CONFIG).read_text())
        p = self.root / nc.OUT_CONSENSUS
        p.write_text(p.read_text().replace("1796932056", "1796932057"))
        self.assertEqual(nc.main(["check", "--final", str(self.run_dir)]), 1)

    def test_the_committed_assets_are_the_run_and_re_check_from_themselves(self):
        write_run(self.run_dir)
        self.assertEqual(nc.main(["apply", "--final", str(self.run_dir)]), 0)
        assets = self.root / nc.ASSETS
        for name in ("builder-1.txt", "tok1b-alloc.json", "prior-r1007.json", "LABEL", "bootnodes.txt"):
            self.assertEqual((assets / name).read_bytes(), (self.run_dir / name).read_bytes(), name)
        self.assertEqual(nc.main(["check", "--final", str(assets)]), 0)
        self.assertEqual(nc.main(["apply", "--final", str(assets)]), 0)
        self.assertEqual(nc.main(["check", "--final", str(self.run_dir)]), 0)

    def test_a_final_label_is_not_a_placeholder(self):
        write_run(self.run_dir, LABEL=b"FINAL 2026-12-16T18:00Z: gf.sh final host 1, host-2 MATCH\n")
        self.assertEqual(nc.main(["apply", "--final", str(self.run_dir)]), 0)
        self.assertIn("pub const PLACEHOLDER: bool = false;", (self.root / nc.OUT_CONSENSUS).read_text())

    def placeholder_after_apply(self, **over):
        write_run(self.run_dir, **over)
        self.assertEqual(nc.main(["apply", "--final", str(self.run_dir)]), 0)
        return "pub const PLACEHOLDER: bool = true;" in (self.root / nc.OUT_CONSENSUS).read_text()

    def test_without_a_label_the_cut_is_a_placeholder(self):
        # REVIEWER-C4 (#653 CHANGES 6290243330): a run dir without LABEL counted as final.
        self.assertTrue(self.placeholder_after_apply(LABEL=None))

    def test_only_a_label_that_says_final_makes_a_final_cut(self):
        for label in (b"final 2026-12-16\n", b"2026-12-16 FINAL\n", b"rehearsal 3\n", b"go day\n", b"FINALE\n"):
            for p in list(self.root.iterdir()):
                import shutil
                if p.name != "consensus":
                    shutil.rmtree(p) if p.is_dir() else p.unlink()
            for p in self.run_dir.iterdir():
                p.unlink()
            self.assertTrue(self.placeholder_after_apply(LABEL=label), label)

    def test_a_stale_transfers_copy_is_flagged(self):
        write_run(self.run_dir)
        nc.main(["apply", "--final", str(self.run_dir)])
        (self.root / nc.TRANSFERS_RESULT).write_text("schema=1\nfailures=0\nresult=PASS\nsources_sha256=new\n")
        self.assertEqual(nc.main(["check", "--final", str(self.run_dir)]), 1)

    def test_a_stale_prior_asset_is_removed_and_check_flags_it(self):
        write_run(self.run_dir)
        nc.main(["apply", "--final", str(self.run_dir)])
        (self.root / nc.ASSETS / "prior-old.json").write_text("{}")
        self.assertEqual(nc.main(["check", "--final", str(self.run_dir)]), 1)
        nc.main(["apply", "--final", str(self.run_dir)])
        self.assertFalse((self.root / nc.ASSETS / "prior-old.json").exists())

    def refused(self, **over):
        write_run(self.run_dir, **over)
        self.assertEqual(nc.main(["apply", "--final", str(self.run_dir)]), 1)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["consensus"], "nothing written on a refusal")

    def test_refuses_a_pass_for_other_allocation_bytes(self):
        self.refused(**{"tok1b-genesischeck.result": b"alloc_sha256=00\nfailures=0\nresult=PASS\n"})

    def test_refuses_a_rehearsal_allocation(self):
        alloc = json.dumps({"inputs_status": "rehearsal", "genesis_timestamp": 1796932056}).encode()
        self.refused(**{"tok1b-alloc.json": alloc})

    def test_refuses_a_book_that_disagrees_with_the_tables(self):
        self.refused(**{"book.json": json.dumps(book_doc({
            "ValidatorRegistryV2": a(0x19), "MemberSBTv2": a(2), "EntryPoint": a(3), "PQAccountFactory": a(4),
            "PQAccount": a(6), "AttestorRegistry": a(7), "ModelRegistry": a(8), "Paymaster": a(9),
            "GovernanceTimelock": a(0x0a)})).encode()})

    def test_refuses_a_book_core_would_not_take_as_a_tok1b_root_book(self):
        base = json.loads(json.dumps({"ValidatorRegistryV2": a(1), "MemberSBTv2": a(2), "EntryPoint": a(3),
                                      "PQAccountFactory": a(4), "PQAccount": a(6), "AttestorRegistry": a(7),
                                      "ModelRegistry": a(8), "Paymaster": a(9), "GovernanceTimelock": a(0x0a)}))
        cases = [
            book_doc(base, regenerator="scripts/addresses/emit_root_book.py"),
            book_doc(base, aaStack={"EntryPoint": a(3)}),
            book_doc({**base, "CitrateMemberSBT": a(0x31)}),
            book_doc({**base, "CitratePaymaster2": a(0x32)}),
            book_doc({k: v for k, v in base.items() if k != "AttestorRegistry"}),
        ]
        for doc in cases:
            self.refused(**{"book.json": json.dumps(doc).encode()})
            for p in self.root.iterdir():
                import shutil
                if p.name != "consensus":
                    shutil.rmtree(p) if p.is_dir() else p.unlink()

    def test_refuses_holders_whose_producers_are_not_the_coinbases(self):
        h = {f"producer:{i}": a(0x30 + i) for i in range(7)}
        h.update({"role:FLCoordinator": a(0x20), "role:FLCommitter": a(0x21), "role:InitialAttestor": a(0x22),
              "role:Guardian": a(0x23)})
        self.refused(**{"holders-out.json": json.dumps(h).encode()})

    def test_refuses_a_missing_prior_and_a_bad_boot_node(self):
        self.refused(**{"prior-r1007.json": None})

    def test_refuses_a_malformed_boot_node(self):
        self.refused(**{"bootnodes.txt": b"boot1.citrate.ai:30303\n"})

    def test_default_boot_nodes_come_from_the_r1007_fleet(self):
        write_run(self.run_dir, **{"bootnodes.txt": None})
        nc.ROOT = self.old_root
        r = nc.Run(self.run_dir)
        self.assertEqual(len(r.bootnodes), 4)
        self.assertTrue(all(n.startswith("noise_") for n in r.bootnodes))
        self.assertIn("rpc.citrate.ai:30303", r.bootnodes[-1])


if __name__ == "__main__":
    unittest.main()

"""Unit tests for econ_gen.emit_solidity (TOK1B ECON-S0 E0-2, Solidity half; BDD 04 F7 parity).

Run: python3 -m unittest scripts/econ/test_emit_solidity.py
"""
import copy
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import econ_gen as eg  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SOL = "contracts/src/lib/SaltEconomics.sol"
RS = "core/economics/src/generated.rs"

SOL_CONST = re.compile(r"^\s*(uint256|bool) internal constant (\w+) = ([0-9_]+|true|false);$", re.M)
RS_CONST = re.compile(r"^pub const (\w+): (u128|u32|bool) = ([0-9_]+|true|false);$", re.M)


def consts(rx, text, name_group, value_group):
    return {m.group(name_group): m.group(value_group).replace("_", "") for m in rx.finditer(text)}


class EmitSolidity(unittest.TestCase):
    def setUp(self):
        self.cfg, self.src = eg.load(ROOT)
        self.out = eg.render(ROOT)
        self.sol = self.out[SOL]

    def test_registered_once(self):
        self.assertEqual([rel for rel, _ in eg.EMITTERS].count(SOL), 1)

    def test_committed_file_is_generated(self):
        self.assertEqual((ROOT / SOL).read_text(), self.sol)

    # F7 parity: every scalar the Rust consumer carries is in the Solidity library with the same value.
    def test_rust_and_solidity_scalars_agree(self):
        rs = consts(RS_CONST, self.out[RS], 1, 3)
        sol = consts(SOL_CONST, self.sol, 2, 3)
        self.assertGreater(len(rs), 50)
        for name, value in rs.items():
            self.assertIn(name, sol, f"{name} missing from {SOL}")
            self.assertEqual(sol[name], value, name)

    # F1 INV-S1/S2 at the 1B scale (the 1T testnet value must not appear).
    def test_max_supply_and_buckets_in_grains(self):
        sol = consts(SOL_CONST, self.sol, 2, 3)
        self.assertEqual(int(sol["MAX_SUPPLY_GRAINS"]), 10 ** 27)
        grains = [int(sol[f"ALLOCATION_{k}_GRAINS"]) for k in self.cfg["allocation"]]
        self.assertEqual(sum(grains), 10 ** 27)
        self.assertEqual(sum(int(sol[f"ALLOCATION_{k}_BPS"]) for k in self.cfg["allocation"]), eg.BPS)

    def test_scale_follows_the_toml(self):
        # SALT SUPPLY SCALE rule: dividing the supply by 1,000 divides every derived amount by
        # exactly 1,000, and the smallest bucket does not round to zero.
        cfg = copy.deepcopy(self.cfg)
        cfg["supply"]["max_supply_salt"] *= 1_000
        eg.validate(cfg)  # the scaled config is itself valid
        big = consts(SOL_CONST, eg.emit_solidity(cfg, self.src), 2, 3)
        small = consts(SOL_CONST, self.sol, 2, 3)
        for k in ["MAX_SUPPLY_GRAINS"] + [f"ALLOCATION_{b}_GRAINS" for b in self.cfg["allocation"]]:
            self.assertEqual(int(big[k]), int(small[k]) * 1_000, k)
            self.assertGreater(int(small[k]), 0, k)

    def test_neutral_identifiers_only(self):
        names = re.findall(r'return \("(\w+)"', self.sol)
        self.assertEqual(names, list(self.cfg["allocation"]))

    def test_open_items_absent(self):
        # Every named [open] key stays out of the library, so a consumer that needs one cannot
        # compile against a guess. The words this test used to list (TIMELOCK, STALENESS, ...)
        # were set by the owner at 06:45Z (#550) and are now real constants; check those are
        # present so the absence check is not vacuous.
        keys = eg.open_keys(self.cfg)
        self.assertTrue(keys)
        for key in keys:
            self.assertNotIn(key.upper(), self.sol)
        for name in ("GOVERNANCE_TIMELOCK_SECONDS", "ORACLE_STALENESS_SECONDS",
                     "ORACLE_MAX_MOVE_BPS_PER_UPDATE", "STAKING_LOYALTY_MULTIPLIER_BPS",
                     "ATTESTOR_MINT_CAP_PER_EPOCH", "COMMITTEE_QUORUM_BPS"):
            self.assertIn(f"uint256 internal constant {name} = ", self.sol)

    def test_table_getters_cover_every_row_and_revert_past_the_end(self):
        tiers = self.cfg["staking"]["tier"]
        self.assertIn(f"STAKING_TIER_COUNT = {len(tiers)};", self.sol)
        for n, t in enumerate(tiers):
            self.assertIn(f"if (i == {n}) return ({t['lock_months']}, {eg._rs_int(t['multiplier_bps'])});", self.sol)
        self.assertEqual(self.sol.count("revert IndexOutOfRange(i);"), 2)

    def test_emission_continues_at_floor_past_the_table(self):
        # INV-E3: past the listed epochs emission continues at the floor (TOK-REV-5 on #510).
        e = self.cfg["emission"]
        floor_epoch = e["floor_salt_per_year"] * (e["halving_period_months"] // 12)
        self.assertIn(f"EMISSION_FLOOR_EPOCH_SALT = {eg._rs_int(floor_epoch)};", self.sol)
        body = self.sol.split("function emissionScheduleSalt")[1].split("}")[0]
        self.assertTrue(body.rstrip().endswith("return EMISSION_FLOOR_EPOCH_SALT;"))

    def test_institution_cap_lookup_order(self):
        body = self.sol.split("function institutionCapBps")[1]
        self.assertLess(body.index(">= 1000) return 25"), body.index(">= 200) return 50"))
        self.assertIn("return 100;", body)

    def test_valid_solidity_shape(self):
        self.assertTrue(self.sol.startswith("// SPDX-License-Identifier: Apache-2.0\n"))
        self.assertIn("pragma solidity ^0.8.26;", self.sol)
        self.assertEqual(self.sol.count("{"), self.sol.count("}"))
        self.assertNotIn("\u2014", self.sol)

    def test_hand_edit_is_caught_by_check(self):
        import contextlib
        import io
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            t = Path(d)
            for rel in [eg.TOML_REL] + [rel for rel, _ in eg.EMITTERS]:
                (t / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / rel, t / rel)
            self.assertEqual(eg.check(t), 0)
            p = t / SOL
            p.write_text(p.read_text().replace("FEES_BURN_SHARE_BPS = 5000;", "FEES_BURN_SHARE_BPS = 5001;"))
            with contextlib.redirect_stdout(io.StringIO()) as diff:
                self.assertEqual(eg.check(t), 1)
            self.assertIn(SOL, diff.getvalue())


if __name__ == "__main__":
    unittest.main()

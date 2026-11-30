"""Unit tests for econ_gen.py (TOK1B ECON-S0 E0-1 schema test; BDD 04 F1, F6, F7).

Run: python3 -m unittest scripts/econ/test_econ_gen.py
"""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import econ_gen as eg  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


class EconConfig(unittest.TestCase):
    def setUp(self):
        self.cfg, self.src = eg.load(ROOT)

    def bad(self, mutate, needle):
        cfg = copy.deepcopy(self.cfg)
        mutate(cfg)
        with self.assertRaises(eg.EconError) as ctx:
            eg.validate(cfg)
        self.assertIn(needle, str(ctx.exception))

    # F1 INV-S2: genesis allocation sums to the maximum supply (1e27 grains).
    def test_buckets_sum_to_max_supply_in_grains(self):
        grain = 10 ** self.cfg["units"]["decimals"]
        total = sum(self.cfg["supply"]["max_supply_salt"] * bps // eg.BPS * grain
                    for bps in self.cfg["allocation"].values())
        self.assertEqual(total, 10 ** 27)

    def test_neutral_bucket_identifiers_only(self):
        self.assertEqual(list(self.cfg["allocation"]),
                         ["EMISSION_POOL", "NODE_GRANT_POOL", "TEAM_VESTING", "TREASURY",
                          "RESERVE_A", "RESERVE_B", "RESERVE_C"])
        self.bad(lambda c: c["allocation"].update(RESERVE_C=300), "INV-S2")

    # F1 INV-E1, INV-E3: the paper's G.6 table.
    def test_schedule_matches_paper_g6(self):
        s = eg.emission_schedule(self.cfg)
        self.assertEqual([r["cumulative_base_salt"] for r in s[:4]],
                         [20_000_000, 30_000_000, 35_000_000, 40_000_000])
        self.assertEqual([r["cumulative_max_with_topup_salt"] for r in s[:4]],
                         [40_000_000, 60_000_000, 70_000_000, 80_000_000])
        later = s[4]["base_salt"] // (self.cfg["emission"]["halving_period_months"] // 12)
        self.assertEqual(later, 2_500_000)

    # F1 INV-E5: top-up never above base.
    def test_topup_above_base_refused(self):
        self.bad(lambda c: c["emission"].update(topup_max_bps_of_base=10_001), "INV-E5")

    # F1 INV-E6: split sums to the epoch emission.
    def test_split_must_sum(self):
        self.bad(lambda c: c["emission"].update(consensus_share_bps=6_001), "INV-E6")

    # F6 INV-F1: fee split exact.
    def test_fee_split_exact(self):
        f = self.cfg["fees"]
        v = 10 ** 6
        fee = v * f["marketplace_fee_bps"] // eg.BPS
        parts = [fee * f[k] // eg.BPS for k in ("burn_share_bps", "stakers_share_bps", "treasury_share_bps")]
        self.assertEqual(parts, [50_000, 25_000, 25_000])
        self.bad(lambda c: c["fees"].update(stakers_share_bps=2_400), "INV-F1")

    def test_fee_above_bound_refused(self):
        self.bad(lambda c: c["fees"].update(marketplace_fee_bps=3_000), "INV-P1")

    def test_institutions_below_one_third(self):
        self.bad(lambda c: c["weight"].update(institution_pool_cap_bps=3_400), "one third")

    def test_institution_caps_never_rise(self):
        self.bad(lambda c: c["weight"]["institution_cap"][2].update(cap_bps=200), "INV-W4")

    def test_quorum_at_least_two_thirds(self):
        self.bad(lambda c: c["committee"].update(quorum_num=1, quorum_den=2), "INV-C2")

    def test_immutables_listed(self):
        self.bad(lambda c: c["governance"].update(immutable=["allocation"]), "INV-P4")

    def test_model_units_exact(self):
        self.bad(lambda c: c["tla"].update(supply_unit_salt=300_000), "not a multiple")

    def test_missing_key_is_an_error_not_a_default(self):
        self.bad(lambda c: c["emission"].pop("floor_salt_per_year"), "floor_salt_per_year")

    def test_open_items_have_no_value_in_any_consumer(self):
        out = eg.render(ROOT)
        rs = out["core/economics/src/generated.rs"]
        for name in ("TIMELOCK", "STALENESS", "PER_UPDATE", "LOYALTY"):
            self.assertNotIn(name, rs)

    def test_generation_is_deterministic(self):
        self.assertEqual(eg.render(ROOT), eg.render(ROOT))


if __name__ == "__main__":
    unittest.main()

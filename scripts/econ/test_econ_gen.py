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

    def test_delegation_cap_is_max_of_floor_and_share(self):  # INV-V4 (owner 2026-11-30)
        g = self.cfg["governance"]
        cap = lambda live: max(g["delegation_cap_floor"], live * g["delegation_cap_bps_of_live_sbts"] // eg.BPS)
        self.assertEqual([cap(n) for n in (0, 999, 1_000, 5_000, 10_000, 1_000_000)], [5, 5, 5, 5, 10, 1_000])

    def test_immutables_listed(self):
        self.bad(lambda c: c["governance"].update(immutable=["allocation"]), "INV-P4")

    def test_model_units_exact(self):
        self.bad(lambda c: c["tla"].update(supply_unit_salt=300_000), "not a multiple")

    def test_missing_key_is_an_error_not_a_default(self):
        self.bad(lambda c: c["emission"].pop("floor_salt_per_year"), "floor_salt_per_year")

    def test_open_items_have_no_value_in_any_consumer(self):
        out = eg.render(ROOT)
        rs = out["core/economics/src/generated.rs"]
        self.assertNotIn("LOYALTY", rs)
        self.assertNotIn("GOVERNANCE_TIMELOCK", rs)
        # Named open keys reach Rust only as None, and no other consumer carries them.
        for line in rs.splitlines():
            if any(n in line for n in ("STALENESS", "PER_UPDATE", "TIMELOCK")) and not line.startswith("///"):
                self.assertTrue(line.endswith(": Option<u128> = None;") or line.lstrip().startswith('("'),
                                line)
        for rel in ("specs/tla/tok1b/generated/EconConstants.tla",):
            for key in eg.open_keys(self.cfg):
                self.assertNotIn(key.upper(), out[rel])

    # Consumer asks (E1-1, E1-3, E2-1, E2-4, E2-5, C2-4, I2-2; 2026-11-30): named [open] keys, no values.
    def test_named_open_keys_requested(self):
        self.assertTrue({"oracle_staleness_seconds", "oracle_max_move_bps_per_update",
                         "emission_topup_trigger_floor_min", "emission_topup_trigger_floor_max",
                         "emission_clock_median_window", "grant_pool_grant_salt",
                         "grant_pool_unbonding_seconds", "committee_evidence_window_seconds",
                         "attestor_mint_epoch_seconds", "attestor_mint_cap_per_epoch",
                         "attestor_governance_share_cap_bps", "treasury_timelock_seconds"}
                        <= set(eg.open_keys(self.cfg)))
        rs = eg.render(ROOT)["core/economics/src/generated.rs"]
        for key in eg.open_keys(self.cfg):
            self.assertIn(f"pub const {key.upper()}: Option<u128> = None;", rs)

    def test_open_key_with_a_value_is_refused(self):
        def give_value(c):
            c["open"]["key"]["oracle_staleness_seconds"]["value"] = 600
        self.bad(give_value, "values come only from the owner")

        def numeric_field(c):
            c["open"]["key"]["oracle_staleness_seconds"]["unit"] = 600
        self.bad(numeric_field, "values come only from the owner")

    def test_open_key_cannot_shadow_a_set_constant(self):
        def shadow(c):
            c["open"]["key"]["oracle_min_venues"] = dict(
                c["open"]["key"]["oracle_staleness_seconds"])
        self.bad(shadow, "cannot shadow")

    def test_open_key_needs_section_and_metadata(self):
        def no_section(c):
            c["open"]["key"]["price_band_bps"] = dict(c["open"]["key"]["oracle_staleness_seconds"])
        self.bad(no_section, "must start with a section name")

        def no_meaning(c):
            c["open"]["key"]["oracle_staleness_seconds"].pop("meaning")
        self.bad(no_meaning, "text fields")

        self.bad(lambda c: c["open"].pop("names"), "open.names")

        def upper(c):
            c["open"]["key"]["ORACLE_X"] = dict(c["open"]["key"]["oracle_staleness_seconds"])
        self.bad(upper, "lower_snake_case")

    # Mutation-tested (agentile refactor-mutate): every validation check has a case that
    # only that check refuses. Each entry: (mutation, expected message fragment).
    def test_every_check_bites(self):
        def rename_bucket(c):
            c["allocation"] = {("RESERVE_X" if k == "RESERVE_C" else k): v for k, v in c["allocation"].items()}

        def odd_bucket(c):
            c["supply"]["max_supply_salt"] = 999_999_999

        def tiers_unsorted(c):
            c["staking"]["tier"][1]["lock_months"] = 7

        def caps_unsorted(c):
            c["weight"]["institution_cap"][1]["min_institutions"] = 5_000

        def pool_overrun(c):
            c["emission"]["first_epoch_salt"] = 300_000_000

        cases = [
            (lambda c: c["emission"].update(topup_twap_days="90"), "must be an integer"),
            (lambda c: c["emission"].update(topup_twap_days=-1), "must be >= 0"),
            (lambda c: c.update(schema_version=2), "schema_version"),
            (lambda c: c["units"].update(seconds_per_month=2_629_801), "seconds_per_month x 12"),
            (rename_bucket, "buckets must be exactly"),
            (odd_bucket, "not a whole SALT amount"),
            (lambda c: c["vesting"]["TEAM_VESTING"].update(cliff_months=60), "INV-V1"),
            (lambda c: c["emission"].update(topup_min_venues=2), "INV-E8"),
            (lambda c: c["emission"].update(halving_period_months=18), "whole years"),
            (lambda c: c["beta"].update(duration_min_months=7), "min duration above max"),
            (lambda c: c["fees"].update(base_fee_burned=False), "INV-F3"),
            (tiers_unsorted, "INV-F5"),
            (lambda c: c["weight"].update(stake_factor_max=1), "INV-W2"),
            (caps_unsorted, "thresholds must start at 0"),
            (lambda c: c["governance"].update(delegation_max_hops=2), "INV-V3"),
            (lambda c: c["governance"].update(delegation_cap_floor=0), "delegation_cap_floor"),
            (lambda c: (c["tla"].update(supply_unit_salt=1), c["supply"].update(max_supply_salt=3_000_000_000)), "32-bit"),
            (pool_overrun, "INV-E4"),
        ]
        for mutate, needle in cases:
            with self.subTest(needle=needle):
                self.bad(mutate, needle)

    def test_generation_is_deterministic(self):
        self.assertEqual(eg.render(ROOT), eg.render(ROOT))


if __name__ == "__main__":
    unittest.main()

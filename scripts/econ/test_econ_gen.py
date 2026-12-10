"""Unit tests for econ_gen.py (TOK1B ECON-S0 E0-1 schema test; BDD 04 F1, F6, F7).

Run: python3 -m unittest scripts/econ/test_econ_gen.py
"""
import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import econ_gen as eg  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
# A TEST SENTINEL, never a floor value: the negative cases below prove the generator refuses
# ANY value on an owner-entered key. Named so that no line assigns a digit to a floor key
# (chain#561 tripwire tok1b_inputs::no_repository_file_carries_a_floor_value).
SENTINEL_NOT_A_FLOOR = 600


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
        self.bad(lambda c: c["committee"].update(quorum_bps=6_666), "INV-C2")
        self.bad(lambda c: c["committee"].update(full_set_rule="weight_below_10x"), "full_set_rule")
        # One quorum only (TOK-REV-6 on #550): the 2/3 fraction and the weight multiple are gone.
        rs = eg.render(ROOT)["core/economics/src/generated.rs"]
        for gone in ("COMMITTEE_QUORUM_NUM", "COMMITTEE_QUORUM_DEN", "FULL_SET_BELOW_MULTIPLE"):
            self.assertNotIn(gone, rs)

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
        tla = out["specs/tla/tok1b/generated/EconConstants.tla"]
        js = out["economics/generated/canonical.json"]
        keys = eg.open_keys(self.cfg)
        self.assertTrue(keys)
        for key in keys:
            name = key.upper()
            # Rust: only the None constant and its OPEN_CONSTANTS entry; never a number.
            self.assertIn(f"pub const {name}: Option<u128> = None;", rs)
            self.assertNotIn(f"pub const {name}: u128", rs)
            self.assertNotIn(name, tla)
            doc = __import__("json").loads(js)
            sec = next(x for x in sorted(doc["config"], key=len, reverse=True) if key.startswith(x + "_"))
            self.assertNotIn(key[len(sec) + 1:], doc["config"][sec])
            self.assertNotIn("value", keys[key])

    # Owner values, 2026-11-30 06:45Z (Q10, Q6): moved out of [open] into their sections.
    def test_owner_values_0645z(self):
        c = self.cfg
        self.assertEqual(c["oracle"]["staleness_seconds"], 900)
        self.assertEqual(c["oracle"]["max_move_bps_per_update"], 500)
        self.assertEqual(c["grant_pool"]["grant_salt"], 200)
        self.assertEqual(c["grant_pool"]["unbonding_seconds"], 1_814_400)
        self.assertEqual(c["committee"]["evidence_window_seconds"], 1_209_600)
        self.assertEqual(c["committee"]["checkpoint_step_seconds"], 12)
        self.assertEqual(c["committee"]["committee_size"], 51_000)
        self.assertEqual(c["committee"]["quorum_bps"], 6_730)
        self.assertEqual((c["attestor"]["mint_epoch_seconds"], c["attestor"]["mint_cap_per_epoch"],
                          c["attestor"]["governance_share_cap_bps"]), (3_600, 500, 3_300))
        g = c["governance"]
        self.assertEqual((g["timelock_seconds"], g["quorum_bps"], g["voting_period_seconds"],
                          g["reveal_period_seconds"], g["execution_window_seconds"],
                          g["emergency_pause_max_seconds"]),
                         (1_209_600, 2_000, 604_800, 172_800, 1_209_600, 259_200))
        self.assertEqual(c["emission"]["clock_median_window"], 11)
        f = c["fees"]
        self.assertEqual((f["marketplace_fee_min_bps"], f["marketplace_fee_step_bps"],
                          f["buy_and_burn_max_delay_seconds"], f["buy_and_burn_band_bps"]),
                         (0, 100, 86_400, 200))
        self.assertEqual(c["staking"]["loyalty_multiplier_bps"], 10_000)
        self.assertEqual(c["units"]["calendar"], "julian")
        self.assertEqual((c["weight"]["stake_factor_curve"], c["weight"]["institution_pool_clamp"],
                          c["weight"]["total_weight_basis"]), ("sqrt_q16_16", "pro_rata", "previous_epoch"))
        self.assertFalse(any("base_stake" in k for k in c["weight"]))
        self.assertFalse(any("base_stake" in n for n in c["open"]["names"]))
        # Still open: the security-floor bounds are ceremony inputs (never in a repo file) and the
        # treasury timelock awaits an owner value.
        oracle_v2 = {"oracle_min_update_interval_seconds", "oracle_max_report_lag_seconds",
                     "oracle_quote_twap_window_seconds", "oracle_max_venue_dispersion_bps",
                     "oracle_committee_min_members", "oracle_committee_quorum_bps",
                     "oracle_committee_min_quorum_count", "oracle_committee_max_term_seconds"}
        self.assertEqual(set(eg.open_keys(c)), {"emission_topup_trigger_floor_min",
                                                "emission_topup_trigger_floor_max"} | oracle_v2)
        for k in ("topup_trigger_floor_min", "topup_trigger_floor_max"):
            self.assertNotIn(k, c["emission"])

    # X20 (owner L5 Q2, SALT SUPPLY SCALE): block-0 marketplace amounts are exactly 1/1000 of the
    # 1T-era values and nonzero.
    def test_block0_marketplace_amounts_scaled(self):
        f = self.cfg["fees"]
        grain = 10 ** self.cfg["units"]["decimals"]
        self.assertEqual(f["model_registration_fee_grains"] * 1000, grain // 10)        # was 0.1 SALT
        self.assertEqual(f["inference_provider_min_stake_grains"] * 1000, 100 * grain)  # was 100 SALT
        self.assertGreater(f["model_registration_fee_grains"], 0)
        self.assertGreater(f["inference_provider_min_stake_grains"], 0)

    # Lead decision 2026-11-30: the treasury delay is governance.timelock_seconds.
    def test_separate_treasury_delay_refused(self):
        meta = {"unit": "seconds", "invariants": "INV-T2", "meaning": "m", "consumers": "c"}
        self.assertNotIn("treasury_timelock_seconds", self.cfg["open"]["key"])
        self.bad(lambda c: c["open"]["key"].update(treasury_timelock_seconds=dict(meta)), "no separate treasury delay")
        self.bad(lambda c: c["treasury"].update(timelock_seconds=1), "no separate treasury delay")
        self.bad(lambda c: c["treasury"].update(delay_seconds=1), "no separate treasury delay")

    # TOK-REV-9 P3 on #565: the delay guard is an allowlist, not a name match, so a delay under
    # any other name (spend_wait, cooldown, ...) is refused too.
    def test_treasury_keys_need_an_allowlist_entry(self):
        meta = {"unit": "seconds", "invariants": "INV-T2", "meaning": "m", "consumers": "c"}
        self.assertEqual(eg.TREASURY_SCALAR_ALLOWLIST, frozenset())
        self.assertEqual(eg.TREASURY_OPEN_KEY_ALLOWLIST, frozenset())
        for name in ("treasury_spend_wait_seconds", "treasury_cooldown_seconds", "treasury_x"):
            self.bad(lambda c, n=name: c["open"]["key"].update({n: dict(meta)}), "not on the treasury allowlist")
        for name, value in (("spend_wait_seconds", 1), ("cooldown_blocks", 10)):
            self.bad(lambda c, n=name, v=value: c["treasury"].update({n: v}), "not on the treasury allowlist")
        # A bool or string is refused too (since #588 the type check may refuse it first).
        for name, value in (("enabled", True), ("label", "x")):
            cfg = copy.deepcopy(self.cfg)
            cfg["treasury"][name] = value
            with self.assertRaises(eg.EconError):
                eg.validate(cfg)
        # The allowlist is the only way in: an allowlisted name passes the guard.
        cfg = copy.deepcopy(self.cfg)
        cfg["treasury"]["spend_wait_seconds"] = 1
        orig = eg.TREASURY_SCALAR_ALLOWLIST
        try:
            eg.TREASURY_SCALAR_ALLOWLIST = frozenset({"spend_wait_seconds"})
            eg.validate_treasury(cfg)
        finally:
            eg.TREASURY_SCALAR_ALLOWLIST = orig

    def test_owner_value_relations_bite(self):
        cases = [
            (lambda c: c["grant_pool"].update(unbonding_seconds=1_209_600), "must exceed"),
            (lambda c: c["committee"].update(quorum_bps=6_666), "above 2/3"),
            (lambda c: c["emission"].update(clock_median_window=10), "must be odd"),
            (lambda c: c["governance"].update(quorum_bps=3_300), "below attestor"),
            (lambda c: c["fees"].update(marketplace_fee_step_bps=0), "must be >= 1"),
            (lambda c: c["fees"].update(marketplace_fee_min_bps=1_100), "lower bound"),
            (lambda c: c["governance"].update(timelock_seconds=0), "must be >= 1"),
            (lambda c: c["oracle"].pop("staleness_seconds"), "staleness_seconds: missing"),
            (lambda c: c["units"].update(calendar="gregorian"), "Julian"),
            (lambda c: c["oracle"].update(max_report_lag_seconds=900), "below oracle.staleness"),
            (lambda c: c["oracle"].update(committee_min_members=2), ">= 3"),
            (lambda c: c["oracle"].update(committee_quorum_bps=5_000), "strict majority"),
            (lambda c: c["oracle"].update(committee_min_members=4, committee_min_quorum_count=2), "over half"),
            (lambda c: c["fees"].update(model_registration_fee_grains=0), "must be >= 1"),
            (lambda c: c["fees"].pop("inference_provider_min_stake_grains"), "inference_provider_min_stake_grains: missing"),
        ]
        for mutate, needle in cases:
            with self.subTest(needle=needle):
                self.bad(mutate, needle)

    # Codex static review @41f91103 P2: retired committee keys are refused, not emitted.
    def test_retired_committee_keys_refused(self):
        for key, value in (("quorum_num", 2), ("quorum_den", 3), ("full_set_below_multiple", 10)):
            with self.subTest(key=key):
                self.bad(lambda c: c["committee"].update({key: value}), f"committee.{key}: retired key")

    # Codex static review @41f91103 P2: INV-I8 keeps the attestor share strictly below 1/3.
    def test_attestor_share_cap_below_one_third(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["attestor"]["governance_share_cap_bps"] = 3_333
        eg.validate(cfg)
        self.bad(lambda c: c["attestor"].update(governance_share_cap_bps=3_334), "below one third")
        self.bad(lambda c: c["attestor"].update(governance_share_cap_bps=5_000), "below one third")

    # Codex static review @41f91103 P2: an oracle v2 key that graduates from [open] must be an
    # integer in range, and the value must reach Rust and canonical JSON (not vanish).
    def test_oracle_v2_graduation_integers_only(self):
        def graduate(c, value):
            c["open"]["key"].pop("oracle_max_report_lag_seconds")
            c["oracle"]["max_report_lag_seconds"] = value

        self.bad(lambda c: graduate(c, 60.5), "oracle.max_report_lag_seconds: must be an integer")
        self.bad(lambda c: graduate(c, True), "must be an integer")
        self.bad(lambda c: graduate(c, 0), "must be >= 1")
        self.bad(lambda c: c["oracle"].update(max_venue_dispersion_bps=10_001), "must be <= 10000")
        self.bad(lambda c: c["oracle"].update(committee_quorum_bps=5_000.5), "must be an integer")

        cfg = copy.deepcopy(self.cfg)
        graduate(cfg, 60)
        eg.validate(cfg)
        rust = eg.emit_rust(cfg, self.src)
        self.assertIn("pub const ORACLE_MAX_REPORT_LAG_SECONDS: u128 = 60;", rust)
        self.assertNotIn("ORACLE_MAX_REPORT_LAG_SECONDS: Option<u128> = None", rust)
        self.assertEqual(json.loads(eg.emit_json(cfg, self.src))["config"]["oracle"]["max_report_lag_seconds"], 60)

    def test_oracle_min_venues_is_an_integer_before_emission(self):
        self.bad(lambda c: c["oracle"].update(min_venues=3.5), "oracle.min_venues: must be an integer")
        self.bad(lambda c: c["oracle"].update(min_venues=True), "oracle.min_venues: must be an integer")

    def test_emitted_scalar_types_cannot_silently_diverge(self):
        for section, key in (("weight", "fleet_q_frac_bits"),
                             ("committee", "committee_size"), ("genesis", "chain_id")):
            with self.subTest(section=section, key=key):
                self.bad(lambda c, s=section, k=key: c[s].update({k: 3.5}),
                         "floating point scalar")
                self.bad(lambda c, s=section, k=key: c[s].update({k: True}),
                         "boolean scalar")
                self.bad(lambda c, s=section, k=key: c[s].update({k: "3"}),
                         "string scalar")
        eg.validate(self.cfg)  # fees.base_fee_burned is the declared boolean scalar.

    def test_nested_tier_and_cap_fields_are_integers(self):
        self.bad(lambda c: c["staking"]["tier"][1].update(lock_months=3.5),
                 "staking.tier[1].lock_months: must be an integer")
        self.bad(lambda c: c["staking"]["tier"][1].update(multiplier_bps=11000.5),
                 "staking.tier[1].multiplier_bps: must be an integer")
        self.bad(lambda c: c["weight"]["institution_cap"][1].update(min_institutions=200.5),
                 "weight.institution_cap[1].min_institutions: must be an integer")
        self.bad(lambda c: c["weight"]["institution_cap"][1].update(cap_bps=50.5),
                 "weight.institution_cap[1].cap_bps: must be an integer")

    def test_open_key_with_a_value_is_refused(self):
        def give_value(c):
            c["open"]["key"]["emission_topup_trigger_floor_min"]["value"] = SENTINEL_NOT_A_FLOOR
        self.bad(give_value, "values come only from the owner")

        def numeric_field(c):
            c["open"]["key"]["emission_topup_trigger_floor_min"]["unit"] = SENTINEL_NOT_A_FLOOR
        self.bad(numeric_field, "values come only from the owner")

    def test_open_key_cannot_shadow_a_set_constant(self):
        def shadow(c):
            c["open"]["key"]["oracle_staleness_seconds"] = dict(
                c["open"]["key"]["emission_topup_trigger_floor_min"])
        self.bad(shadow, "cannot shadow")

    def test_open_key_needs_section_and_metadata(self):
        tmpl = lambda c: dict(c["open"]["key"]["emission_topup_trigger_floor_min"])

        def no_section(c):
            c["open"]["key"]["price_band_bps"] = tmpl(c)
        self.bad(no_section, "must start with a section name")

        def no_meaning(c):
            c["open"]["key"]["emission_topup_trigger_floor_min"].pop("meaning")
        self.bad(no_meaning, "text fields")

        self.bad(lambda c: c["open"].pop("names"), "open.names")

        def upper(c):
            c["open"]["key"]["ORACLE_X"] = tmpl(c)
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

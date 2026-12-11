"""B20 producer memory policy: both unit generators emit the one owner-approved policy.

Owner decision 2026-12-11 (B20): hard-limit restart. One hard memory cap with no
throttle band below it, no swap for the node, Restart=on-failure with RestartSec and
StartLimit bounds, and a per-host stagger so producers never restart in lockstep.

The citrate-node unit has two generators:
  - scripts/ops/producer_baseline.sh (`print-unit`, the template `apply` installs);
  - scripts/producers/gen_node_config.py (`render_unit`, the operator's unit).
These tests fail if either drifts from the policy or if the two disagree, for the
default paths and for other paths. They also run the stagger command the way systemd
would, and check that the Prometheus memory rules use the units' MemoryMax.

Run: python3 -m unittest discover -s scripts/ops/tests -p 'test_*.py' -v
"""

from __future__ import annotations

import importlib.util
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BASELINE = ROOT / "scripts/ops/producer_baseline.sh"
GEN = ROOT / "scripts/producers/gen_node_config.py"
ALERTS = ROOT / "node/monitoring/alerts/citrate-alerts.yml"

# The owner-approved policy, (section, key) -> value. Every generator must emit exactly
# one line for each key, with this value.
POLICY = {
    ("Unit", "StartLimitIntervalSec"): "3600",
    ("Unit", "StartLimitBurst"): "5",
    ("Service", "Restart"): "on-failure",
    ("Service", "RestartSec"): "20s",
    ("Service", "TimeoutStartSec"): "120s",
    ("Service", "MemoryHigh"): "infinity",
    ("Service", "MemoryMax"): "6656M",
    ("Service", "MemorySwapMax"): "0",
    ("Service", "OOMPolicy"): "stop",
}
STAGGER_SLOTS = 60  # per-host slot, seconds: 0 .. 59
STAGGER_RANDOM = 15  # random jitter on top, seconds: 0 .. 14
# Keys whose value depends on the paths a generator was given.
PATH_KEYS = {"EnvironmentFile", "ExecStart", "ReadWritePaths", "ProtectHome"}


def load_gen():
    spec = importlib.util.spec_from_file_location("gen_node_config_b20", GEN)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def baseline_unit() -> str:
    # print-unit only prints, but the script provisions hosts: run it with HOME in a
    # throwaway directory all the same (installer-test-sandbox tripwire).
    with tempfile.TemporaryDirectory() as home:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home}
        r = subprocess.run(["bash", str(BASELINE), "print-unit"], capture_output=True, text=True, timeout=60, env=env)
    if r.returncode != 0:
        raise AssertionError(f"print-unit failed: {r.stderr}")
    return r.stdout


def parse_unit(text: str) -> dict[tuple[str, str], list[str]]:
    out: dict[tuple[str, str], list[str]] = {}
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        m = re.fullmatch(r"\[(\w+)\]", line)
        if m:
            section = m.group(1)
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise AssertionError(f"not a unit line: {raw!r}")
        out.setdefault((section, key), []).append(value)
    return out


def policy_of(text: str) -> dict[tuple[str, str], list[str]]:
    u = parse_unit(text)
    return {k: u.get(k, []) for k in POLICY}


def stagger_line(text: str) -> str:
    lines = parse_unit(text).get(("Service", "ExecStartPre"), [])
    if len(lines) != 1:
        raise AssertionError(f"want exactly one ExecStartPre, got {lines}")
    return lines[0]


def systemd_expand(cmd: str, machine_id: str) -> list[str]:
    """Expand the specifiers and $$ the way systemd does for this command line, then
    split it. Only %m and %% are used; any other specifier is a test failure."""

    def spec(m: re.Match) -> str:
        c = m.group(1)
        if c == "%":
            return "%"
        if c == "m":
            return machine_id
        raise AssertionError(f"unexpected systemd specifier %{c} in ExecStartPre")

    s = re.sub(r"%(.)", spec, cmd)
    s = s.replace("$$", "$")
    return shlex.split(s)


def run_stagger(text: str, machine_id: str, *, random_part: bool = True) -> int:
    argv = systemd_expand(stagger_line(text), machine_id)
    if argv[:2] != ["/bin/sh", "-c"] or len(argv) != 3:
        raise AssertionError(f"ExecStartPre is not /bin/sh -c '<script>': {argv}")
    script = argv[2]
    if not script.startswith("exec sleep "):
        raise AssertionError(f"stagger must exec sleep: {script!r}")
    probe = "echo " + script[len("exec sleep "):]
    if not random_part:
        rnd = "$(od -An -N1 -tu1 /dev/urandom)"
        if rnd not in probe:
            raise AssertionError("the random part of the stagger is not where this test expects it")
        probe = probe.replace(rnd, "0")
    r = subprocess.run(["/bin/sh", "-c", probe], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise AssertionError(f"stagger script failed: {r.stderr}")
    return int(r.stdout.strip())


def seconds(v: str) -> int:
    m = re.fullmatch(r"(\d+)(s|m|h)?", v)
    if not m:
        raise AssertionError(f"not a simple duration: {v!r}")
    return int(m.group(1)) * {None: 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]


class GeneratorsAgree(unittest.TestCase):
    def setUp(self) -> None:
        self.gen = load_gen()
        self.base = baseline_unit()
        self.gens = {
            "default": self.gen.render_unit(self.gen.DEFAULT_OUT, self.gen.DEFAULT_DATA, self.gen.DEFAULT_BIN),
            "gen-layout": self.gen.render_unit("/etc/citrate/gen/tok1b", "/var/lib/citrate/gen/tok1b", "/usr/local/lib/citrate-gen/tok1b/citrate-node"),
            "home-layout": self.gen.render_unit("/home/citrate/.citrate", "/home/citrate/.citrate/data", "/home/citrate/bin/citrate-node"),
        }

    def test_baseline_emits_the_owner_policy(self) -> None:
        self.assertEqual(policy_of(self.base), {k: [v] for k, v in POLICY.items()})

    def test_gen_node_config_emits_the_owner_policy_for_any_paths(self) -> None:
        for name, unit in self.gens.items():
            with self.subTest(layout=name):
                self.assertEqual(policy_of(unit), {k: [v] for k, v in POLICY.items()})

    def test_the_generators_disagree_on_nothing_but_paths(self) -> None:
        base = {k: v for k, v in parse_unit(self.base).items() if k[1] not in PATH_KEYS}
        for name, unit in self.gens.items():
            with self.subTest(layout=name):
                got = {k: v for k, v in parse_unit(unit).items() if k[1] not in PATH_KEYS}
                self.assertEqual(got, base)

    def test_negative_control_a_drifted_unit_is_caught(self) -> None:
        drifted = self.gens["default"].replace("Restart=on-failure\n", "Restart=always\n")
        self.assertNotEqual(policy_of(drifted), {k: [v] for k, v in POLICY.items()})
        throttled = self.base.replace("MemoryHigh=infinity\n", "MemoryHigh=6G\n")
        self.assertNotEqual(policy_of(throttled), {k: [v] for k, v in POLICY.items()})


class NoThrottleNoLivelock(unittest.TestCase):
    def test_no_throttle_band_below_the_hard_limit(self) -> None:
        for name, unit in (("baseline", baseline_unit()), ("gen", load_gen().render_unit("/etc/citrate", "/var/lib/citrate/data", "/usr/local/bin/citrate-node"))):
            with self.subTest(generator=name):
                u = parse_unit(unit)
                high, cap = u[("Service", "MemoryHigh")], u[("Service", "MemoryMax")]
                self.assertTrue(high == ["infinity"] or high == cap, f"MemoryHigh {high} sits below MemoryMax {cap}")
                self.assertEqual(u[("Service", "MemorySwapMax")], ["0"])
                self.assertNotIn(("Service", "MemoryLow"), u)
                self.assertNotIn(("Service", "CPUQuota"), u)

    def test_start_limits_are_in_the_unit_section(self) -> None:
        u = parse_unit(baseline_unit())
        for key in ("StartLimitIntervalSec", "StartLimitBurst"):
            self.assertIn(("Unit", key), u)
            self.assertNotIn(("Service", key), u)

    def test_the_burst_bounds_a_restart_loop(self) -> None:
        # Each restart costs at least RestartSec, so the burst is reached well inside
        # the interval by a node that dies at once on every start: the loop stops.
        burst, interval = int(POLICY[("Unit", "StartLimitBurst")]), seconds(POLICY[("Unit", "StartLimitIntervalSec")])
        worst = burst * (seconds(POLICY[("Service", "RestartSec")]) + STAGGER_SLOTS - 1 + STAGGER_RANDOM - 1)
        self.assertLess(worst, interval)


class Stagger(unittest.TestCase):
    IDS = [f"{n:x}" * 32 for n in range(1, 8)]  # seven producers' machine ids (fake)

    def setUp(self) -> None:
        self.unit = baseline_unit()

    def test_slot_is_per_host_and_stable(self) -> None:
        slots = []
        for mid in self.IDS:
            a = run_stagger(self.unit, mid, random_part=False)
            b = run_stagger(self.unit, mid, random_part=False)
            self.assertEqual(a, b)
            self.assertTrue(0 <= a < STAGGER_SLOTS, a)
            slots.append(a)
        self.assertGreaterEqual(len(set(slots)), 4, f"seven hosts share too few slots: {slots}")

    def test_random_part_is_bounded(self) -> None:
        mid = "0123456789abcdef0123456789abcdef"
        slot = run_stagger(self.unit, mid, random_part=False)
        for _ in range(20):
            v = run_stagger(self.unit, mid)
            self.assertTrue(slot <= v < slot + STAGGER_RANDOM, (slot, v))

    def test_the_wait_fits_inside_the_start_timeout(self) -> None:
        worst = STAGGER_SLOTS - 1 + STAGGER_RANDOM - 1
        self.assertLess(worst + 10, seconds(POLICY[("Service", "TimeoutStartSec")]))

    def test_the_stagger_is_identical_in_both_generators(self) -> None:
        g = load_gen()
        self.assertEqual(stagger_line(self.unit), stagger_line(g.render_unit("/x", "/y", "/z")))


def alert_rules(text: str) -> dict[str, dict[str, str]]:
    rules: dict[str, dict[str, str]] = {}
    for block in re.split(r"\n\s*- alert: ", text)[1:]:
        name, _, body = block.partition("\n")
        fields = {}
        for key in ("expr", "for", "severity"):
            m = re.search(rf"^\s*{key}: (.+)$", body, re.M)
            if m:
                fields[key] = m.group(1).strip()
        rules[name.strip()] = fields
    return rules


class Alerts(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = alert_rules(ALERTS.read_text())

    def test_memory_rules_use_the_units_hard_limit(self) -> None:
        cap = POLICY[("Service", "MemoryMax")]
        self.assertTrue(cap.endswith("M"))
        mib = cap[:-1]
        for name, frac in (("ProducerMemoryNearCap", "0.85"), ("ProducerMemoryAtCap", "0.95")):
            with self.subTest(rule=name):
                self.assertIn(name, self.rules)
                self.assertEqual(
                    self.rules[name]["expr"],
                    f'process_resident_memory_bytes{{job="citrate-node"}} > {frac} * {mib} * 1024 * 1024',
                )

    def test_every_b20_rule_has_a_window_and_a_severity(self) -> None:
        want = {
            "ProducerMemoryNearCap": ("warning", 300, 3600),
            "ProducerMemoryAtCap": ("critical", 60, 300),
            "ProducerMemoryMetricMissing": ("critical", 300, 3600),
            "ProducerHeadStale": ("critical", 60, 600),
            "FleetHeadStale": ("critical", 0, 300),
            "ProducerHeadBehindFleet": ("warning", 60, 900),
            "ProducerHeadMetricAbsent": ("critical", 300, 3600),
        }
        for name, (sev, lo, hi) in want.items():
            with self.subTest(rule=name):
                r = self.rules.get(name)
                self.assertIsNotNone(r, f"{name} is missing from {ALERTS}")
                self.assertEqual(r["severity"], sev)
                self.assertIn("for", r)
                self.assertTrue(lo <= seconds(r["for"]) <= hi, r["for"])

    def test_head_age_rules_read_the_served_head_gauge(self) -> None:
        # citrate_producer_catchup_heights{kind="applied_tip"} is served by the node's
        # metrics server (core/api/src/metrics_server.rs) from the producer loop.
        for name in ("ProducerHeadStale", "FleetHeadStale", "ProducerHeadBehindFleet", "ProducerHeadMetricAbsent"):
            with self.subTest(rule=name):
                self.assertIn('citrate_producer_catchup_heights{job="citrate-node",kind="applied_tip"}', self.rules[name]["expr"])


if __name__ == "__main__":
    unittest.main()

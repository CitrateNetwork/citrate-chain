//! TOK1B genesis CEREMONY INPUTS (GEN-S1 N1-3; owner 2026-11-30 05:20Z and 06:45Z).
//!
//! Some genesis values are entered by the owner at the ceremony and never live in the
//! repository: the builder refuses to run without them, and their value reaches only the
//! generated genesis state.
//!
//! - `emission_topup_trigger_floor_min` / `_max` (salt-economics.toml `[open.key.*]`,
//!   consumers E1-3 and the governance parameter bounds): SECRET-VALUED. No value in repo
//!   text, fixtures or logs. [`CeremonyInputs`]'s `Debug` redacts them, and
//!   [`CeremonyInputs::manifest`] records only that they were entered.
//! - `GENESIS_MAINNET_BACKSTOP_TIMESTAMP` (G1-3 latest-mainnet backstop; owner 05:20Z Q7/Q8:
//!   2027-12-31): a ceremony input with no default, whose value may appear in the repo and
//!   in the run manifest.
//!
//! Inputs are read through a lookup (`std::env::var` at the ceremony), so tests pass a map
//! and never touch the process environment.

use crate::genesis::GenesisError;
use std::fmt;

/// One ceremony input: its environment name, and whether its value may be written down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CeremonyInput {
    pub env: &'static str,
    /// `false`: the value never appears in repo text, fixtures, logs or the manifest.
    pub value_public: bool,
}

pub const EMISSION_TOPUP_TRIGGER_FLOOR_MIN: CeremonyInput = CeremonyInput {
    env: "TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN",
    value_public: false,
};
pub const EMISSION_TOPUP_TRIGGER_FLOOR_MAX: CeremonyInput = CeremonyInput {
    env: "TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MAX",
    value_public: false,
};
pub const GENESIS_MAINNET_BACKSTOP_TIMESTAMP: CeremonyInput = CeremonyInput {
    env: "GENESIS_MAINNET_BACKSTOP_TIMESTAMP",
    value_public: true,
};

/// The G1-3 latest-mainnet backstop the owner set: 2027-12-31T23:59:59Z (owner 2026-11-30
/// 05:20Z Q7/Q8; the value may appear in the repository). The ceremony input must equal it.
pub const OWNER_MAINNET_BACKSTOP_TIMESTAMP: u64 = 1_830_297_599;

/// Every input the TOK1B builder refuses to run without.
pub const REQUIRED: [CeremonyInput; 3] = [
    EMISSION_TOPUP_TRIGGER_FLOOR_MIN,
    EMISSION_TOPUP_TRIGGER_FLOOR_MAX,
    GENESIS_MAINNET_BACKSTOP_TIMESTAMP,
];

/// The ceremony inputs, read and checked. Only the builder holds them.
#[derive(Clone, PartialEq, Eq)]
pub struct CeremonyInputs {
    topup_trigger_floor_min: u128,
    topup_trigger_floor_max: u128,
    mainnet_backstop_timestamp: u64,
}

impl fmt::Debug for CeremonyInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CeremonyInputs")
            .field("topup_trigger_floor_min", &"<entered>")
            .field("topup_trigger_floor_max", &"<entered>")
            .field(
                "mainnet_backstop_timestamp",
                &self.mainnet_backstop_timestamp,
            )
            .finish()
    }
}

fn pending(input: &CeremonyInput, why: &str) -> GenesisError {
    GenesisError::Invalid(format!(
        "REQUIRED CEREMONY INPUT {}: {why}; the owner enters it at the TOK1B ceremony \
         (never a default, never in the repository{})",
        input.env,
        if input.value_public {
            ""
        } else {
            ", never logged"
        }
    ))
}

fn read(
    get: &dyn Fn(&str) -> Option<String>,
    input: &CeremonyInput,
) -> Result<String, GenesisError> {
    match get(input.env) {
        Some(v) if !v.trim().is_empty() => Ok(v.trim().to_string()),
        _ => Err(pending(input, "missing")),
    }
}

impl CeremonyInputs {
    /// Read every [`REQUIRED`] input through `get`. Refuses a missing or empty input, a value
    /// that is not a decimal integer, a zero floor minimum, a floor range with min above max,
    /// and any backstop other than [`OWNER_MAINNET_BACKSTOP_TIMESTAMP`].
    /// A refusal names the input, never its value.
    pub fn read(get: &dyn Fn(&str) -> Option<String>) -> Result<Self, GenesisError> {
        let min_s = read(get, &EMISSION_TOPUP_TRIGGER_FLOOR_MIN)?;
        let max_s = read(get, &EMISSION_TOPUP_TRIGGER_FLOOR_MAX)?;
        let backstop_s = read(get, &GENESIS_MAINNET_BACKSTOP_TIMESTAMP)?;
        let min: u128 = min_s
            .parse()
            .map_err(|_| pending(&EMISSION_TOPUP_TRIGGER_FLOOR_MIN, "not a decimal integer"))?;
        let max: u128 = max_s
            .parse()
            .map_err(|_| pending(&EMISSION_TOPUP_TRIGGER_FLOOR_MAX, "not a decimal integer"))?;
        if min == 0 {
            return Err(pending(&EMISSION_TOPUP_TRIGGER_FLOOR_MIN, "zero"));
        }
        if min > max {
            return Err(pending(
                &EMISSION_TOPUP_TRIGGER_FLOOR_MAX,
                "below the entered minimum",
            ));
        }
        let backstop: u64 = backstop_s.parse().map_err(|_| {
            pending(
                &GENESIS_MAINNET_BACKSTOP_TIMESTAMP,
                "not a unix timestamp in seconds",
            )
        })?;
        if backstop != OWNER_MAINNET_BACKSTOP_TIMESTAMP {
            return Err(pending(
                &GENESIS_MAINNET_BACKSTOP_TIMESTAMP,
                "not the owner's backstop 1830297599 (2027-12-31T23:59:59Z, owner 05:20Z)",
            ));
        }
        Ok(Self {
            topup_trigger_floor_min: min,
            topup_trigger_floor_max: max,
            mainnet_backstop_timestamp: backstop,
        })
    }

    /// The entered security-floor bounds, for the step that writes them into the genesis
    /// state. Never log or persist the result anywhere else.
    pub fn topup_trigger_floor_bounds(&self) -> (u128, u128) {
        (self.topup_trigger_floor_min, self.topup_trigger_floor_max)
    }

    /// The G1-3 latest-mainnet backstop (unix seconds).
    pub fn mainnet_backstop_timestamp(&self) -> u64 {
        self.mainnet_backstop_timestamp
    }

    /// The run-manifest lines for these inputs (sorted by name): a public value is written,
    /// a secret-valued input is recorded only as entered.
    pub fn manifest(&self) -> Vec<(&'static str, String)> {
        let mut out: Vec<(&'static str, String)> = REQUIRED
            .iter()
            .map(|i| {
                let v = if i.value_public {
                    self.mainnet_backstop_timestamp.to_string()
                } else {
                    "entered".to_string()
                };
                (i.env, v)
            })
            .collect();
        out.sort();
        out
    }
}

/// The spellings of the secret-valued ceremony inputs: the env name contains the generated
/// SCREAMING_CASE constant, which is the toml/json snake_case key in upper case.
const SECRET_SPELLINGS: [&str; 2] = [
    "emission_topup_trigger_floor_min",
    "emission_topup_trigger_floor_max",
];

/// Whether `line` gives a value to a security-floor bound: any of its spellings (any case)
/// followed on the same line by a number literal that is not part of an identifier (`u128`,
/// `INV-P1`) or a decision reference (`D-4`). Used by the repository tripwire (owner 06:45Z).
///
/// The literal `0` alone is skipped (and the scan goes on): it can never be a floor value,
/// since the minimum must be above zero and the maximum at least the minimum
/// ([`CeremonyInputs::read`] refuses both), so a bounds check such as `0 < min <= max`
/// reveals nothing.
/// Any other literal, `00777` and `0x30d40` included, still trips it (REVIEWER-GEN2, #566).
pub fn line_assigns_a_floor_value(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    let bytes = low.as_bytes();
    SECRET_SPELLINGS.iter().any(|name| {
        low.match_indices(name).any(|(i, _)| {
            let rest = bytes.get(i.saturating_add(name.len())..).unwrap_or(&[]);
            let mut prev2: Option<u8> = None;
            let mut prev: Option<u8> = None;
            let mut k = 0usize;
            while let Some(&c) = rest.get(k) {
                if c.is_ascii_digit() {
                    let in_ident = prev.is_some_and(|p| p.is_ascii_alphanumeric() || p == b'_');
                    let decision_ref =
                        prev == Some(b'-') && prev2.is_some_and(|p| p.is_ascii_alphabetic());
                    if !in_ident && !decision_ref {
                        let len = rest
                            .get(k..)
                            .unwrap_or(&[])
                            .iter()
                            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
                            .count();
                        if rest.get(k..k.saturating_add(len)) != Some(b"0".as_slice()) {
                            return true;
                        }
                    }
                }
                prev2 = prev;
                prev = Some(c);
                k = k.saturating_add(1);
            }
            false
        })
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A TEST SENTINEL, not a floor value: no fixture ever carries a real one.
    pub(crate) const SENTINEL_FLOOR: &str = "424242";

    pub(crate) fn sentinel_inputs() -> HashMap<&'static str, String> {
        HashMap::from([
            (
                EMISSION_TOPUP_TRIGGER_FLOOR_MIN.env,
                SENTINEL_FLOOR.to_string(),
            ),
            (
                EMISSION_TOPUP_TRIGGER_FLOOR_MAX.env,
                SENTINEL_FLOOR.to_string(),
            ),
            // 2027-12-31T23:59:59Z, the owner's backstop (05:20Z; the lead's value; public).
            (
                GENESIS_MAINNET_BACKSTOP_TIMESTAMP.env,
                "1830297599".to_string(),
            ),
        ])
    }

    fn read_map(m: &HashMap<&'static str, String>) -> Result<CeremonyInputs, GenesisError> {
        CeremonyInputs::read(&|k| m.get(k).cloned())
    }

    #[test]
    fn the_builder_inputs_read_when_every_one_is_entered() {
        let i = read_map(&sentinel_inputs()).expect("inputs");
        assert_eq!(i.mainnet_backstop_timestamp(), 1_830_297_599);
        assert_eq!(i.topup_trigger_floor_bounds(), (424_242, 424_242));
    }

    #[test]
    fn each_missing_ceremony_input_is_refused_by_name() {
        for input in REQUIRED {
            for absent in [None, Some(String::new()), Some("   ".to_string())] {
                let mut m = sentinel_inputs();
                match &absent {
                    None => {
                        m.remove(input.env);
                    }
                    Some(v) => {
                        m.insert(input.env, v.clone());
                    }
                }
                let e = read_map(&m).expect_err("refused").to_string();
                assert!(e.contains(input.env), "{e}");
                assert!(e.contains("REQUIRED CEREMONY INPUT"), "{e}");
            }
        }
    }

    #[test]
    fn malformed_inputs_are_refused_without_echoing_the_value() {
        let cases = [
            (EMISSION_TOPUP_TRIGGER_FLOOR_MIN.env, "12x9817"),
            (EMISSION_TOPUP_TRIGGER_FLOOR_MAX.env, "-98173"),
            (GENESIS_MAINNET_BACKSTOP_TIMESTAMP.env, "2027-12-31"),
            (GENESIS_MAINNET_BACKSTOP_TIMESTAMP.env, "0"),
        ];
        for (k, v) in cases {
            let mut m = sentinel_inputs();
            m.insert(k, v.to_string());
            let e = read_map(&m).expect_err("refused").to_string();
            assert!(e.contains(k), "{e}");
            assert!(
                !e.contains(v) || v == "0",
                "the refusal echoes the value: {e}"
            );
        }
        let mut m = sentinel_inputs();
        m.insert(EMISSION_TOPUP_TRIGGER_FLOOR_MIN.env, "424243".to_string());
        let e = read_map(&m).expect_err("min above max").to_string();
        assert!(e.contains(EMISSION_TOPUP_TRIGGER_FLOOR_MAX.env), "{e}");
        assert!(!e.contains("424243") && !e.contains(SENTINEL_FLOOR), "{e}");
    }

    #[test]
    fn floor_values_never_reach_debug_output_or_the_manifest() {
        let i = read_map(&sentinel_inputs()).expect("inputs");
        let dbg = format!("{i:?}");
        assert!(!dbg.contains(SENTINEL_FLOOR), "{dbg}");
        assert!(dbg.contains("1830297599"), "the backstop is public: {dbg}");
        let manifest = i.manifest();
        assert_eq!(manifest.len(), REQUIRED.len());
        for (k, v) in &manifest {
            assert!(!v.contains(SENTINEL_FLOOR), "{k} = {v}");
        }
        assert!(manifest
            .iter()
            .any(|(k, v)| *k == GENESIS_MAINNET_BACKSTOP_TIMESTAMP.env && v == "1830297599"));
        assert_eq!(
            manifest
                .iter()
                .filter(|(_, v)| v.as_str() == "entered")
                .count(),
            2
        );
    }

    /// Tripwire (owner 06:45Z; chain#561 review TOK-REV-9 P1): no repository file assigns a
    /// value to a secret-valued ceremony input, under any of its spellings (the env name, the
    /// generated SCREAMING_CASE constant, the toml/json snake_case key). Scans every file under
    /// the repository root except build outputs, vendored libraries and scratch PR bodies.
    #[test]
    fn no_repository_file_carries_a_floor_value() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let this_file = std::path::Path::new(file!())
            .file_name()
            .expect("name")
            .to_owned();
        let mut scanned = 0usize;
        let mut stack = vec![root.clone()];
        while let Some(p) = stack.pop() {
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if meta.is_dir() {
                let rel = p
                    .strip_prefix(&root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                if [".git", "target", "node_modules"].contains(&name.as_str())
                    || ["contracts/lib", "contracts/out", "contracts/cache"].contains(&rel.as_str())
                {
                    continue;
                }
                for e in std::fs::read_dir(&p).expect("read_dir").flatten() {
                    stack.push(e.path());
                }
                continue;
            }
            if !meta.is_file()
                || p.file_name() == Some(this_file.as_os_str())
                || name.starts_with(".pr-body")
                || name.starts_with(".body-")
            {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            scanned += 1;
            for line in text.lines() {
                assert!(
                    !line_assigns_a_floor_value(line),
                    "{}: assigns a value to a security-floor bound: {}",
                    p.display(),
                    line.trim()
                );
            }
        }
        assert!(
            scanned > 500,
            "the scan found the repository ({scanned} files)"
        );
    }

    #[test]
    fn the_floor_tripwire_catches_every_spelling() {
        // RED probes (TOK-REV-9 P1 a, b, c, and the control).
        for line in [
            "TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN=777",
            r#"  "TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN": "777","#,
            r#"std::env::set_var("TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MAX", "777");"#,
            "pub const EMISSION_TOPUP_TRIGGER_FLOOR_MIN: u128 = 777;",
            "emission_topup_trigger_floor_max = 777",
            r#""emission_topup_trigger_floor_min": 777,"#,
            "CONSTANT TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN = 777",
            "EMISSION_TOPUP_TRIGGER_FLOOR_MIN == 1_000",
            // A zero is skipped, never the rest of the line (REVIEWER-GEN2, #566).
            r#"require(m != 0, "TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN: 0 < min <= 777");"#,
            "EMISSION_TOPUP_TRIGGER_FLOOR_MIN = 0x30d40",
            "EMISSION_TOPUP_TRIGGER_FLOOR_MAX=00777",
        ] {
            assert!(line_assigns_a_floor_value(line), "missed: {line}");
        }
        // Allowed: the bare name, an empty or [open] value, type names, decision refs.
        for line in [
            "TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN=",
            "pub const EMISSION_TOPUP_TRIGGER_FLOOR_MIN: Option<u128> = None;",
            "[open.key.emission_topup_trigger_floor_min]",
            r#""emission_topup_trigger_floor_max": null,"#,
            "| `emission_topup_trigger_floor_min` | fixed by the owner | INV-E5, INV-E8, INV-P1 (D-4) |",
            r#"    env: "TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MAX","#,
            // REVIEWER-GEN2 (#566): the deploy script's bounds check names no value; its only
            // literal is 0, which can never be a floor (min > 0 is enforced, max >= min).
            r#"        require(p.floorMin != 0 && p.floorMin <= p.floorMax, "TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN/MAX: 0 < min <= max");"#,
            "EMISSION_TOPUP_TRIGGER_FLOOR_MIN must be > 0",
        ] {
            assert!(!line_assigns_a_floor_value(line), "false positive: {line}");
        }
    }

    /// chain#561 review (TOK-REV-6): a zero floor minimum is refused, and the backstop must be
    /// the owner's 2027-12-31T23:59:59Z exactly (GenesisCheck pins it; owner 05:20Z).
    #[test]
    fn a_zero_floor_minimum_and_any_other_backstop_are_refused() {
        let mut m = sentinel_inputs();
        m.insert(EMISSION_TOPUP_TRIGGER_FLOOR_MIN.env, "0".to_string());
        let e = read_map(&m).expect_err("zero minimum").to_string();
        assert!(e.contains(EMISSION_TOPUP_TRIGGER_FLOOR_MIN.env), "{e}");
        for other in ["1830211200", "1830297600", "1830297598", "4102444800"] {
            let mut m = sentinel_inputs();
            m.insert(GENESIS_MAINNET_BACKSTOP_TIMESTAMP.env, other.to_string());
            let e = read_map(&m)
                .expect_err("not the owner's backstop")
                .to_string();
            assert!(e.contains(GENESIS_MAINNET_BACKSTOP_TIMESTAMP.env), "{e}");
        }
        assert_eq!(OWNER_MAINNET_BACKSTOP_TIMESTAMP, 1_830_297_599);
    }
}

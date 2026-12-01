//! TOK1B T1-7: self-test of the trace-conformance harness template
//! (`tests/support/tla_conformance.rs`). Each helper is shown to accept what it should
//! and to refuse a seeded-bad input, so a suite built on it cannot pass vacuously.

#[path = "support/tla_conformance.rs"]
mod tla_conformance;

use tla_conformance::{
    cfgs_for, gating_problems, parse_cfg, repo_root, walk, Expect, Rng, Spec, TraceModel,
};

// ---------------------------------------------------------------------------
// Static layer, on a module that is on main (the finality spec).
// ---------------------------------------------------------------------------

fn finality() -> Spec {
    Spec::load(
        &repo_root().join("specs/tla/consensus"),
        "CheckpointFinalitySafety",
    )
}

#[test]
fn spec_helpers_read_the_finality_module() {
    let s = finality();
    assert!(s.defines("SignVote(n, h) =="));
    assert!(s
        .action_problems(&["Propose", "SignVote", "Finalize", "Restart"])
        .is_empty());
    let bad = s.action_problems(&["NoSuchAction"]);
    assert_eq!(bad.len(), 2, "undefined and unreachable: {bad:?}");
    assert!(s.next_body().is_some_and(|n| n.contains("SignVote(")));
}

#[test]
fn parse_cfg_reads_the_finality_gating_cfg() {
    let dir = repo_root().join("specs/tla/consensus");
    let text = std::fs::read_to_string(dir.join("CheckpointFinalitySafety.cfg")).expect("cfg");
    let c = parse_cfg("CheckpointFinalitySafety.cfg", &text);
    assert!(
        c.invariants.iter().any(|i| i == "NoConflictingFinality"),
        "{c:?}"
    );
    assert!(!c.constants.is_empty(), "constants parsed: {c:?}");
}

#[test]
fn parse_cfg_reads_block_style_lists() {
    // TOK-REV-2 on #540: TOK1B cfgs list invariants one per line under a bare
    // INVARIANTS / INVARIANT keyword; a parser that reads only same-line names makes
    // every gating check vacuous.
    let c = parse_cfg(
        "M.cfg",
        "\\* SPEC: M\n\\* EXPECT: pass\nSPECIFICATION Spec\nCONSTANTS\n    A = 3\nINVARIANTS\n    TypeOK\n    Inv1\n\n    \\* comment between\n    Inv2\nINVARIANT\n    Inv3\nPROPERTIES\n    Live\nCONSTRAINT Bound\n    NotAnInvariant\n",
    );
    assert_eq!(
        c.invariants,
        vec!["TypeOK", "Inv1", "Inv2", "Inv3"],
        "{c:?}"
    );
    assert_eq!(c.properties, vec!["Live"]);
    assert_eq!(c.constants.len(), 1, "{c:?}");
    let inline = parse_cfg("I.cfg", "CONSTANT N = 3\nCONSTANTS\n    M <- Small\n");
    assert_eq!(inline.constants.get("N").map(String::as_str), Some("3"));
    assert_eq!(inline.constants.get("M").map(String::as_str), Some("Small"));
    // With block-style cfgs the gating rules still bite.
    let set = [
        c.clone(),
        parse_cfg(
            "M_bad.negative.cfg",
            "\\* SPEC: M\n\\* EXPECT: violated Inv9\nINVARIANTS\n    Inv9\n",
        ),
    ];
    let p = gating_problems(&set, "M");
    assert!(
        p.iter()
            .any(|x| x.contains("not checked by any passing cfg")),
        "{p:?}"
    );
}

#[test]
fn parse_cfg_reads_headers_constants_and_lists() {
    let c = parse_cfg(
        "M_x.negative.cfg",
        "\\* SPEC: M\n\\* EXPECT: violated Inv1\n\\* note\nSPECIFICATION Spec\nCONSTANTS\n    A = 3\n    B <- SmallB\nINVARIANT Inv1\nINVARIANT Inv2\nPROPERTY Live\n",
    );
    assert_eq!(c.spec.as_deref(), Some("M"));
    assert_eq!(c.expect, Some(Expect::Violated("Inv1".into())));
    assert_eq!(c.invariants, vec!["Inv1", "Inv2"]);
    assert_eq!(c.properties, vec!["Live"]);
    assert_eq!(c.constants.get("A").map(String::as_str), Some("3"));
    assert_eq!(c.constants.get("B").map(String::as_str), Some("SmallB"));
}

// ---------------------------------------------------------------------------
// Gating rules of scripts/ci/tla_tok1b.sh, without TLC.
// ---------------------------------------------------------------------------

fn cfg(file: &str, body: &str) -> tla_conformance::Cfg {
    parse_cfg(file, body)
}

#[test]
fn gating_accepts_a_module_with_a_biting_negative() {
    let set = [
        cfg("M.cfg", "\\* SPEC: M\n\\* EXPECT: pass\nINVARIANT Inv\n"),
        cfg(
            "M_bad.negative.cfg",
            "\\* SPEC: M\n\\* EXPECT: violated Inv\nINVARIANT Inv\n",
        ),
    ];
    assert_eq!(gating_problems(&set, "M"), Vec::<String>::new());
}

#[test]
fn gating_refuses_each_seeded_gap() {
    let pass = cfg("M.cfg", "\\* SPEC: M\n\\* EXPECT: pass\nINVARIANT Inv\n");
    let neg = cfg(
        "M_bad.negative.cfg",
        "\\* SPEC: M\n\\* EXPECT: violated Inv\nINVARIANT Inv\n",
    );
    let cases: Vec<(Vec<tla_conformance::Cfg>, &str)> = vec![
        (vec![], "no cfg"),
        (vec![pass.clone()], "no .negative.cfg"),
        (vec![neg.clone()], "no passing cfg"),
        (
            vec![
                pass.clone(),
                cfg(
                    "M_bad.negative.cfg",
                    "\\* EXPECT: violated Inv\nINVARIANT Inv\n",
                ),
            ],
            "missing \\* SPEC:",
        ),
        (
            vec![
                pass.clone(),
                cfg("M_bad.negative.cfg", "\\* SPEC: M\nINVARIANT Inv\n"),
            ],
            "missing \\* EXPECT:",
        ),
        (
            vec![
                pass.clone(),
                cfg(
                    "M_bad.negative.cfg",
                    "\\* SPEC: M\n\\* EXPECT: pass\nINVARIANT Inv\n",
                ),
            ],
            "must expect a violation",
        ),
        (
            vec![
                pass.clone(),
                cfg(
                    "M_bad.negative.cfg",
                    "\\* SPEC: M\n\\* EXPECT: violated Other\nINVARIANT Inv\n",
                ),
            ],
            "does not check it",
        ),
        (
            vec![
                pass.clone(),
                cfg(
                    "M_bad.negative.cfg",
                    "\\* SPEC: M\n\\* EXPECT: violated Other\nINVARIANT Other\n",
                ),
            ],
            "not checked by any passing cfg",
        ),
    ];
    for (set, needle) in cases {
        let p = gating_problems(&set, "M");
        assert!(
            p.iter().any(|x| x.contains(needle)),
            "{needle:?} not in {p:?}"
        );
    }
}

#[test]
fn cfgs_for_finds_a_module_by_header_or_name() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("t1_7_cfgs_for");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    for (f, body) in [
        ("M.cfg", "\\* SPEC: M\n\\* EXPECT: pass\nINVARIANT Inv\n"),
        (
            "M_bad.negative.cfg",
            "\\* EXPECT: violated Inv\nINVARIANT Inv\n",
        ),
        ("Other.cfg", "\\* SPEC: Other\n\\* EXPECT: pass\n"),
        (
            "named_for_m.cfg",
            "\\* SPEC: M\n\\* EXPECT: pass\nINVARIANT Inv\n",
        ),
    ] {
        std::fs::write(dir.join(f), body).expect("write cfg");
    }
    let found: Vec<String> = cfgs_for(&dir, "M").into_iter().map(|c| c.file).collect();
    assert_eq!(
        found,
        vec!["M.cfg", "M_bad.negative.cfg", "named_for_m.cfg"]
    );
    let p = gating_problems(&cfgs_for(&dir, "M"), "M");
    assert!(
        p.iter().any(|x| x.contains("missing \\* SPEC:")),
        "headerless cfg reported: {p:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Trace layer: a toy module, a bounded counter with a guarded Inc and a Reset.
//
//   VARIABLE x
//   Inc   == x < Max /\ x' = x + 1
//   Reset == x' = 0
//   Inv   == x <= Max
//
// The "code" is a struct with the same actions; `buggy` drops Inc's guard, the kind
// of seeded bug a negative cfg models. The walk must catch it and name the seed.
// ---------------------------------------------------------------------------

const MAX: u32 = 3;

struct Counter {
    code: u32,
    shadow: u32,
    buggy: bool,
}

#[derive(Debug, Clone)]
enum Act {
    Inc,
    Reset,
}

impl Counter {
    fn code_inc(&mut self) -> bool {
        if self.buggy || self.code < MAX {
            self.code += 1;
            true
        } else {
            false
        }
    }
}

impl TraceModel for Counter {
    type Action = Act;
    fn actions(&self, _rng: &mut Rng) -> Vec<(Act, bool)> {
        vec![(Act::Inc, self.shadow < MAX), (Act::Reset, true)]
    }
    fn apply(&mut self, a: &Act) -> bool {
        match a {
            Act::Inc => {
                let took = self.code_inc();
                if self.shadow < MAX {
                    self.shadow += 1;
                }
                took
            }
            Act::Reset => {
                self.code = 0;
                self.shadow = 0;
                true
            }
        }
    }
    fn check(&self) -> Result<(), String> {
        if self.code > MAX {
            return Err(format!("Inv: x = {} > Max", self.code));
        }
        if self.code != self.shadow {
            return Err(format!(
                "code x = {} but model x = {}",
                self.code, self.shadow
            ));
        }
        Ok(())
    }
}

#[test]
fn walk_accepts_conforming_code() {
    let n = walk(
        || Counter {
            code: 0,
            shadow: 0,
            buggy: false,
        },
        1..=50,
        40,
    )
    .unwrap_or_else(|f| panic!("conforming code failed: {f:?}"));
    assert!(n > 0, "the walk took steps");
}

#[test]
fn walk_catches_a_dropped_guard_and_names_the_seed() {
    let f = walk(
        || Counter {
            code: 0,
            shadow: 0,
            buggy: true,
        },
        1..=50,
        40,
    )
    .expect_err("the dropped guard must be caught");
    assert!(f.seed >= 1 && f.step >= 1, "{f:?}");
    assert!(f.reason.contains("guard says false"), "{f:?}");
    assert!(
        f.trace.last().is_some_and(|t| t.starts_with("Inc")),
        "{f:?}"
    );
    // Deterministic: the same seed fails at the same step.
    let again = walk(
        || Counter {
            code: 0,
            shadow: 0,
            buggy: true,
        },
        [f.seed],
        40,
    )
    .expect_err("replays");
    assert_eq!((again.seed, again.step), (f.seed, f.step));
}

#[test]
fn rng_is_deterministic_and_bounded() {
    let (mut a, mut b) = (Rng::new(7), Rng::new(7));
    for _ in 0..100 {
        assert_eq!(a.next(), b.next());
    }
    let mut r = Rng::new(9);
    assert!((0..1000).all(|_| r.below(5) < 5));
    assert_eq!(r.below(0), 0);
}

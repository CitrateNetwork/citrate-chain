//! TOK1B T1-7: the trace-conformance harness template for the TOK1B specs
//! (`specs/tla/tok1b/`), after `finality_tla_conformance.rs`.
//!
//! A conformance suite for one TOK1B module has the same two layers as the finality one:
//!
//! 1. **Static.** The module defines every action the code maps to, each action is
//!    reachable from `Next`, every cfg carries the `\* SPEC:` / `\* EXPECT:` headers the
//!    gating job (`scripts/ci/tla_tok1b.sh`, T1-6) reads, the module has at least one
//!    `.negative.cfg` whose expected violation is an invariant the passing cfg checks,
//!    and the constants the model uses are the Rust ones.
//! 2. **Trace.** Seeded random walks drive the real Rust state machine through the
//!    model's actions while a shadow of the TLA+ state checks, after every step, the
//!    model's invariants on the Rust state and that each action is enabled in Rust
//!    exactly when the model's guard allows it.
//!
//! Use it from an integration test of any crate in this workspace:
//!
//! ```ignore
//! #[path = "../../consensus/tests/support/tla_conformance.rs"]   // from another crate
//! mod tla_conformance;
//! use tla_conformance::{Spec, gating_problems, walk, TraceModel};
//! ```
//!
//! and implement [`TraceModel`] for the module: `actions` lists the model's actions
//! with their model guards, `apply` performs one on the Rust code and on the shadow,
//! `check` asserts the invariants. [`walk`] reports the seed, the step and the action
//! trace of the first failure, so a failure replays deterministically.

#![allow(dead_code)] // each suite uses the part it needs

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::path::{Path, PathBuf};

/// The repository root (this file lives in `core/consensus/tests/support/`).
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("specs/tla").is_dir())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")))
}

/// The TOK1B spec directory.
pub fn tok1b_dir() -> PathBuf {
    repo_root().join("specs/tla/tok1b")
}

/// A TLA+ module's text.
pub struct Spec {
    pub name: String,
    pub text: String,
}

impl Spec {
    /// Read `<dir>/<name>.tla`. A missing module is a test failure naming the file.
    pub fn load(dir: &Path, name: &str) -> Self {
        let path = dir.join(format!("{name}.tla"));
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("TLA+ module {} not readable: {e}", path.display()));
        Spec {
            name: name.to_string(),
            text,
        }
    }

    pub fn from_text(name: &str, text: &str) -> Self {
        Spec {
            name: name.to_string(),
            text: text.to_string(),
        }
    }

    /// The right-hand side of a one-line definition `Name == <expr>`.
    pub fn definition(&self, name: &str) -> Option<&str> {
        let prefix = format!("{name} ==");
        self.text
            .lines()
            .find_map(|l| l.trim_start().strip_prefix(prefix.as_str()))
            .map(str::trim)
    }

    /// Whether the module defines `head` (e.g. `"Propose(n, h) =="`).
    pub fn defines(&self, head: &str) -> bool {
        self.text.lines().any(|l| l.trim_start().starts_with(head))
    }

    /// The text of `Next == ...` up to the next top-level definition.
    pub fn next_body(&self) -> Option<String> {
        let mut out = String::new();
        let mut inside = false;
        for line in self.text.lines() {
            if !inside {
                if let Some(rest) = line.strip_prefix("Next ==") {
                    inside = true;
                    out.push_str(rest);
                    out.push('\n');
                }
                continue;
            }
            // A top-level definition starts in column 0 with `Name ==` or `Name(..) ==`.
            let top = !line.starts_with(char::is_whitespace)
                && line.contains("==")
                && !line.trim_start().starts_with("\\*");
            if top || line.starts_with("====") {
                break;
            }
            out.push_str(line);
            out.push('\n');
        }
        inside.then_some(out)
    }

    /// Every action in `actions` (names without arguments) defined and reachable from Next.
    pub fn action_problems(&self, actions: &[&str]) -> Vec<String> {
        let next = self.next_body();
        let mut out = Vec::new();
        for a in actions {
            let defined = self
                .text
                .lines()
                .any(|l| l.starts_with(&format!("{a}(")) || l.starts_with(&format!("{a} ==")));
            if !defined {
                out.push(format!("{}: action {a} is not defined", self.name));
            }
            match &next {
                Some(n) if n.contains(a) => {}
                Some(_) => out.push(format!(
                    "{}: action {a} is not reachable from Next",
                    self.name
                )),
                None => out.push(format!("{}: no Next definition", self.name)),
            }
        }
        out
    }
}

/// What the gating job expects of one cfg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    Pass,
    Violated(String),
}

/// One TLC config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cfg {
    pub file: String,
    /// `\* SPEC: <Module>`.
    pub spec: Option<String>,
    /// `\* EXPECT: pass` or `\* EXPECT: violated <Invariant>`.
    pub expect: Option<Expect>,
    pub invariants: Vec<String>,
    pub properties: Vec<String>,
    /// `Name = value` and `Name <- definition`, by name.
    pub constants: BTreeMap<String, String>,
}

/// Parse a cfg the way `tla_tok1b.sh` reads its headers and TLC reads its body.
pub fn parse_cfg(file: &str, text: &str) -> Cfg {
    let mut cfg = Cfg {
        file: file.to_string(),
        spec: None,
        expect: None,
        invariants: vec![],
        properties: vec![],
        constants: BTreeMap::new(),
    };
    // The keyword section a continuation line belongs to: TLC cfgs list names either on
    // the keyword's line or one per line below it (block style, as the TOK1B cfgs do).
    #[derive(PartialEq)]
    enum Section {
        Constants,
        Invariants,
        Properties,
        Other,
    }
    let mut section = Section::Other;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(v) = line.strip_prefix("\\* SPEC:") {
            cfg.spec.get_or_insert_with(|| v.trim().to_string());
            continue;
        }
        if let Some(v) = line.strip_prefix("\\* EXPECT:") {
            let v = v.trim();
            let e = match v.strip_prefix("violated ") {
                Some(inv) => Expect::Violated(inv.trim().to_string()),
                None if v == "pass" => Expect::Pass,
                None => continue,
            };
            cfg.expect.get_or_insert(e);
            continue;
        }
        if line.is_empty() || line.starts_with("\\*") {
            continue;
        }
        let mut words = line.split_whitespace();
        let first = words.next();
        let keyword = match first {
            Some("CONSTANTS") | Some("CONSTANT") => Some(Section::Constants),
            Some("INVARIANT") | Some("INVARIANTS") => Some(Section::Invariants),
            Some("PROPERTY") | Some("PROPERTIES") => Some(Section::Properties),
            Some("SPECIFICATION")
            | Some("INIT")
            | Some("NEXT")
            | Some("SYMMETRY")
            | Some("CONSTRAINT")
            | Some("CONSTRAINTS")
            | Some("ACTION_CONSTRAINT")
            | Some("ACTION_CONSTRAINTS")
            | Some("VIEW")
            | Some("CHECK_DEADLOCK")
            | Some("POSTCONDITION")
            | Some("ALIAS") => Some(Section::Other),
            _ => None,
        };
        let is_keyword = keyword.is_some();
        // Names on the keyword's own line, or the whole line in a continuing section.
        let names: Vec<&str> = match keyword {
            Some(k) => {
                section = k;
                words.collect()
            }
            None => line.split_whitespace().collect(),
        };
        match section {
            Section::Invariants => cfg.invariants.extend(names.iter().map(|n| n.to_string())),
            Section::Properties => cfg.properties.extend(names.iter().map(|n| n.to_string())),
            Section::Constants => {
                // `CONSTANT N = 3` on the keyword's line, or `N = 3` below it.
                let body = if is_keyword {
                    line.split_once(char::is_whitespace)
                        .map_or("", |(_, r)| r.trim())
                } else {
                    line
                };
                let (name, value) = match (body.split_once("<-"), body.split_once('=')) {
                    (Some((n, v)), _) => (n, v),
                    (None, Some((n, v))) => (n, v),
                    (None, None) => continue,
                };
                cfg.constants
                    .insert(name.trim().to_string(), value.trim().to_string());
            }
            Section::Other => {}
        }
    }
    cfg
}

/// Every `*.cfg` in `dir` whose `\* SPEC:` header names `module`, or whose file name
/// starts with `<module>_` / `<module>.` when it has no header (so a headerless cfg is
/// still found and reported).
pub fn cfgs_for(dir: &Path, module: &str) -> Vec<Cfg> {
    let mut out = vec![];
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Some(file) = p.file_name().and_then(|f| f.to_str()) else {
            continue;
        };
        if !file.ends_with(".cfg") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let cfg = parse_cfg(file, &text);
        let by_name =
            file.starts_with(&format!("{module}_")) || file.starts_with(&format!("{module}."));
        if cfg.spec.as_deref() == Some(module) || (cfg.spec.is_none() && by_name) {
            out.push(cfg);
        }
    }
    out
}

/// The gating rules of `tla_tok1b.sh` for one module, checked without TLC: every cfg
/// has both headers, at least one cfg passes, at least one `.negative.cfg` expects a
/// violation, and each expected violation is an invariant some passing cfg checks (a
/// negative of an unchecked invariant proves nothing about the passing run).
pub fn gating_problems(cfgs: &[Cfg], module: &str) -> Vec<String> {
    let mut out = vec![];
    if cfgs.is_empty() {
        out.push(format!("{module}: no cfg"));
        return out;
    }
    let mut checked: Vec<&str> = vec![];
    for c in cfgs {
        if c.spec.is_none() {
            out.push(format!("{}: missing \\* SPEC: header", c.file));
        }
        if c.expect.is_none() {
            out.push(format!("{}: missing \\* EXPECT: header", c.file));
        }
        if c.expect == Some(Expect::Pass) {
            checked.extend(c.invariants.iter().map(String::as_str));
        }
    }
    if !cfgs.iter().any(|c| c.expect == Some(Expect::Pass)) {
        out.push(format!("{module}: no passing cfg"));
    }
    let negatives: Vec<&Cfg> = cfgs
        .iter()
        .filter(|c| c.file.ends_with(".negative.cfg"))
        .collect();
    if negatives.is_empty() {
        out.push(format!(
            "{module}: no .negative.cfg (a vacuous invariant would pass)"
        ));
    }
    for n in negatives {
        match &n.expect {
            Some(Expect::Violated(inv)) => {
                if !n.invariants.contains(inv) {
                    out.push(format!(
                        "{}: expects {inv} violated but does not check it",
                        n.file
                    ));
                }
                if !checked.contains(&inv.as_str()) {
                    out.push(format!(
                        "{}: {inv} is not checked by any passing cfg",
                        n.file
                    ));
                }
            }
            Some(Expect::Pass) => out.push(format!(
                "{}: a negative cfg must expect a violation",
                n.file
            )),
            None => {}
        }
    }
    out
}

/// The deterministic PRNG of the finality walk (xorshift64*).
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        (self.next() % n as u64) as usize
    }
}

/// One module's Rust state machine plus its shadow of the TLA+ state.
pub trait TraceModel {
    type Action: Debug + Clone;
    /// Every action the model could take now, with whether the MODEL's guard allows it.
    fn actions(&self, rng: &mut Rng) -> Vec<(Self::Action, bool)>;
    /// Perform `action` on the Rust code and, when it was allowed, on the shadow.
    /// Returns whether the Rust code accepted it; the walk requires that to equal the
    /// model's guard (the code takes exactly the steps the spec allows).
    fn apply(&mut self, action: &Self::Action) -> bool;
    /// The model's invariants, evaluated on the Rust state against the shadow.
    fn check(&self) -> Result<(), String>;
}

/// A failed walk: where, and the actions that led there.
#[derive(Debug)]
pub struct WalkFailure {
    pub seed: u64,
    pub step: usize,
    pub reason: String,
    pub trace: Vec<String>,
}

/// Run `seeds` walks of `steps` steps each on fresh models from `fresh`. Returns the
/// number of accepted steps over all walks, or the first failure.
pub fn walk<M: TraceModel>(
    mut fresh: impl FnMut() -> M,
    seeds: impl IntoIterator<Item = u64>,
    steps: usize,
) -> Result<usize, WalkFailure> {
    let mut accepted = 0usize;
    for seed in seeds {
        let mut rng = Rng::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut m = fresh();
        let mut trace = vec![];
        let fail = |step, reason: String, trace: &Vec<String>| WalkFailure {
            seed,
            step,
            reason,
            trace: trace.clone(),
        };
        m.check()
            .map_err(|r| fail(0, format!("initial state: {r}"), &trace))?;
        for step in 1..=steps {
            let options = m.actions(&mut rng);
            if options.is_empty() {
                break;
            }
            let (action, allowed) = options[rng.below(options.len())].clone();
            trace.push(format!("{action:?} (model allows: {allowed})"));
            let took = m.apply(&action);
            if took != allowed {
                return Err(fail(
                    step,
                    format!(
                        "code {} {action:?} but the model guard says {allowed}",
                        if took { "took" } else { "refused" }
                    ),
                    &trace,
                ));
            }
            if took {
                accepted += 1;
            }
            m.check().map_err(|r| fail(step, r, &trace))?;
        }
    }
    Ok(accepted)
}

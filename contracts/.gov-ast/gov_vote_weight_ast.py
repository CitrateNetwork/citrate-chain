#!/usr/bin/env python3
"""TOK1B GOV-S1 G1-4 tripwire: no balance- or stake-weighted governance voting (INV-V2, INV-F2).

White paper G.7: one live membership token, one vote; SALT holdings and stake carry no votes.
This check reads the solc AST (solc --combined-json ast), so it resolves every call to the
declaration it actually reaches. Whitespace, comments, renamed handles and shadow types do not
change the result (review TOK-REV-2 / TOK-REV-7 on citrate-chain#512: the earlier semgrep
regexes matched names, not types).

Scope ("governance code"): every source unit under <root>/src/governance/, plus every function,
modifier, base contract, library and free function those units reach, wherever it lives.

Vote-weight code: every function, modifier and state initializer of a governor contract and of
its bases, plus everything reachable from them. A governor is every concrete contract under
src/governance/ except NON_GOVERNORS. Inside a governor only GOVERNOR_EXEMPT functions (which
never touch weight: the constructor wires roles, cancel is the guardian's veto, execute makes the
proposal's own call) are held to the governance-wide rule instead.

Rules (each finding names its rule):
  vote-call       vote-weight code calls an external function whose declaring type is not the
                  canonical ISbtElectorate (src/governance/ISbtElectorate.sol). Resolved through
                  the AST, so a same-named shadow contract, interface or library fails.
  gov-call        governance code calls an external function on a type outside GOV_TYPES
                  (each pinned to its canonical file), or an external library function.
  fn-pointer      a call through a function-type value (variable, parameter, struct member,
                  array element or expression): its target is unknown at compile time.
  low-level       inline assembly, staticcall, delegatecall, send, transfer, or a low-level
                  call anywhere except a governor's execute().
  balance-read    .balance of an address, or msg.value.
  create          contract creation with `new` (a deployed helper is unscanned code).
  electorate-abi  the canonical ISbtElectorate declares a function outside ELECTORATE_ABI.
  electorate-handle  the electorate is reached only through the governor's ONE immutable state
                  variable of type ISbtElectorate: every vote-weight call to ISbtElectorate must
                  have that variable as its receiver; no conversion of an address to
                  ISbtElectorate and no ISbtElectorate parameter, local or return value in
                  governance code (constructor parameters excepted). GenesisCheck pins that one
                  variable's value to the block-0 MemberSBT (review Claude R2 on #512).
  compile         solc failed; the check fails closed.

Usage (from contracts/, as CI runs it):
  python3 .gov-ast/gov_vote_weight_ast.py --root . [--solc solc]   scan; exit 1 on any finding
  python3 .gov-ast/gov_vote_weight_ast.py --self-test [--solc solc] every fixture gives its verdict

Fixtures: .gov-ast/fixtures/cases/*.sol, each with `// expect: <rule>` or `// expect: clean`,
compiled on top of .gov-ast/fixtures/base/ as src/governance/Case.sol (`// file: <path>` starts
another file). A red fixture passes only when its own rule fires, never through a compile error.

Scope of the guarantee: this check proves that governance code reads no balance, stake or
token-vote checkpoint on chain and reaches the electorate only through the pinned handle. It does
not by itself prove "one live token, one vote" (INV-V2): a weight table written by a role holder
would pass it. INV-V2 is the G1-1 forge suite's job (testFuzz_balanceNeverChangesWeight, each
counted token adds exactly 1 outside the Attestor-class cap, tally never above the electorate).

Placement: every governance contract in the TOK1B block 0 must live under src/governance/
(GenesisCheck T2-6 condition), and the GenesisCheck pins the electorate handle to the block-0
MemberSBT; this check covers what that code can call. TreasuryGovernor (src/, token-weighted)
leaves the TOK1B genesis in G1-3 (#519) and is outside this scope.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GOV_DIR = "src/governance"
ELECTORATE = ("ISbtElectorate", "src/governance/ISbtElectorate.sol")

# Everything SbtGovernor may read from the membership SBT (TOK1B INTERFACE, codex/LOG.md
# 01:59Z and 03:34Z; mintAttestorOf and countedForAttestorVote for INV-I8 / A2C-05, 08:08Z;
# countedForAttestorVoteAt, every term as of the snapshot, TOK-REV-9 on #567 / #530). Adding a name here is a
# reviewed interface change; a balance, stake or vote-checkpoint read never belongs here.
ELECTORATE_ABI = {
    "ownerOf",
    "isLive",
    "mintedAt",
    "liveCount",
    "liveAt",
    "liveCountAt",
    "mintAttestorOf",
    "countedForAttestorVote",
    "countedForAttestorVoteAt",
}

# Types governance code may call, each pinned to the file that must declare it.
GOV_TYPES = {
    "ISbtElectorate": "src/governance/ISbtElectorate.sol",
    "IClassGovernor": "src/governance/GovernedParameters.sol",
    "GovernedParameters": "src/governance/GovernedParameters.sol",
    "PrivilegedSunset": "src/governance/PrivilegedSunset.sol",
    "SbtGovernor": "src/governance/SbtGovernor.sol",
    "EmergencyPause": "src/governance/EmergencyPause.sol",
    "IPausable": "src/governance/IPausable.sol",
}

# Concrete contracts under src/governance/ that hold no votes. Every other concrete contract
# there is a governor, so a new contract is vote-weight code until a reviewed edit says otherwise.
NON_GOVERNORS = {"GovernedParameters", "EmergencyPause", "PrivilegedSunset"}

# Governor functions that never compute weight (checked with the governance-wide rule).
GOVERNOR_EXEMPT = {"constructor", "cancel", "execute"}

ADDRESS_LOW_LEVEL = {"call", "staticcall", "delegatecall", "send", "transfer", "callcode"}


class Finding:
    def __init__(self, rule: str, where: str, msg: str):
        self.rule, self.where, self.msg = rule, where, msg

    def __str__(self) -> str:
        return f"{self.where}: [{self.rule}] {self.msg}"


def read_remappings(root: Path) -> list[str]:
    f = root / "remappings.txt"
    if not f.is_file():
        return []
    return [l.strip() for l in f.read_text().splitlines() if l.strip() and not l.startswith("#")]


def compile_ast(root: Path, files: list[str], solc: str) -> tuple[dict | None, str]:
    cmd = [solc, "--combined-json", "ast", "--base-path", ".", "--allow-paths", "."]
    if (root / "lib").is_dir():
        cmd += ["--include-path", "lib"]
    cmd += read_remappings(root) + files
    p = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
    if p.returncode != 0:
        return None, p.stderr.strip()
    return json.loads(p.stdout), ""


class Ast:
    def __init__(self, out: dict, root: Path):
        self.root = root
        self.nodes: dict[int, dict] = {}
        self.parent: dict[int, dict] = {}
        self.unit_path: dict[int, str] = {}  # node id -> absolutePath of its source unit
        self.units: dict[str, dict] = {}
        self.file_index: list[str] = out.get("sourceList", [])
        self._text: dict[str, bytes] = {}
        for path, src in out["sources"].items():
            unit = src["AST"]
            self.units[unit.get("absolutePath", path)] = unit
            self._index(unit, None, unit.get("absolutePath", path))

    def _index(self, node, parent, path):
        if isinstance(node, dict):
            if "id" in node and "nodeType" in node:
                self.nodes[node["id"]] = node
                self.unit_path[node["id"]] = path
                if parent is not None:
                    self.parent[node["id"]] = parent
                parent = node
            for v in node.values():
                self._index(v, parent, path)
        elif isinstance(node, list):
            for v in node:
                self._index(v, parent, path)

    def where(self, node: dict) -> str:
        try:
            start, _, idx = (int(x) for x in node["src"].split(":"))
            path = self.file_index[idx]
            if path not in self._text:
                self._text[path] = (self.root / path).read_bytes()
            line = self._text[path][:start].count(b"\n") + 1
            return f"{path}:{line}"
        except Exception:  # noqa: BLE001 (location is best effort; the finding still stands)
            return self.unit_path.get(node.get("id", -1), "?")

    def contract_of(self, node_id: int) -> dict | None:
        n = self.nodes.get(node_id)
        while n is not None and n["nodeType"] != "ContractDefinition":
            n = self.parent.get(n["id"])
        return n


def walk(node, visit):
    if isinstance(node, dict):
        if "nodeType" in node:
            visit(node)
        for v in node.values():
            walk(v, visit)
    elif isinstance(node, list):
        for v in node:
            walk(v, visit)


def type_string(node: dict) -> str:
    return (node.get("typeDescriptions") or {}).get("typeString") or ""


def strip_callee(expr: dict) -> dict:
    while True:
        t = expr["nodeType"]
        if t == "FunctionCallOptions":
            expr = expr["expression"]
        elif t == "TupleExpression" and len(expr.get("components") or []) == 1 and expr["components"][0]:
            expr = expr["components"][0]
        else:
            return expr


class Checker:
    def __init__(self, ast: Ast):
        self.ast = ast
        self.findings: list[Finding] = []
        self._seen: set[tuple[int, str]] = set()

    def add(self, rule: str, node: dict, msg: str):
        self.findings.append(Finding(rule, self.ast.where(node), msg))

    def canonical(self, contract: dict, name: str, path: str) -> bool:
        return contract["name"] == name and self.ast.unit_path[contract["id"]] == path

    def is_electorate_type(self, type_name: dict | None) -> bool:
        """True when a TypeName (or a type expression) resolves to the canonical ISbtElectorate."""
        if not type_name:
            return False
        ref = type_name.get("referencedDeclaration")
        if ref is None:
            ref = (type_name.get("pathNode") or {}).get("referencedDeclaration")
        d = self.ast.nodes.get(ref) if ref is not None else None
        return d is not None and d["nodeType"] == "ContractDefinition" and self.canonical(d, *ELECTORATE)

    # A code unit is a function, modifier or state-variable initializer.
    def scan(self, unit: dict, level: str, owner: dict | None, queue: list):
        key = (unit["id"], level, (owner or {}).get("id"))
        if key in self._seen:
            return
        self._seen.add(key)
        fn_name = unit.get("name") if unit["nodeType"] == "FunctionDefinition" else None
        if unit["nodeType"] == "FunctionDefinition" and unit.get("kind") == "constructor":
            fn_name = "constructor"

        def follow(decl_id: int):
            d = self.ast.nodes.get(decl_id)
            if d is not None and d["nodeType"] in ("FunctionDefinition", "ModifierDefinition"):
                queue.append((d, level, owner))

        def visit(n: dict):
            t = n["nodeType"]
            if t == "InlineAssembly":
                self.add("low-level", n, "inline assembly in governance code")
            elif t == "ModifierInvocation":
                ref = (n.get("modifierName") or {}).get("referencedDeclaration")
                if ref is not None:
                    follow(ref)
            elif t == "MemberAccess":
                base = n["expression"]
                bt = type_string(base)
                if n["memberName"] == "balance" and bt.startswith("address"):
                    self.add("balance-read", n, "reads an address balance")
                if n["memberName"] == "value" and base.get("nodeType") == "Identifier" and base.get("name") == "msg":
                    self.add("balance-read", n, "reads msg.value (lock-to-vote is stake weight)")
                ref = n.get("referencedDeclaration")
                d = self.ast.nodes.get(ref) if ref is not None else None
                # `using L for T` attaches library functions; a reference without a call still
                # reaches code (function values are refused at the call site).
                if d is not None and d["nodeType"] == "FunctionDefinition" and not bt.startswith("contract "):
                    follow(ref)
            elif t == "Identifier":
                ref = n.get("referencedDeclaration")
                d = self.ast.nodes.get(ref) if ref is not None and ref >= 0 else None
                if d is not None and d["nodeType"] in ("FunctionDefinition", "ModifierDefinition"):
                    follow(ref)
            elif t == "FunctionCall":
                self.call(n, level, fn_name, owner)
            elif t == "VariableDeclaration" and not n.get("stateVariable") and self.is_electorate_type(n.get("typeName")):
                if not (fn_name == "constructor" and n["id"] in ctor_params):
                    self.add("electorate-handle", n, f"ISbtElectorate-typed parameter, local or return value `{n.get('name')}`")

        ctor_params: set[int] = set()
        if fn_name == "constructor":
            ctor_params = {v["id"] for v in (unit.get("parameters") or {}).get("parameters", [])}
        body_parts = []
        if unit["nodeType"] in ("FunctionDefinition", "ModifierDefinition"):
            body_parts = [unit.get("body"), unit.get("modifiers"), unit.get("parameters"), unit.get("returnParameters")]
        elif unit["nodeType"] == "VariableDeclaration":
            body_parts = [unit.get("value")]
        for part in body_parts:
            if part:
                walk(part, visit)

    def call(self, n: dict, level: str, fn_name: str | None, owner: dict | None):
        if n.get("kind") == "typeConversion" and self.is_electorate_type(n.get("expression")):
            self.add("electorate-handle", n, "converts an address to ISbtElectorate (only the pinned handle reaches the electorate)")
        if n.get("kind") in ("typeConversion", "structConstructorCall"):
            return
        callee = strip_callee(n["expression"])
        t = callee["nodeType"]
        if t == "NewExpression":
            tn = callee.get("typeName") or {}
            if tn.get("nodeType") != "ArrayTypeName" and not type_string(tn).startswith(("bytes", "string")):
                self.add("create", n, f"creates a contract ({type_string(tn)})")
            return
        if t == "ElementaryTypeNameExpression":
            return
        if t == "Identifier":
            ref = callee.get("referencedDeclaration")
            if ref is None or ref < 0:
                return  # builtin: keccak256, require, ecrecover, ...
            d = self.ast.nodes.get(ref)
            if d is None:
                self.add("fn-pointer", n, f"call to unresolved declaration {callee.get('name')}")
            elif d["nodeType"] == "VariableDeclaration":
                self.add("fn-pointer", n, f"call through function-type value `{callee.get('name')}`")
            return  # FunctionDefinition / Event / Error: internal, followed via Identifier
        if t != "MemberAccess":
            self.add("fn-pointer", n, f"call through a computed function value ({t})")
            return
        member = callee["memberName"]
        base = callee["expression"]
        bt = type_string(base)
        ref = callee.get("referencedDeclaration")
        d = self.ast.nodes.get(ref) if ref is not None else None
        if d is None:
            if bt.startswith("address") and member in ADDRESS_LOW_LEVEL:
                allowed = (
                    member == "call"
                    and level == "gov"
                    and fn_name == "execute"
                    and owner is not None
                    and owner.get("_governor")
                )
                if not allowed:
                    self.add("low-level", n, f"low-level .{member} on an address")
            return  # builtin members: abi.*, push/pop, bytes.concat, ...
        if d["nodeType"] == "VariableDeclaration":
            scope = self.ast.nodes.get(d.get("scope", -1))
            if bt.startswith("contract ") and scope is not None and scope["nodeType"] == "ContractDefinition":
                self.external(n, scope, member, level, receiver=base, owner=owner)  # public getter of another contract
            else:
                self.add("fn-pointer", n, f"call through function-type member `{member}`")
            return
        if d["nodeType"] != "FunctionDefinition":
            return
        scope = self.ast.contract_of(d["id"])
        if scope is None:
            return  # free function: internal, followed
        if bt.startswith("contract "):
            self.external(n, scope, member, level, receiver=base, owner=owner)
        elif scope.get("contractKind") == "library" and d.get("visibility") in ("public", "external"):
            self.external(n, scope, member, level, library=True)
        # else: internal call to a base (Base.f, super.f) or an internal library function

    def external(
        self,
        n: dict,
        scope: dict,
        member: str,
        level: str,
        library: bool = False,
        receiver: dict | None = None,
        owner: dict | None = None,
    ):
        name = scope["name"]
        if level == "vote":
            if not library and self.canonical(scope, *ELECTORATE):
                handles = (owner or {}).get("_electorate_ids", set())
                r = strip_callee(receiver) if receiver else None
                if r is None or r.get("nodeType") != "Identifier" or r.get("referencedDeclaration") not in handles:
                    self.add(
                        "electorate-handle",
                        n,
                        f"ISbtElectorate.{member} called on a receiver other than the governor's one immutable electorate handle",
                    )
                return
            if library or not self.canonical(scope, *ELECTORATE):
                where = self.ast.unit_path[scope["id"]]
                self.add(
                    "vote-call",
                    n,
                    f"vote-weight code calls {name}.{member} (declared in {where}); only {ELECTORATE[0]} "
                    f"from {ELECTORATE[1]} is allowed",
                )
            return
        pinned = GOV_TYPES.get(name)
        if library or pinned is None or not self.canonical(scope, name, pinned):
            where = self.ast.unit_path[scope["id"]]
            self.add("gov-call", n, f"governance code calls {name}.{member} (declared in {where})")


def run(root: Path, solc: str) -> list[Finding]:
    gov = root / GOV_DIR
    files = sorted(str(p.relative_to(root)) for p in gov.rglob("*.sol")) if gov.is_dir() else []
    if not files:
        print(f"gov_vote_weight_ast: no Solidity under {gov}; nothing to scan")
        return []
    out, err = compile_ast(root, files, solc)
    if out is None:
        return [Finding("compile", GOV_DIR, f"solc failed, failing closed:\n{err}")]
    ast = Ast(out, root)
    ck = Checker(ast)
    queue: list = []

    electorate_seen = False
    for path, unit in ast.units.items():
        in_gov = path.startswith(GOV_DIR + "/")
        for top in unit.get("nodes", []):
            if top["nodeType"] == "FunctionDefinition" and in_gov:
                queue.append((top, "gov", None))
            if top["nodeType"] != "ContractDefinition":
                continue
            if ck.canonical(top, *ELECTORATE):
                electorate_seen = True
                for f in top.get("nodes", []):
                    if f["nodeType"] == "FunctionDefinition" and f.get("name") not in ELECTORATE_ABI:
                        ck.add("electorate-abi", f, f"ISbtElectorate declares {f.get('name')}, outside ELECTORATE_ABI")
            if not in_gov or top.get("contractKind") == "interface":
                continue
            governor = top.get("contractKind") == "contract" and not top.get("abstract") and top["name"] not in NON_GOVERNORS
            top["_governor"] = governor
            if governor:
                handles = [
                    v
                    for b in top.get("linearizedBaseContracts", [top["id"]])
                    for v in ast.nodes[b].get("nodes", [])
                    if v["nodeType"] == "VariableDeclaration" and ck.is_electorate_type(v.get("typeName"))
                ]
                top["_electorate_ids"] = {v["id"] for v in handles if v.get("mutability") == "immutable"}
                if len(handles) > 1:
                    ck.add("electorate-handle", top, f"{top['name']} declares {len(handles)} ISbtElectorate state variables; exactly one is allowed")
                for v in handles:
                    if v.get("mutability") != "immutable":
                        ck.add("electorate-handle", v, f"electorate handle `{v.get('name')}` must be immutable")
            for base_id in top.get("linearizedBaseContracts", [top["id"]]):
                base = ast.nodes[base_id]
                for m in base.get("nodes", []):
                    if m["nodeType"] not in ("FunctionDefinition", "ModifierDefinition", "VariableDeclaration"):
                        continue
                    name = "constructor" if m.get("kind") == "constructor" else m.get("name")
                    exempt = base_id == top["id"] and name in GOVERNOR_EXEMPT
                    level = "vote" if governor and not exempt else "gov"
                    queue.append((m, level, top))
    if not electorate_seen and (root / ELECTORATE[1]).is_file():
        ck.add("electorate-abi", {"src": "0:0:0"}, f"{ELECTORATE[1]} does not declare {ELECTORATE[0]}")

    while queue:
        unit, level, owner = queue.pop()
        # Code reached from a governor's vote-weight unit stays vote-weight code; anything a
        # library or free function reaches inherits its caller's level.
        ck.scan(unit, level, owner, queue)
    # One finding per location and rule.
    uniq, seen = [], set()
    for f in ck.findings:
        k = (f.rule, f.where, f.msg)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq


HERE = Path(__file__).resolve().parent / "fixtures"


def split_case(text: str) -> dict[str, str]:
    """A case file is src/governance/Case.sol, optionally followed by `// file: <path>` sections."""
    parts: dict[str, str] = {}
    current, buf = f"{GOV_DIR}/Case.sol", []
    for line in text.splitlines(keepends=True):
        m = re.match(r"^// file: (\S+)\s*$", line)
        if m:
            parts[current] = "".join(buf)
            current, buf = m.group(1), []
        else:
            buf.append(line)
    parts[current] = "".join(buf)
    return parts


def self_test(solc: str) -> int:
    cases = sorted((HERE / "cases").glob("*.sol"))
    if not cases:
        print("gov_vote_weight_ast: no fixtures found", file=sys.stderr)
        return 1
    bad = 0
    for case in cases:
        text = case.read_text()
        m = re.search(r"^// expect: ([a-z-]+(?:, [a-z-]+)*)\s*$", text, re.M)
        if not m:
            print(f"FAIL {case.name}: no `// expect:` header")
            bad += 1
            continue
        want = set(m.group(1).split(", "))
        with tempfile.TemporaryDirectory(prefix="govast-") as tmp:
            root = Path(tmp)
            shutil.copytree(HERE / "base", root, dirs_exist_ok=True)
            for rel, body in split_case(text).items():
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(body)
            findings = run(root, solc)
            got = {f.rule for f in findings}
        ok = (not got) if want == {"clean"} else want <= got
        if want != {"clean"} and "compile" in got and "compile" not in want:
            ok = False  # a red fixture must be caught by its rule, not by a compile error
        print(f"{'ok  ' if ok else 'FAIL'} {case.name}: expect {sorted(want)}, got {sorted(got) or ['clean']}")
        if not ok:
            bad += 1
            for f in findings:
                print(f"       {f}")
    print(f"gov_vote_weight_ast self-test: {len(cases) - bad}/{len(cases)} fixtures give their verdict")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default="contracts", help="Foundry root holding src/governance")
    ap.add_argument("--solc", default=os.environ.get("SOLC", "solc"))
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test(a.solc)
    findings = run(Path(a.root).resolve(), a.solc)
    for f in findings:
        print(f)
    print(f"gov_vote_weight_ast: {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())

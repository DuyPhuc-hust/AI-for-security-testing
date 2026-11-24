"""Refute a SAST finding by proving, with code, that the dangerous call's argument cannot depend on the attacker.

A pattern scanner flags `cur.execute(sql, ...)`, `subprocess.run(cmd, shell=True)` or `eval(x)` wherever the argument is not a literal, and on real code that
is often wrong: the string is built from constants, a variable was overwritten with a constant, or a branch the program can never take is the only one that
reaches the attacker's value. This module reads the function that holds the call as a small abstract interpreter and asks one question: on EVERY path that
reaches the call, is every argument attacker-independent? If so the finding is marked excluded (`Finding.excluded_by`, with the reason); otherwise nothing
changes. It never promotes a finding and it never decides that something is vulnerable: "cannot prove it is constant" keeps the finding.

What is tracked (intraprocedural, Python only): literals and constant arithmetic, comparisons, boolean and conditional expressions, f-strings, string
methods on constants, lists and dicts with constant indexes or keys (append, insert, pop, item assignment), strong updates on assignment, branches chosen by
a constant condition and otherwise joined, loops (every name written in the body becomes attacker-dependent before the body is read), try/except.
Everything else is attacker-dependent by default: function parameters, globals, attributes of unknown objects, calls to functions other than a short list of
pure builtins and string methods, any mutation of a container that is not modelled. That default is what keeps a refutation sound.

Idea: data-flow refutation of pattern findings (the "tool proposes, code disproves" half of secai's design); the abstract domain is written here. Measured on
OWASP Benchmark for Python in README.md (a development sample and a held-out sample).
"""

from __future__ import annotations

import ast
import copy
import operator
import re
from dataclasses import dataclass, field
from pathlib import Path

_NO = object()                      # "no exact value known"
MAX_STR = 10_000

# the call that is the sink, by the last name of the function; the arguments that matter (positional index 0, and these keyword names)
SINKS: dict[str, tuple[str, ...]] = {
    "execute": ("sql", "query", "operation"), "executemany": ("sql", "query", "operation"), "executescript": ("sql_script",), "raw": ("sql",),
    "system": ("command",), "popen": ("cmd", "command"), "getoutput": ("cmd",), "getstatusoutput": ("cmd",),
    "run": ("args",), "call": ("args",), "Popen": ("args",), "check_output": ("args",), "check_call": ("args",),
    "eval": ("expression",), "exec": ("object",), "compile": ("source",),
    "redirect": ("location",), "send_file": ("path_or_file",), "open": ("file",), "loads": ("s", "data"),
    "parseString": ("string",), "fromstring": ("text", "xml"), "XML": ("text",), "parse": ("source",), "xpath": ("_path",), "XPath": ("path",),
}
# an XML parser is configured on one line (`setFeature(feature_external_ges, True)`) and fed on another: for a CWE-611 finding the calls that matter are the
# parse calls of the same function, whichever line the scanner flagged
XML_PARSE_CALLS = {"parseString", "fromstring", "XML", "parse"}
_PURE_FUNCS = {"str", "int", "float", "bool", "len", "repr", "abs", "min", "max", "round", "ord", "chr", "list", "tuple", "sorted", "reversed", "sum", "format"}
_PURE_METHODS = {"upper", "lower", "strip", "lstrip", "rstrip", "replace", "format", "join", "split", "title", "capitalize", "startswith", "endswith", "find",
                 "count", "encode", "decode", "zfill", "ljust", "rjust", "center", "casefold", "swapcase", "isdigit", "isalpha", "isalnum", "index", "partition"}
_BINOPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
           ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor}
_CMPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
         ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}


@dataclass
class V:
    """An abstract value: `free` = cannot depend on the attacker; `const` = the exact value when known; `items` / `mapping` for a list or dict."""
    free: bool
    const: object = _NO
    items: list | None = None
    mapping: dict | None = None

    def all_free(self) -> bool:
        if self.items is not None:
            return all(i.all_free() for i in self.items)
        if self.mapping is not None:
            return all(v.all_free() for v in self.mapping.values())
        return self.free


NOT_FREE = V(False)


def _const(x) -> V:
    return V(True, x)


def _join(a: V, b: V) -> V:
    if a.items is not None and b.items is not None and len(a.items) == len(b.items):
        return V(a.free and b.free, items=[_join(x, y) for x, y in zip(a.items, b.items)])
    if a.mapping is not None and b.mapping is not None and a.mapping.keys() == b.mapping.keys():
        return V(a.free and b.free, mapping={k: _join(a.mapping[k], b.mapping[k]) for k in a.mapping})
    free = a.all_free() and b.all_free()
    same = a.const is not _NO and b.const is not _NO and type(a.const) is type(b.const) and a.const == b.const
    return V(free, a.const if same else _NO)


def _join_env(a: dict | None, b: dict | None) -> dict | None:
    if a is None:
        return b
    if b is None:
        return a
    return {k: _join(a[k], b[k]) if k in a and k in b else NOT_FREE for k in set(a) | set(b)}


class _Flow:
    """Interprets one function body. `captured` collects the arguments seen at the sink every time a path reaches it."""

    def __init__(self, sink_calls: set[int]):
        self.sinks = sink_calls                # id() of the ast.Call nodes whose arguments are captured
        self.captured: list[list[V]] = []

    # ---- expressions ------------------------------------------------------------------------------------------------
    def ev(self, node: ast.AST, env: dict) -> V:
        try:
            return self._ev(node, env)
        except (TypeError, ValueError, ZeroDivisionError, OverflowError, IndexError, KeyError, AttributeError, RecursionError, MemoryError):
            return NOT_FREE

    def _ev(self, n: ast.AST, env: dict) -> V:
        if isinstance(n, ast.Constant):
            return _const(n.value)
        if isinstance(n, ast.Name):
            return env.get(n.id, NOT_FREE)
        if isinstance(n, ast.JoinedStr):
            parts = [self.ev(p.value if isinstance(p, ast.FormattedValue) else p, env) for p in n.values]
            if all(p.all_free() for p in parts):
                return V(True, "".join(str(p.const) for p in parts) if all(p.const is not _NO for p in parts) else _NO)
            return NOT_FREE
        if isinstance(n, ast.FormattedValue):
            return self.ev(n.value, env)
        if isinstance(n, ast.BinOp) and type(n.op) in _BINOPS:
            a, b = self.ev(n.left, env), self.ev(n.right, env)
            if a.const is not _NO and b.const is not _NO:
                if isinstance(n.op, ast.Mult) and isinstance(a.const, (str, int)) and isinstance(b.const, (str, int)) \
                        and {type(a.const), type(b.const)} == {str, int}:
                    str_val, int_val = (a.const, b.const) if isinstance(a.const, str) else (b.const, a.const)
                    if len(str_val) * max(int_val, 0) > MAX_STR:
                        return V(True)
                return _const(_BINOPS[type(n.op)](a.const, b.const))
            return V(a.all_free() and b.all_free())
        if isinstance(n, ast.UnaryOp):
            a = self.ev(n.operand, env)
            if a.const is not _NO and isinstance(n.op, (ast.Not, ast.USub, ast.UAdd)):
                return _const({ast.Not: operator.not_, ast.USub: operator.neg, ast.UAdd: operator.pos}[type(n.op)](a.const))
            return V(a.all_free())
        if isinstance(n, ast.Compare):
            vals = [self.ev(x, env) for x in [n.left, *n.comparators]]
            if all(v.const is not _NO for v in vals) and all(type(o) in _CMPS for o in n.ops):
                return _const(all(_CMPS[type(o)](vals[i].const, vals[i + 1].const) for i, o in enumerate(n.ops)))
            return V(all(v.all_free() for v in vals))
        if isinstance(n, ast.BoolOp):
            vals = [self.ev(x, env) for x in n.values]
            if all(v.const is not _NO for v in vals):
                out = vals[0].const
                for v in vals:
                    out = v.const
                    if (isinstance(n.op, ast.And) and not out) or (isinstance(n.op, ast.Or) and out):
                        break
                return _const(out)
            return V(all(v.all_free() for v in vals))
        if isinstance(n, ast.IfExp):
            t = self.ev(n.test, env)
            if t.const is not _NO:
                return self.ev(n.body if t.const else n.orelse, env)
            return _join(self.ev(n.body, env), self.ev(n.orelse, env))
        if isinstance(n, (ast.List, ast.Tuple)):
            return V(True, items=[self.ev(e, env) for e in n.elts])
        if isinstance(n, ast.Dict):
            if all(isinstance(k, ast.Constant) for k in n.keys):
                return V(True, mapping={k.value: self.ev(v, env) for k, v in zip(n.keys, n.values)})
            return NOT_FREE
        if isinstance(n, ast.Subscript):
            base, idx = self.ev(n.value, env), self.ev(n.slice, env) if not isinstance(n.slice, ast.Slice) else None
            if isinstance(n.slice, ast.Slice):
                lo, hi, st = (self.ev(x, env) if x is not None else _const(None) for x in (n.slice.lower, n.slice.upper, n.slice.step))
                if base.const is not _NO and all(x.const is not _NO for x in (lo, hi, st)):
                    return _const(base.const[slice(lo.const, hi.const, st.const)])
                return V(base.all_free() and lo.all_free() and hi.all_free() and st.all_free())
            if base.items is not None and idx.const is not _NO and isinstance(idx.const, int):
                return base.items[idx.const]
            if base.mapping is not None and idx.const is not _NO:
                return base.mapping[idx.const]
            if base.const is not _NO and idx.const is not _NO:
                return _const(base.const[idx.const])
            return V(base.all_free() and idx.all_free())
        if isinstance(n, ast.Call):
            return self._call(n, env)
        return NOT_FREE

    def _call(self, n: ast.Call, env: dict) -> V:
        args = [self.ev(a, env) for a in n.args]
        kws = {k.arg: self.ev(k.value, env) for k in n.keywords if k.arg}
        name = n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id if isinstance(n.func, ast.Name) else ""
        if id(n) in self.sinks and name in SINKS:
            first = args[0] if args else next((kws[k] for k in SINKS[name] if k in kws), None)
            self.captured.append([first] if first is not None else [NOT_FREE])
        if isinstance(n.func, ast.Attribute):
            recv = self.ev(n.func.value, env)
            if recv.items is not None:
                return self._list_method(n, recv, args)
            if recv.mapping is not None:
                if name == "get" and args and args[0].const is not _NO:
                    return recv.mapping.get(args[0].const, args[1] if len(args) > 1 else _const(None))
                return NOT_FREE
            if name in _PURE_METHODS and recv.all_free() and all(a.all_free() for a in args) and all(v.all_free() for v in kws.values()):
                if recv.const is not _NO and all(a.const is not _NO for a in args) and not kws and isinstance(recv.const, str):
                    return _const(getattr(recv.const, name)(*[a.const for a in args]))
                return V(True)
            return NOT_FREE
        if name in _PURE_FUNCS and all(a.all_free() for a in args) and all(v.all_free() for v in kws.values()):
            return V(True)
        return NOT_FREE

    def _list_method(self, n: ast.Call, lst: V, args: list[V]) -> V:
        name = n.func.attr
        if name == "append" and len(args) == 1:
            lst.items.append(args[0])
            return _const(None)
        if name == "insert" and len(args) == 2 and args[0].const is not _NO and isinstance(args[0].const, int):
            lst.items.insert(args[0].const, args[1])
            return _const(None)
        if name == "pop":
            i = args[0].const if args and args[0].const is not _NO else (-1 if not args else None)
            if isinstance(i, int) and lst.items:
                return lst.items.pop(i)
        if name in ("index", "count", "copy") and not lst.items is None:
            return V(lst.all_free())
        lst.items = None                       # any other mutation: the list is no longer modelled
        lst.free = False
        return NOT_FREE

    # ---- statements -------------------------------------------------------------------------------------------------
    def run(self, body: list[ast.stmt], env: dict | None) -> dict | None:
        for s in body:
            if env is None:
                return None
            env = self.stmt(s, env)
        return env

    def _assign(self, target: ast.AST, value: V, env: dict) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            if value.items is not None and len(value.items) == len(target.elts):
                for t, v in zip(target.elts, value.items):
                    self._assign(t, v, env)
            else:
                for t in target.elts:
                    self._assign(t, V(value.all_free()), env)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            base = env.get(target.value.id)
            idx = self.ev(target.slice, env)
            if base is not None and base.mapping is not None and idx.const is not _NO:
                base.mapping[idx.const] = value
            elif base is not None and base.items is not None and isinstance(idx.const, int) and -len(base.items) <= idx.const < len(base.items):
                base.items[idx.const] = value
            else:
                env[target.value.id] = NOT_FREE
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            env[target.value.id] = NOT_FREE

    def _writes(self, nodes: list[ast.stmt]) -> set[str]:
        out = set()
        for s in nodes:
            for n in ast.walk(s):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    out.add(n.id)
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name):
                    out.add(n.func.value.id)
                elif isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store) and isinstance(n.value, ast.Name):
                    out.add(n.value.id)
        return out

    @staticmethod
    def _pattern_binds(p: ast.AST) -> set[str]:
        return {n.name for n in ast.walk(p) if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name} | \
               {n.rest for n in ast.walk(p) if isinstance(n, ast.MatchMapping) and n.rest}

    @staticmethod
    def _pattern_decides(p: ast.AST, value: object) -> bool | None:
        """True / False when a `case` pattern certainly does / does not match the constant `value`; None when it cannot be told (class, sequence, mapping patterns)."""
        if isinstance(p, ast.MatchValue) and isinstance(p.value, ast.Constant):
            return type(p.value.value) is type(value) and p.value.value == value
        if isinstance(p, ast.MatchSingleton):
            return p.value is value
        if isinstance(p, ast.MatchAs) and p.pattern is None:
            return True                                           # `case _` or `case name`: irrefutable
        if isinstance(p, ast.MatchOr):
            sub = [_Flow._pattern_decides(q, value) for q in p.patterns]
            return True if True in sub else (False if all(x is False for x in sub) else None)
        return None

    def _match(self, s: ast.Match, env: dict) -> dict | None:
        """`match`: with a constant subject the first case that certainly matches is the only one run, cases that certainly do not are skipped, and an unclear
        case is a branch; with an unknown subject every case is a branch. A name a pattern captures is attacker-dependent. If no case is sure to match, the
        path where none ran is joined in as well."""
        subject = self.ev(s.subject, env)
        outs, settled = [], False
        for case in s.cases:
            verdict = _Flow._pattern_decides(case.pattern, subject.const) if subject.const is not _NO else None
            if verdict is False:
                continue
            benv = copy.deepcopy(env)
            for name in _Flow._pattern_binds(case.pattern):
                benv[name] = NOT_FREE
            if case.guard is not None:
                self.ev(case.guard, benv)
            sure = verdict is True and case.guard is None
            outs.append(self.run(case.body, benv))
            if sure:
                settled = True
                break
        if not settled:
            outs.append(env)
        merged = None
        for o in outs:
            merged = _join_env(merged, o)
        return merged

    def stmt(self, s: ast.stmt, env: dict) -> dict | None:
        if isinstance(s, ast.Assign):
            v = self.ev(s.value, env)
            for t in s.targets:
                self._assign(t, v, env)
            return env
        if isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self._assign(s.target, self.ev(s.value, env), env)
            return env
        if isinstance(s, ast.AugAssign):
            cur = self.ev(s.target, env) if not isinstance(s.target, ast.Name) else env.get(s.target.id, NOT_FREE)
            self._assign(s.target, self.ev(ast.BinOp(left=ast.copy_location(ast.Name(id="_", ctx=ast.Load()), s), op=s.op, right=s.value), {**env, "_": cur}), env)
            return env
        if isinstance(s, ast.Expr):
            self.ev(s.value, env)
            return env
        if isinstance(s, ast.Return):
            if s.value is not None:
                self.ev(s.value, env)
            return None
        if isinstance(s, (ast.Raise, ast.Break, ast.Continue)):
            return None
        if isinstance(s, ast.If):
            t = self.ev(s.test, env)
            if t.const is not _NO:
                return self.run(s.body if t.const else s.orelse, env)
            a = self.run(s.body, copy.deepcopy(env))
            b = self.run(s.orelse, copy.deepcopy(env))
            return _join_env(a, b)
        if isinstance(s, ast.Match):
            return self._match(s, env)
        if isinstance(s, (ast.For, ast.While, ast.AsyncFor)):
            # a `for`/`async for` target is attacker-dependent the same way (e.g. `async for x in request.stream()`);
            # only `while` has no target to add - found by review, 2026-11-17: AsyncFor used to fall through to the
            # `while` branch and keep its target's STALE value from before the loop
            is_for = isinstance(s, (ast.For, ast.AsyncFor))
            for name in (self._writes(s.body) | {n.id for n in ast.walk(s.target) if isinstance(n, ast.Name)}) if is_for else self._writes(s.body):
                env[name] = NOT_FREE
            if is_for:
                self.ev(s.iter, env)
            self.run(s.body, copy.deepcopy(env))
            return self.run(s.orelse, env) if s.orelse else env
        if isinstance(s, ast.Try):
            before = copy.deepcopy(env)
            ok = self.run(s.body, env)
            outs = [self.run(s.orelse, ok) if s.orelse and ok is not None else ok]
            for h in s.handlers:
                henv = copy.deepcopy(before)
                for name in self._writes(s.body):
                    henv[name] = NOT_FREE            # the body may have stopped anywhere
                if h.name:
                    henv[h.name] = NOT_FREE
                outs.append(self.run(h.body, henv))
            merged = None
            for o in outs:
                merged = _join_env(merged, o)
            return self.run(s.finalbody, merged) if s.finalbody and merged is not None else merged
        if isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                v = self.ev(item.context_expr, env)
                if item.optional_vars is not None:
                    self._assign(item.optional_vars, NOT_FREE if not v.all_free() else v, env)
            return self.run(s.body, env)
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            env[s.name] = NOT_FREE
            return env
        if isinstance(s, (ast.Import, ast.ImportFrom)):
            for a in s.names:
                env[(a.asname or a.name).split(".")[0]] = NOT_FREE
            return env
        return env


def _enclosing_function(tree: ast.AST, line: int):
    best = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= (n.end_lineno or n.lineno):
            if best is None or n.lineno >= best.lineno:
                best = n
    return best


def _call_name(n: ast.Call) -> str:
    return n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id if isinstance(n.func, ast.Name) else ""


def sink_calls_for(tree: ast.AST, fn: ast.AST, line: int, xml_config: bool = False) -> tuple[list[ast.Call], str]:
    """The dangerous calls a finding on `line` is about: those on (or spanning) that line; failing that, when the line assigns a plain name (the
    scanner flagged the place a query or command string is BUILT), every dangerous call in the same function that takes that name as an argument.
    Returns (calls, name of the first), [] when there are none."""
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno <= line <= (n.end_lineno or n.lineno) and _call_name(n) in SINKS]
    if calls:
        return calls, _call_name(calls[0])
    if xml_config:
        parsers = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and _call_name(n) in XML_PARSE_CALLS]
        return parsers, _call_name(parsers[0]) if parsers else ""
    names = {t.id for n in ast.walk(fn) if isinstance(n, ast.Assign) and n.lineno <= line <= (n.end_lineno or n.lineno)
             for t in n.targets if isinstance(t, ast.Name)}
    names |= {n.target.id for n in ast.walk(fn) if isinstance(n, ast.AugAssign) and n.lineno <= line <= (n.end_lineno or n.lineno)
              and isinstance(n.target, ast.Name)}
    if not names:
        return [], ""
    users = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and _call_name(n) in SINKS
             and any(isinstance(x, ast.Name) and x.id in names for a in [*n.args, *[k.value for k in n.keywords]] for x in ast.walk(a))]
    return users, _call_name(users[0]) if users else ""


def argument_is_constant(source: str, line: int, cwe: str = "") -> tuple[bool, str]:
    """(True, why) when every path to the dangerous call(s) a finding on `line` is about reaches it with attacker-independent arguments; (False, why
    not) otherwise."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return False, "the file does not parse"
    fn = _enclosing_function(tree, line)
    if fn is None:
        return False, "the call is not inside a function"
    calls, name = sink_calls_for(tree, fn, line, xml_config=cwe.upper() == "CWE-611")
    if not calls:
        return False, "no known dangerous call on that line or using the name assigned there"
    flow = _Flow({id(c) for c in calls})
    flow.run(fn.body, {a.arg: NOT_FREE for a in [*fn.args.args, *fn.args.kwonlyargs, *([fn.args.vararg] if fn.args.vararg else []), *([fn.args.kwarg] if fn.args.kwarg else [])]})
    if not flow.captured:
        return False, "no path to the call was found"
    if all(all(v.all_free() for v in args) for args in flow.captured):
        return True, f"the argument of {name}() is built only from constants on every path that reaches it"
    return False, "some path reaches the call with a value that may depend on the attacker"


# Only weaknesses where the attacker's value reaching the argument is the whole problem: a finding of another kind on a line that happens to hold a call
# named like a sink (`app.run(debug=True)`) is not this module's to refute.
INJECTION_CWES = {"CWE-78", "CWE-77", "CWE-89", "CWE-94", "CWE-95", "CWE-96", "CWE-22", "CWE-23", "CWE-36", "CWE-601", "CWE-502", "CWE-611", "CWE-643"}


def refute_constant_sinks(findings: list, root: Path) -> dict[str, int]:
    """Mark findings (in place, `excluded_by`) whose dangerous call provably gets a constant argument. Python files only. Returns
    {"checked": n, "refuted": n}."""
    root = root.resolve()
    cache: dict[str, str | None] = {}
    checked = refuted = 0
    for f in findings:
        if f.excluded_by or f.verdict == "false_positive" or not f.file.endswith(".py") or f.source == "secrets" or (f.cwe or "").upper() not in INJECTION_CWES:
            continue
        if f.file not in cache:
            p = (root / f.file).resolve()
            cache[f.file] = p.read_text(encoding="utf-8", errors="replace") if p.is_file() and p.is_relative_to(root) else None
        src = cache[f.file]
        if src is None:
            continue
        checked += 1
        ok, why = argument_is_constant(src, f.line, f.cwe or "")
        if ok:
            f.excluded_by = f"constant-flow: {why}"
            refuted += 1
    return {"checked": checked, "refuted": refuted}


# Bandit's B401-B415 report that a dangerous MODULE is imported ("Consider possible security implications associated with pickle module"). The
# line is an import statement and nothing is called there, so the finding says nothing about how the module is used; the use, if unsafe, is
# a finding of its own (B301 for pickle.loads). Measured on vuln_shop: the model dismissed `import pickle` and `import subprocess` correctly,
# and code can prove the same without a model: the flagged line is only an import.
_IMPORT_RULE = re.compile(r"^B4(?:0[1-9]|1[0-5])\b")
_IMPORT_LINE = re.compile(r"^\s*(?:import\s+[\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+(?:\s+as\s+\w+)?)*|from\s+[\w.]+\s+import\s+[\w*,\s()]+)\s*(?:#.*)?$")


def refute_import_only(findings: list, root: Path) -> dict[str, int]:
    """Mark (in place, `excluded_by`) bandit module-import findings whose flagged line is just an import statement. Returns {"checked": n, "refuted": n}."""
    root = root.resolve()
    cache: dict[str, list[str] | None] = {}
    checked = refuted = 0
    for f in findings:
        if f.excluded_by or f.verdict == "false_positive" or not f.file.endswith(".py") or not _IMPORT_RULE.match(f.rule_id or ""):
            continue
        if f.file not in cache:
            p = (root / f.file).resolve()
            cache[f.file] = p.read_text(encoding="utf-8", errors="replace").splitlines() if p.is_file() and p.is_relative_to(root) else None
        lines = cache[f.file]
        if not lines or not 1 <= f.line <= len(lines):
            continue
        checked += 1
        if _IMPORT_LINE.match(lines[f.line - 1]):
            f.excluded_by = "inert-line: the flagged line is only an import, nothing is called there"
            refuted += 1
    return {"checked": checked, "refuted": refuted}

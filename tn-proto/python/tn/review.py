"""Review Python data flows from TN reads to integrations without executing the application."""

from __future__ import annotations

import argparse
import ast
import json
import os
import sys
import tokenize
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True, order=True)
class Finding:
    line: int
    column: int
    code: str
    sink: str
    origin_line: int
    origin: str
    message: str


@dataclass(frozen=True, order=True)
class _Source:
    line: int
    label: str
    kind: str
    record: tuple[int, int]


_Flow = frozenset[_Source]
_EMPTY: _Flow = frozenset()
_TYPES = {
    "tn.DataObject": "record", "tn.GovernedNumber": "expression", "tn.GovernedString": "expression",
    "tn.Workflow": "workflow", "tn.Session": "workflow", "tn.Session.from_config": "workflow",
    "tn.GovernedReader": "reader", "tn.OpenedObject": "record", "tn.DataState": "record",
    "tn_duckdb.Result": "result",
    "tn_duckdb.Connection": "connection", "tn_polars.GovernedLazyFrame": "frame",
    "tn_governed.values.TNString": "expression", "tn_governed.values.TNNumeric": "expression",
    "tn_llama_client.NativeOutputReader": "reader", "tn_llama_client.clients.NativeOutputReader": "reader",
}
_CREATION = {"create", "create_obj_with_groups", "policy_output"}
_EXPORT = {"write_csv", "write_json", "write_parquet", "write_ndjson", "write_ipc", "to_sql", "write_database"}
_METADATA = {
    "snapshot", "governance", "policies", "sources", "history", "dataset_bindings", "hidden_groups",
    "object_type", "revision", "has_unreleased_changes", "register_error",
}
_SEND = _EXPORT | {
    "post", "put", "patch", "request", "send", "sendall", "send_json", "send_bytes", "publish",
    "produce", "enqueue", "upload", "upload_file", "put_object", "send_message", "emit",
    "execute", "executemany", "insert_one", "insert_many", "upsert", "copy_expert",
    "write", "write_bytes", "write_text",
    "jsonify", "JSONResponse", "Response", "debug", "info", "warning", "error", "exception", "log",
}
_MESSAGES = {
    "TN001": "Plaintext reaches an integration. Check the authorized purpose, recipient and required actions.",
    "TN002": "A working value reaches an integration. Send the approved TN publication for governed use.",
    "TN003": "A detached value enters publication. Check the original inputs and move the calculation into release.",
    "TN004": "A field uses another record. Check derive inputs or included sources before publication.",
}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SKIP = {".git", ".venv", "venv", "__pycache__", "node_modules", "site-packages", "target"}


def _path(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_path(node.value)}.{node.attr}".strip(".")
    if isinstance(node, ast.Call):
        return _path(node.func)
    return ""


def _mark(node, kind, label):
    return frozenset({_Source(node.lineno, label, kind, (node.lineno, node.col_offset))})


def _plaintext(node, base, label):
    return frozenset(_Source(node.lineno, label, "plain", src.record) for src in base if src.kind == "record")


def _has(flow, *kinds):
    return any(source.kind in kinds for source in flow)


def _imports(tree):
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                root = item.name.split(".")[0]
                names[item.asname or root] = item.name if item.asname else root
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                names[item.asname or item.name] = f"{node.module}.{item.name}"
    return names


def _bind(env, target, flow):
    if isinstance(target, ast.Name):
        env[target.id] = flow
    elif isinstance(target, (ast.Tuple, ast.List)):
        for item in target.elts:
            _bind(env, item, flow)
    elif isinstance(target, ast.Subscript):
        name = _path(target.value)
        env[name] = env.get(name, _EMPTY) | flow
    elif isinstance(target, ast.Attribute):
        env[_path(target)] = flow


def _merge(env, branches):
    for name in set().union(*branches):
        env[name] = _EMPTY.union(*(branch.get(name, _EMPTY) for branch in branches))


class _Reviewer:
    def __init__(self, tree, sinks):
        self.imports = _imports(tree)
        self.modules = {name.split(".")[0] for name in self.imports.values()}
        self.sinks = set(sinks)
        self.functions = {fn.name: fn for fn in tree.body if isinstance(fn, _FUNCTIONS)}
        self.call_stack: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        self.findings: set[Finding] = set()

    def qualified(self, node):
        path = _path(node)
        head, dot, rest = path.partition(".")
        return self.imports.get(head, head) + dot + rest

    def annotated(self, annotation):
        if annotation is None:
            return _EMPTY
        if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
            try:
                parsed = ast.parse(annotation.value, mode="eval").body
                return self.annotated(ast.increment_lineno(parsed, annotation.lineno - 1))
            except (SyntaxError, ValueError):
                return _EMPTY
        name = self.qualified(annotation).replace("tn.governed.", "tn.")
        if name in _TYPES:
            return _mark(annotation, _TYPES[name], name)
        if isinstance(annotation, ast.Subscript):
            return self.annotated(annotation.slice)
        if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
            return self.annotated(annotation.left) | self.annotated(annotation.right)
        return _EMPTY

    def report(self, node, sink, flow, *, publication=None):
        rules = [("plain", publication or "TN001")]
        if not publication:
            rules.extend((kind, "TN002") for kind in ("record", "expression", "frame"))
        for kind, code in rules:
            origin = min((s for s in flow if s.kind == kind), default=None)
            if origin:
                self.findings.add(Finding(node.lineno, node.col_offset + 1, code, sink,
                                          origin.line, origin.label, _MESSAGES[code]))
                break

    def attribute(self, node, env):
        if _path(node) in env:
            return env[_path(node)]
        base = self.expr(node.value, env)
        if _has(base, "record"):
            if node.attr in {"data", "groups", "state"}:
                return _plaintext(node, base, node.attr)
            if node.attr in _METADATA:
                return _EMPTY
            return _mark(node, "expression", "working field")
        if _has(base, "model"):
            if node.attr == "tn":
                return _mark(node, "record", "admitted TN report")
            if node.attr in {"output_text", "content", "text"}:
                return _mark(node, "plain", "model text")
        if _has(base, "expression") and node.attr in {"policies", "sources", "dataset_bindings"}:
            return _EMPTY
        return base

    def expr(self, node, env):
        if node is None:
            return _EMPTY
        if isinstance(node, ast.Name):
            return env.get(node.id, _EMPTY)
        if isinstance(node, ast.Attribute):
            return self.attribute(node, env)
        if isinstance(node, ast.Call):
            return self.call(node, env)
        if isinstance(node, ast.Subscript):
            base = self.expr(node.value, env)
            if (_has(base, "model") and _path(node.value).endswith(".http_response.extensions")
                    and isinstance(node.slice, ast.Constant) and node.slice.value == "tn"):
                return _mark(node, "record", "admitted TN report")
            if (_has(base, "record") and isinstance(node.slice, ast.Constant)
                    and isinstance(node.slice.value, str)):
                base = _mark(node, "expression", "working field")
            return base | self.expr(node.slice, env)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return self.comprehension(node, env.copy())
        if isinstance(node, ast.NamedExpr):
            value = self.expr(node.value, env)
            _bind(env, node.target, value)
            return value
        if isinstance(node, ast.Lambda):
            return self.expr(node.body, env.copy())
        return _EMPTY.union(*(self.expr(child, env) for child in ast.iter_child_nodes(node)))

    def comprehension(self, node, env):
        flow = _EMPTY
        for gen in node.generators:
            _bind(env, gen.target, self.expr(gen.iter, env))
            for condition in gen.ifs:
                flow |= self.expr(condition, env)
        if isinstance(node, ast.DictComp):
            return flow | self.expr(node.key, env) | self.expr(node.value, env)
        return flow | self.expr(node.elt, env)

    def source_call(self, node, name, method, base):
        receiver = name.rpartition(".")[0].split(".")[-1]
        if method == "receive" and (_has(base, "workflow") or receiver in {"work", "session", "workflow"}
                                    or ("tn" in self.modules and any(k.arg in {"use", "purpose", "decide"}
                                                                      for k in node.keywords))):
            return _mark(node, "record", "TN receive")
        if method == "open" and (_has(base, "reader", "workflow") or receiver == "session"):
            return _mark(node, "record", "TN open")
        if method in {"get", "inspect"} and _has(base, "record"):
            return _plaintext(node, base, f"record.{method}()")
        if method == "reveal" and (_has(base, "expression") or "tn_governed" in self.modules):
            return _mark(node, "plain", "reveal()")
        if name == "tn_duckdb.connect":
            return _mark(node, "connection", name)
        if method == "sql" and _has(base, "connection"):
            return _mark(node, "result", "TN DuckDB result")
        if method == "fetchall" and _has(base, "result"):
            return _mark(node, "plain", "TN DuckDB rows")
        if method == "evaluate_release" and (_has(base, "frame") or "tn_polars" in self.modules):
            return _mark(node, "plain", "Polars output")
        if method == "workflow" and ("tn" in self.modules or _has(base, "workflow")
                                     or receiver == "session"):
            return _mark(node, "workflow", name)
        name = name.replace("tn.governed.", "tn.")
        if name in _TYPES:
            return _mark(node, _TYPES[name], name)
        return None

    def call(self, node, env):
        name = self.qualified(node.func)
        method = name.split(".")[-1]
        owner = node.func.value if isinstance(node.func, ast.Attribute) else None
        base = self.expr(owner, env)
        args = [self.expr(arg, env) for arg in node.args]
        pairs = [(kw.arg, self.expr(kw.value, env)) for kw in node.keywords]
        keywords = dict(pairs)
        values = _EMPTY.union(*args, *(value for _, value in pairs))
        model = name.endswith((".completions.create", ".responses.create",
                               ".completions.with_raw_response.create", ".responses.with_raw_response.create"))
        if self.is_sink(name, method, model, keywords):
            self.report(node, name, values | base if method in _EXPORT else values)
            if model and "tn_llama_client" in self.modules:
                return _mark(node, "model", "TN-Llama response")
            return _EMPTY
        known = self.source_call(node, name, method, base)
        if known is not None:
            return known
        target = _path(owner).split(".")[-1]
        tn_owner = _has(base, "workflow", "record") or target in {"work", "workflow", "session"}
        if (method == "release" or method in _CREATION) and tn_owner:
            return self.publish(node, env, name, method, args, keywords)
        if method in {"derive", "set", "include", "forward"} and _has(base, "record"):
            return self.record_call(node, env, base, name, method, args, keywords, values)
        if method == "release_tn":
            return _EMPTY
        if method in {"append", "extend", "update", "add", "insert", "setdefault"} and owner is not None:
            if isinstance(owner, ast.Attribute) and owner.attr in {"data", "groups"}:
                self.check_fields(node, name, self.expr(owner.value, env), values)
            _bind(env, owner, base | values)
        if isinstance(node.func, ast.Name) and method in self.functions:
            return self.invoke(self.functions[method], env, args, keywords)
        return base | values

    def check_fields(self, node, name, parents, fields):
        records = {s.record for s in parents if s.kind == "record"}
        if records:
            missing = {s for s in fields if s.kind == "plain" and s.record not in records}
            self.report(node, name, missing, publication="TN004")

    def record_call(self, node, env, base, name, method, args, keywords, values):
        if method == "derive":
            fields = args[1] if len(args) > 1 else keywords.get("fields", _EMPTY)
            self.check_fields(node, name, base | keywords.get("inputs", _EMPTY), fields)
            return _mark(node, "record", "derived record")
        if method == "set":
            self.check_fields(node, name, base, values)
        if method == "include" and isinstance(node.func, ast.Attribute):
            _bind(env, node.func.value, base | values)
        return _EMPTY

    def is_sink(self, name, method, model, keywords):
        if name in {"json.dump", "pickle.dump", "yaml.dump", "yaml.safe_dump"}:
            return True
        if model or method in _SEND or name in self.sinks or method in self.sinks:
            return True
        if method == "insert" and "table" in name.split("."):
            return True
        if method == "get" and name.partition(".")[0] in {"requests", "httpx"}:
            return True
        return method == "print" and "file" in keywords

    def publish(self, node, env, name, method, args, keywords):
        flow = _EMPTY.union(*args, *(v for k, v in keywords.items() if k not in {"decide", "policy"}))
        if method == "release" and node.args:
            first = node.args[0]
            fn = first if isinstance(first, ast.Lambda) else self.functions.get(_path(first))
            if fn:
                self.invoke(fn, env, args[1:], {})
                # Reads inside the calculation have provenance. Earlier plain inputs do not.
                local = {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
                captures = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
                flow = _EMPTY.union(*args[1:], *(env.get(key, _EMPTY) for key in captures - local))
        self.report(node, name, flow, publication="TN003")
        if method in _CREATION:
            return _mark(node, "record", name)
        return _EMPTY

    def invoke(self, fn, outer, args, keywords):
        if fn in self.call_stack or len(self.call_stack) >= 5:
            return _EMPTY.union(*args, *keywords.values())
        local = outer.copy()
        params = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
        for index, arg in enumerate(params):
            actual = args[index] if index < len(args) else keywords.get(arg.arg)
            local[arg.arg] = actual or self.annotated(arg.annotation)
        if isinstance(fn, ast.Lambda):
            return self.expr(fn.body, local)
        previous = self.functions
        self.functions = previous | {f.name: f for f in fn.body if isinstance(f, _FUNCTIONS)}
        self.call_stack.append(fn)
        result = self.block(fn.body, local)
        self.call_stack.pop()
        self.functions = previous
        return result | self.annotated(fn.returns)

    def assign(self, target, value, env):
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            flows = [self.expr(item, env) for item in value.elts]
            for item, flow in zip(target.elts, flows, strict=False):
                _bind(env, item, flow)
            return
        flow = self.expr(value, env)
        if (isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) == 2
                and isinstance(value, ast.Call) and _path(value.func).endswith(".evaluate_release")):
            _bind(env, target.elts[0], _EMPTY)
            _bind(env, target.elts[1], flow)
            return
        if isinstance(target, ast.Subscript):
            view = target.value
            while isinstance(view, ast.Subscript):
                view = view.value
            if isinstance(view, ast.Attribute) and view.attr in {"data", "groups"}:
                self.check_fields(target, _path(view), self.expr(view.value, env), flow)
        _bind(env, target, flow)

    def block(self, body, env):
        returns = _EMPTY
        for stmt in body:
            if isinstance(stmt, _FUNCTIONS):
                self.invoke(stmt, env, [], {})
            elif isinstance(stmt, ast.ClassDef):
                self.block(stmt.body, env.copy())
            elif isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    self.assign(target, stmt.value, env)
            elif isinstance(stmt, ast.AnnAssign):
                _bind(env, stmt.target, self.expr(stmt.value, env) or self.annotated(stmt.annotation))
            elif isinstance(stmt, ast.AugAssign):
                _bind(env, stmt.target, self.expr(stmt.target, env) | self.expr(stmt.value, env))
            elif isinstance(stmt, ast.Return):
                flow = self.expr(stmt.value, env)
                if self.call_stack and _route(self.call_stack[-1]):
                    self.report(stmt, "HTTP return", flow)
                returns |= flow
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                left, right = env.copy(), env.copy()
                if isinstance(stmt, (ast.For, ast.AsyncFor)):
                    _bind(left, stmt.target, self.expr(stmt.iter, env))
                else:
                    self.expr(stmt.test, env)
                returns |= self.block(stmt.body, left) | self.block(stmt.orelse, right)
                _merge(env, [left, right])
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    value = self.expr(item.context_expr, env)
                    if item.optional_vars:
                        _bind(env, item.optional_vars, value)
                returns |= self.block(stmt.body, env)
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                paths = [env.copy() for _ in range(1 + len(stmt.handlers))]
                returns |= self.block(stmt.body + stmt.orelse, paths[0])
                for handler, branch in zip(stmt.handlers, paths[1:], strict=True):
                    returns |= self.block(handler.body, branch)
                _merge(env, paths)
                returns |= self.block(stmt.finalbody, env)
            else:
                self.expr(stmt, env)
        return returns


def _route(fn):
    return any(_path(decorator).split(".")[-1] in {"route", "get", "post", "put", "patch", "delete"}
               for decorator in fn.decorator_list)


def review(source: str, *, sinks: tuple[str, ...] = ()) -> list[Finding]:
    """Find possible disclosures and detached inputs within one Python module."""
    tree = ast.parse(source)
    visitor = _Reviewer(tree, sinks)
    visitor.block(tree.body, {})
    return sorted(visitor.findings)


def _files(paths):
    def fail(error):
        raise error

    for path in paths:
        if path.is_file():
            yield path
        elif path.is_dir():
            for folder, dirs, files in os.walk(path, onerror=fail):
                dirs[:] = sorted(set(dirs) - _SKIP)
                for file in sorted(files):
                    if file.endswith(".py"):
                        yield Path(folder) / file
        else:
            raise FileNotFoundError(2, "path does not exist", str(path))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path, help="Python files or directories")
    parser.add_argument("--sink", action="append", default=[], help="additional integration call, e.g. partner.export")
    parser.add_argument("--json", action="store_true", help="emit machine-readable findings")
    args = parser.parse_args(argv)
    findings = []
    path = None
    try:
        paths = sorted(set(_files(args.paths)))
        if not paths:
            parser.error("no Python files found")
        for path in paths:
            with tokenize.open(path) as stream:
                result = review(stream.read(), sinks=tuple(args.sink))
            findings.extend({"path": str(path), **asdict(item)} for item in result)
    except (OSError, UnicodeError, SyntaxError, RecursionError) as exc:
        filename = path or getattr(exc, "filename", None)
        parser.error(f"cannot review {filename} ({type(exc).__name__})")
    if args.json:
        print(json.dumps(findings))
    else:
        for f in findings:
            print(f"{f['path']}:{f['line']}:{f['column']} {f['code']} {f['origin']} "
                  f"(line {f['origin_line']}) -> {f['sink']}. {f['message']}")
        print(f"{len(findings)} finding(s) in {len(paths)} file(s). Review authorization and source coverage manually.")
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())

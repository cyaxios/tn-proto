"""TN admission, audience policy and publication for DuckDB aggregate reports."""

from dataclasses import dataclass

import duckdb
from tn import governed as g

from .engine import calculate, datasets, statement
from .policy import Rule, require


@dataclass(frozen=True)
class _Source:
    data: g.DataObject
    rule: Rule


@dataclass(frozen=True)
class Result:
    """Materialized output. Only rows cleared for the destination are available."""

    _message: g.GovernedObject
    _rows: tuple

    def fetchall(self):
        return list(self._rows)

    def __bytes__(self):
        return bytes(self._message)


def _receive(session, wire, selection, accept):
    use = selection.use_context
    require(use.application == "duckdb" and use.operation == "compute", "incorrect input use")

    def check(ctx):
        require(ctx.object_type == "sql.table" and len(ctx.policies) == 1, "expected one table contract")
        require(ctx.object.id == selection.source_object_id and ctx.use_context == use, "wrong selection")
        rule = Rule.read(ctx.policies[0])
        require(rule.purpose == use.purpose and rule.table == selection.dataset, "incorrect purpose or table")
        return accept(ctx)

    data = session.receive(wire, use=use, selection=selection, groups=["input"], decide=check)
    require(data.dataset_bindings == [selection.binding], "unexpected catalog bindings")
    require(not data.governance.sources, "expected original signed table")
    return _Source(data, Rule.read(data.policies[0]))


def _ordered(sources):
    require(len(sources) in (1, 2), "expected one table or a pair")
    rule = sources[0].rule
    lookup = {s.rule.table: s for s in sources}
    require(len(lookup) == len(sources) and set(lookup) == set(rule.metric.tables),
            "missing or unexpected signed table")
    for source in sources:
        other = source.rule
        require(other.metric == rule.metric and other.purpose == rule.purpose
                and other.decimals == rule.decimals, "conflicting signed rules")
    return tuple(lookup[name] for name in rule.metric.tables)


def _threshold(sources, audience):
    require(audience in ("internal", "public"), "unknown audience")
    limits = []
    for source in sources:
        allowed = source.data.governance.allowed_destinations()
        require(allowed is None or audience in allowed, "destination excluded by source")
        if audience == "public":
            limit = source.rule.public_minimum
            require(limit is not None, "internal table cannot contribute to a public report")
            limits.append(limit)
    return max(limits, default=None)


def _report(sources, audience, minimum, executed, rows):
    rule = sources[0].rule
    metric = rule.metric
    names = [name for name in (metric.group, metric.output) if name]
    keys = []
    if metric.group:
        keys.append(f"{metric.table}.{metric.group}")
    if metric.lookup:
        keys.extend((f"{metric.table}.{metric.key}", f"{metric.lookup}.{metric.key}",
                     f"{metric.lookup}.{metric.flag}"))
    return {
        "rows": [dict(zip(names, row, strict=True)) for row in rows],
        "report": {
            "query": statement(metric), "executed_sql": executed,
            "engine": f"duckdb-{duckdb.__version__}", "rounding": "half_even",
            "purpose": rule.purpose, "audience": audience, "minimum": minimum,
            "credits": [s.rule.credit for s in sources], "decimals": rule.decimals,
            "measures": [f"{metric.table}.{c}" for c in metric.factors],
            "row_selection": keys,
        },
    }


class Connection:
    """Each call admits the selected publications and runs a fresh in-memory query."""

    def __init__(self, session, tables=None, *, audience, accept, release, catalog=None, purpose=None):
        require((tables is None) != (catalog is None), "select a catalog or supply signed tables")
        require((purpose is not None) == (catalog is not None), "catalog lookup requires a purpose")
        self._catalog = catalog
        self._use = g.UseContext("duckdb", purpose, "compute") if catalog is not None else None
        require(callable(accept) and callable(release), "admission and release decisions are required")
        self._session = session
        self._tables = tuple(tables) if tables is not None else ()
        self._audience = audience
        self._accept = accept
        self._release = release

    def sql(self, query: str) -> Result:
        """Execute the authorized aggregate and return its signed, audience-specific result."""
        tables, snapshot = self._tables, None
        if self._catalog is not None:
            snapshot = self._catalog.resolve(self._session, datasets(query), self._use)
            tables = [(item.wire, item.selection) for item in snapshot.tables.values()]
        sources = _ordered([_receive(self._session, wire, selection, self._accept)
                            for wire, selection in tables])
        audience = self._audience
        minimum = _threshold(sources, audience)
        executed, rows = calculate(query, sources, minimum)
        fields = _report(sources, audience, minimum, executed, rows)
        first, *others = sources
        result = first.data.derive("sql.report", fields, group="result", inputs=[s.data for s in others])
        result.restrict_destinations([audience])
        use = g.UseContext("duckdb", first.rule.purpose, "report")
        if snapshot is not None:
            snapshot.confirm()
        message = result.release(use=use, to=audience, decide=self._release)
        returned = tuple(tuple(row.values()) for row in fields["rows"])
        return Result(message, returned)


def connect(session, tables=None, *, audience, accept, release, catalog=None, purpose=None):
    """Resolve a catalog on every query or process explicitly supplied signed tables offline."""
    return Connection(session, tables, audience=audience, accept=accept, release=release,
                      catalog=catalog, purpose=purpose)

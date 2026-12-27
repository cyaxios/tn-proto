"""Bind approved SQL to private, typed DuckDB tables."""

from decimal import Context, Decimal, ROUND_HALF_EVEN, localcontext
import json
import re

import duckdb

from .policy import PolicyError, identifier as ident, require


def database():
    require(duckdb.__version__ == "1.5.4", "expected DuckDB 1.5.4 for SQL validation")
    db = duckdb.connect(":memory:", config={
        "enable_external_access": False, "python_enable_replacements": False,
        "autoinstall_known_extensions": False, "autoload_known_extensions": False,
        "threads": 1,
    })
    try:
        db.execute("SELECT json_serialize_sql('SELECT 1')").fetchone()
    except duckdb.Error:
        db.close()
        raise PolicyError("DuckDB requires bundled JSON support") from None
    return db


def _normalize(value):
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if isinstance(value, dict):
        return {k: _normalize(v) for k, v in value.items() if k != "query_location"}
    return value


def _parse(db, text):
    require(type(text) is str and 0 < len(text) <= 8192 and "\0" not in text, "invalid SQL")
    result = json.loads(db.execute("SELECT json_serialize_sql(?)", [text]).fetchone()[0])
    require(not result["error"] and len(result["statements"]) == 1, "expected one SELECT")
    return _normalize(result["statements"][0])


def datasets(text):
    """Extract the base tables of a candidate aggregate without executing it."""
    try:
        with database() as db:
            source = _parse(db, text)["node"]["from_table"]
        tables = (source["left"], source["right"]) if source["type"] == "JOIN" else (source,)
        names = []
        for table in tables:
            require(table["type"] == "BASE_TABLE" and not table["schema_name"]
                    and not table["catalog_name"], "expected an unqualified table")
            ident(table["table_name"])
            names.append(table["table_name"])
        return names
    except (duckdb.Error, KeyError, TypeError, RecursionError) as error:
        raise PolicyError("expected a signed aggregate query") from error


def _expression(metric):
    return " * ".join(ident(column) for column in metric.factors)


def statement(metric, minimum=None):
    amount = _expression(metric)
    group = ident(metric.group) if metric.group else ""
    output = ident(metric.output)
    total = f"sum({amount})"
    if metric.lookup:
        total = f"coalesce({total}, 0)"
    select = (group + ", " if group else "") + total + " AS " + output
    parts = [f"SELECT {select} FROM {ident(metric.table)}"]
    if metric.lookup:
        parts.append(f"JOIN {ident(metric.lookup)} USING ({ident(metric.key)}) WHERE {ident(metric.flag)}")
    if group:
        parts.append("GROUP BY " + group)
    if minimum is not None:
        parts.append(f"HAVING count({amount}) >= {minimum}")
    if group:
        parts.append(f"ORDER BY {output} DESC")
    return " ".join(parts)


def _value(kind, value):
    if value is None:
        require(kind != "VARCHAR", "group and join keys cannot be null")
        return None
    if kind == "DECIMAL(18,2)":
        require(type(value) is str and re.fullmatch(r"-?[0-9]{1,16}([.][0-9]{1,2})?", value),
                "expected a decimal string with up to two places")
        return Decimal(value)
    require(type(value) is {"VARCHAR": str, "BIGINT": int, "BOOLEAN": bool}[kind], "incorrect column type")
    if kind == "BIGINT":
        require(-(2**63) <= value < 2**63, "integer out of range")
    return value


def _load(db, rule, rows):
    fields = rule.types
    schema = [f"{ident(col)} {kind}" for col, kind in fields.items()]
    if rule.metric.key:
        schema.append(f"PRIMARY KEY ({ident(rule.metric.key)})")
    name = ident(rule.table)
    db.execute(f"CREATE TABLE {name} ({', '.join(schema)})")
    require(type(rows) is list, "expected an array of rows")
    values = []
    for row in rows:
        require(type(row) is dict and row.keys() == fields.keys(), "row does not match declared schema")
        values.append(tuple(_value(kind, row[col]) for col, kind in fields.items()))
    if values:
        try:
            db.executemany(f"INSERT INTO {name} VALUES ({','.join('?' for _ in fields)})", values)
        except duckdb.ConstraintException:
            raise PolicyError("expected a unique non-null key in each table") from None


def _format(amount, places):
    if amount is None:
        return None
    with localcontext(Context(prec=48, rounding=ROUND_HALF_EVEN)):
        units = Decimal(1).scaleb(-places)
        return str(Decimal(amount).quantize(units, rounding=ROUND_HALF_EVEN))


def calculate(text, sources, minimum):
    try:
        return _calculate(text, sources, minimum)
    except (duckdb.Error, RecursionError) as error:
        raise PolicyError("DuckDB could not evaluate the signed aggregate") from error


def _calculate(text, sources, minimum):
    rule = sources[0].rule
    metric = rule.metric
    approved = statement(metric)
    with database() as db:
        require(_parse(db, text) == _parse(db, approved), "SQL differs from the signed metric")
        for source in sources:
            _load(db, source.rule, source.data.get("rows", group="input"))
        # Only the policy compiler's SQL runs. Unique lookup keys prevent join fan-out.
        sql = statement(metric, minimum)
        if metric.group:
            sql += ", " + ident(metric.group)
        rows = db.execute(sql).fetchall()
    return sql, [(*row[:-1], _format(row[-1], rule.decimals)) for row in rows]

"""Signed, declarative aggregate contracts for DuckDB tables."""

from dataclasses import asdict, dataclass
import json
import re

from tn import governed as g


class PolicyError(ValueError):
    """The report does not satisfy the signed table contracts."""


def require(condition, message):
    if not condition:
        raise PolicyError(message)


def identifier(name):
    require(type(name) is str and re.fullmatch("[a-z][a-z0-9_]{0,62}", name), "invalid name")
    require(name not in {"rowid", "duckdb", "main", "temp", "memory"}, "reserved name")
    return '"' + name + '"'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


@dataclass(frozen=True)
class Metric:
    """The permitted calculation, with an optional group and eligibility lookup."""

    table: str
    factors: tuple[str, ...]
    output: str
    group: str | None = None
    lookup: str | None = None
    key: str | None = None
    flag: str | None = None

    def __post_init__(self):
        require(type(self.factors) is tuple and 1 <= len(self.factors) <= 2, "expected one or two factors")
        names = [self.table, self.output, *self.factors]
        if self.group is not None:
            names.append(self.group)
        if any(part is not None for part in (self.lookup, self.key, self.flag)):
            names.extend((self.lookup, self.key, self.flag))
        for name in names:
            identifier(name)
        require(len(names) == len(set(names)), "ambiguous metric names")

    def columns(self, table):
        if table == self.table:
            return set(self.factors) | {x for x in (self.key, self.group) if x}
        require(table == self.lookup, "unexpected input table")
        return {self.key, self.flag}

    @property
    def tables(self):
        return (self.table, self.lookup) if self.lookup else (self.table,)


@dataclass(frozen=True)
class Rule:
    """One source's obligations. An absent public minimum means internal only."""

    table: str
    metric: Metric
    types: dict[str, str]
    purpose: str
    credit: str
    decimals: int
    public_minimum: int | None = None

    def __post_init__(self):
        require(type(self.metric) is Metric and self.table in self.metric.tables, "unexpected table")
        require(type(self.types) is dict and set(self.types) == self.metric.columns(self.table),
                "columns differ from metric")
        for field, kind in self.types.items():
            if field in self.metric.factors:
                require(kind in ("BIGINT", "DECIMAL(18,2)"), "invalid measure type")
            else:
                require(kind == ("BOOLEAN" if field == self.metric.flag else "VARCHAR"), "invalid key or flag")
        require(type(self.decimals) is int and 0 <= self.decimals <= 4, "unsupported decimal scale")
        require(all(type(s) is str and 0 < len(s.strip()) <= 160 for s in (self.purpose, self.credit)),
                "expected a purpose and source credit")
        n = self.public_minimum
        require(n is None or type(n) is int and n >= 2, "invalid public minimum")

    def markdown(self):
        return f"""## sql.table
### instruction
{canonical(asdict(self))}
### use_for
Calculate the declared metric for the named purpose.
### do_not_use_for
Raw row disclosure or unlisted operations.
### consequences
Count rows with non-null amounts. Apply the audience minimum to each group.
Reject null group keys and null or duplicate join keys on either side.
Include source credits and round half to even at the specified decimal scale.
### on_violation_or_error
Withhold the report.
"""

    @classmethod
    def read(cls, policy: g.Governance):
        try:
            text = policy.fields["instruction"]
            spec = json.loads(text)
            metric = spec.pop("metric")
            metric["factors"] = tuple(metric["factors"])
            rule = cls(metric=Metric(**metric), **spec)
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise PolicyError("invalid signed DuckDB rule") from error
        require(canonical(asdict(rule)) == text, "noncanonical rule")
        return rule

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import csv

import duckdb
from tn import governed as g
from tn.providers import LocalIdentity, LocalKeys, PolicyDirectory, Providers

from tn_catalog import UnityCatalog
from tn_duckdb import Metric, Rule, connect

PURPOSE = "quickstart"
USE = g.UseContext("duckdb", PURPOSE, "compute")
REVIEW = g.UseContext("publisher", PURPOSE, "verify")
RELEASE = g.UseContext("duckdb", PURPOSE, "report")
SALES = Path(__file__).with_name("sales.csv")
METRIC = Metric("sales", ("quantity", "price"), "revenue", group="product")
TOTAL = Metric("balances", ("balance",), "total_cents", lookup="eligibility", key="account", flag="eligible")

SALES_RULE = Rule("sales", METRIC, {"product": "VARCHAR", "quantity": "BIGINT", "price": "DECIMAL(18,2)"},
                  PURPOSE, "Quickstart sales", decimals=2, public_minimum=2)
BALANCES = Rule("balances", TOTAL, {"account": "VARCHAR", "balance": "BIGINT"},
                PURPOSE, "Account ledger", decimals=0)
ELIGIBILITY = Rule("eligibility", TOTAL, {"account": "VARCHAR", "eligible": "BOOLEAN"},
                   PURPOSE, "Eligibility register", decimals=0)


def sales_rows():
    with SALES.open(encoding="utf8", newline="") as source:
        return [dict(row, quantity=int(row["quantity"])) for row in csv.DictReader(source)]


def regular_connection():
    db = duckdb.connect()
    db.execute("CREATE TABLE sales AS SELECT * FROM read_csv(?, types={'price': 'DECIMAL(18,2)'})",
               [str(SALES)])
    return db


class Demo:
    """The publisher signs catalog entries and reviews the analyst's reports."""

    def __init__(self, publisher, analyst):
        self.publisher, self.analyst = publisher, analyst
        self.dag, self.catalog = g.PolicyDag(), g.DatasetCatalog()

    def _metadata(self, draft, admin, group):
        obj = self.publisher.seal(draft.into_draft(admin))
        context = g.UseContext("duckdb", "catalog", "inspect")
        accepted = self.publisher.governance(obj).accept(
            use=context, groups=[group], decide=lambda ctx: ctx.writer == self.publisher.did,
        )
        return self.publisher.open(accepted, [group])

    def issue(self, rule, rows, *, edition="v1", storage_uses=()):
        name, policy_id = rule.table, rule.table + ".md"
        admin = g.Governance.from_markdown(self.publisher.did, rule.markdown(), policy_id, "sql.table")
        draft = g.PolicyRevisionDraft.from_markdown(
            self.publisher.did, rule.markdown(), policy_id, "sql.table", name,
        )
        revision = g.PolicyRevision.from_opened(self._metadata(draft, admin, "policy_revision"))
        if self.dag.get(revision.id) is None:
            self.dag.admit(revision, lambda r, _: r.writer == self.publisher.did)
        policy = self.dag.select(revision.id, name, lambda r: r.scope == name)
        source = self.publisher.seal(g.GovernedDraft("sql.table", policy).group("input", {"rows": rows}))
        binding = g.ContractBinding(revision.id, name)
        draft = g.DatasetEditionDraft(name, edition, source, ["input"], [binding],
                                      [USE, RELEASE, REVIEW, *storage_uses], "grant:quickstart", [])
        record = g.DatasetEdition.from_opened(self._metadata(draft, admin, "dataset_edition"))
        self.catalog.admit(record, self.dag, lambda r: r.writer == self.publisher.did)
        return bytes(source), self.catalog.select(name, edition, record.id, USE)

    def publish(self, server, tables):
        for wire, selection in tables:
            revision = self.dag.get(selection.record.contracts[0].revision_id)
            server.publish(selection, revision, wire)

    def online(self, server, audience):
        registry = UnityCatalog(server.url, server.namespace, root=server.root,
                                authority=self.publisher.did, source=server.sources.__getitem__)
        return self.connect(None, audience, catalog=registry, purpose=PURPOSE)

    def connect(self, tables, audience, **options):
        return connect(
            self.analyst, tables, audience=audience, **options,
            accept=lambda ctx: ctx.writer == self.publisher.did and ctx.use_context == USE,
            release=lambda ctx: ctx.writer == self.analyst.did and ctx.use_context == RELEASE
            and ctx.destination == audience and ctx.object_type == "sql.report",
        )

    def open(self, wire, tables, audience):
        expected = {selection.source_object_id for _, selection in tables}
        data = self.publisher.receive(
            wire, use=REVIEW, groups=["result"],
            decide=lambda ctx: ctx.writer == self.analyst.did and ctx.object_type == "sql.report"
            and ctx.governance.allowed_destinations() == {audience}
            and {s.object_id for s in ctx.sources} == expected and self.catalog.accepts(ctx, self.dag),
        )
        if len(data.dataset_bindings) != len(tables) or any(
                sel.binding not in data.dataset_bindings for _, sel in tables):
            raise ValueError("Unexpected dataset edition")
        return data


@contextmanager
def peers():
    publisher, analyst = LocalIdentity("duckdb"), LocalIdentity("duckdb")
    inputs = ["input", "policy_revision", "dataset_edition"]
    keys = LocalKeys([*inputs, "result"])
    directory = PolicyDirectory()
    review = ["result", "policy_revision", "dataset_edition"]
    for identity, read, publish in [(publisher, review, inputs), (analyst, inputs, ["result"])]:
        actor = identity.resolve("duckdb")
        directory.trust(actor)
        keys.assign(actor, read=read, publish=[*publish, "tn.agents"])

    def session(identity):
        return Providers(identity, keys, directory).session("duckdb", workflows=[])

    with session(publisher) as first, session(analyst) as second:
        yield Demo(first, second)

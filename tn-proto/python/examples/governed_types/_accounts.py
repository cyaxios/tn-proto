"""Local issuer, evaluator and evidence store for the statement example."""

from contextlib import contextmanager
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

import tn
from tn_governed.native_objects import NativeObjects
from tn_governed.values import Assessment, Context, EvidenceRecorder, Request, Rules, verify_tape
from tn_governed.values.primitives import VALUE_TYPE


def issue(context, value, policy, field):
    request = Request(context.application, context.purpose, "select", (),
                      (context.session.did,), (policy,), ())
    call_id = uuid4().hex
    decision = context._decision(request, call_id)
    return context.originate(value, policy, source={"field": field}, request=request,
                             decision_id=decision, call_id=call_id)


def configured(session, store, policies):
    rules = Rules(
        writers=frozenset({session.did}), policies=policies,
        operations=frozenset({"select", "upper", "add", "concat", "to_string", "reveal"}),
        destinations=frozenset({"internal-review"}),
    )

    def evaluate(request):
        if (request.application, request.purpose) != ("portfolio", "statement"):
            return Assessment(False, "Unexpected application or purpose")
        decision = rules(request)
        if request.operation == "reveal" and any(
            not any(item.matches_contract(expected) for item in request.policies)
            for expected in policies
        ):
            return Assessment(False, "Only the combined statement may be displayed")
        return replace(decision, obligations=("monitor",)) if decision.permit else decision

    def accepts(ctx):
        return (ctx.writer == session.did and ctx.object_type == VALUE_TYPE and bool(ctx.policies)
                and all(any(p.matches_contract(known) for known in policies) for p in ctx.policies))

    records = EvidenceRecorder(session, store, session.policy("statement.records"))
    return Context(session, records, evaluate, application="portfolio", purpose="statement",
                   actor="analyst", metadata_accept=accepts)


def verified_records(context):
    recorder = context.recorder
    return verify_tape(
        recorder.records(), session=context.session, policy=recorder.policy,
        expected_writer=context.session.did, expected_context=recorder.context_id,
        expected_head=recorder.head,
    )


@contextmanager
def accounts():
    text = Path(__file__).with_name("statement.policy").read_text(encoding="utf8")
    with (
        tn.Session(text, groups=["values", "evidence"], policy_id="statement.policy") as session,
        NativeObjects() as store,
    ):
        label = session.policy("statement.label")
        fund = session.policy("statement.fund")
        pension = session.policy("statement.pension")
        context = configured(session, store, (label, fund, pension))
        yield (context, issue(context, "Balance", label, "label"),
               issue(context, Decimal("24.00"), fund, "fund"),
               issue(context, Decimal("15.00"), pension, "pension"))
        verified_records(context)

"""Apply a signed sale once and return a receipt after reconciling the credit."""

import tempfile
from pathlib import Path

import tn
from tn.policy import OpaEvaluator, PolicyGate
from tn.sqlite import Outbox, Receipt

SETTLE = tn.UseContext("settlement", "settle", "settle")
RECEIPT = tn.UseContext("settlement", "receipt", "publish_receipt")

POLICY = """## finance.sale
### instruction
Apply one credit per sale ID and return a receipt.
### use_for
Internal settlement. Look up sale_id in the local SQLite effects table.
Store sale_id and amount as plaintext in the sale_id and credited columns.
### do_not_use_for
Duplicate credits or personal disclosure.
### consequences
Reconcile the stored credit with the sale before committing.
### on_violation_or_error
Refuse the conflicting operation.
"""

RULES = Path(__file__).with_suffix(".wasm")
RULES_SHA256 = "94eaf094528aacf801b1a9cb629bdc3901ac54dccc11e4d77e722e345fbec36e"


def open_ledger(session: tn.Session, path: Path, writer: str, policy: tn.Governance) -> Outbox:
    session.require_groups(["default"])
    evaluator = OpaEvaluator.from_file(
        RULES, sha256=RULES_SHA256, entrypoint="tn/settlement/decision",
    )

    def admit(ctx: tn.AdmissionContext) -> bool:
        origin = {"destination": "origin", "purpose": "create"}
        return (
            ctx.writer == writer and ctx.object_type == "finance.sale"
            and ctx.use_context == SETTLE and ctx.groups == ["default"]
            and len(ctx.policies) == 1 and ctx.governance.matches_contract(policy)
            and ctx.governance.fields == {**policy.fields, "release_context": origin}
        )

    def approve(ctx: tn.ReleaseContext) -> bool:
        fields = ctx.data.groups["default"]
        amount = fields["credited"]
        if type(amount) is not int or amount <= 0:
            raise ValueError("Expected a positive credit in cents")
        return (
            ctx.destination == "settlement-client" and ctx.use_context == RECEIPT
            and ctx.object_type == "finance.receipt"
            and len(ctx.policies) == 1 and ctx.policies[0].matches_contract(policy)
            and set(ctx.data.groups) == {"default"} and set(fields) == {"sale_id", "credited"}
        )

    return Outbox(
        path, session, admit=admit,
        gate=PolicyGate(evaluator, SETTLE, "sqlite:local-settlement/effects"),
        key="sale_id", columns={"sale_id": "sale_id", "amount": "credited"},
        receipt=Receipt("finance.receipt", "settlement-client", RECEIPT, approve),
    )


def main() -> None:
    with tempfile.TemporaryDirectory() as directory, tn.Session(POLICY) as session:
        policy = session.policy("finance.sale")
        request = session.create(
            {"sale_id": "sale-1", "amount": 1200}, policy, object_type="finance.sale"
        ).snapshot
        path = Path(directory) / "settlement.sqlite"
        with open_ledger(session, path, session.did, policy) as ledger:
            receipt = ledger.apply(bytes(request))
        with open_ledger(session, path, session.did, policy) as restarted:
            assert restarted.apply(request) == receipt
        print("One committed credit and the same signed receipt after restart.")


if __name__ == "__main__":
    main()

"""Apply a credit under a signed TN contract and local OPA rules for SQLite."""

import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

import tn
from tn.governed import AdmissionContext, ReleaseContext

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

RULES = Path(__file__).resolve().with_suffix(".rego")


def evaluate(request: dict) -> dict:
    binary = os.getenv("TN_OPA") or os.getenv("TN_POLARS_OPA") or shutil.which("opa")
    if not binary:
        raise tn.UseDenied("SQLite requires OPA. Set TN_OPA to the local executable.")
    command = [
        binary, "eval", "--strict-builtin-errors", "--fail", "--format=values", "--stdin-input",
        "--data", RULES.name, "data.tn.settlement.decision",
    ]
    try:
        result = subprocess.run(
            command, cwd=RULES.parent, input=json.dumps(request).encode(),
            capture_output=True, check=True, timeout=5,
        )
        values = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError) as exc:
        raise tn.UseDenied("OPA could not evaluate the SQLite operation") from exc
    if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
        raise tn.UseDenied("Expected one SQLite decision from OPA")
    return values[0]


def require_sqlite(policy: tn.Governance, operation: str, columns: dict, actions: list[str]) -> None:
    decision = evaluate({
        "policy": policy.policy_ref,
        "application": SETTLE.application,
        "purpose": SETTLE.purpose,
        "destination": "sqlite:local-settlement/effects",
        "operation": operation,
        "columns": columns,
    })
    if (decision.get("allow") is not True or set(decision) != {"allow", "actions"}
            or decision["actions"] != actions):
        raise tn.UseDenied(f"SQLite {operation} lacks an actionable grant")


class CreditService:
    """One service owns its TN context and a local transaction boundary."""

    def __init__(self, session: tn.Session, path: Path, writer: str, policy: tn.Governance):
        self.session, self.accepted_writer, self.policy = session, writer, policy
        session.require_groups(["default"])
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS inbox (
                source_id TEXT PRIMARY KEY, wire BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS effects (
                sale_id TEXT PRIMARY KEY,
                source_id TEXT UNIQUE NOT NULL REFERENCES inbox(source_id),
                credited INTEGER NOT NULL,
                result_id TEXT UNIQUE NOT NULL,
                result_wire BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbox (
                result_id TEXT PRIMARY KEY REFERENCES effects(result_id),
                wire BLOB NOT NULL,
                sent INTEGER NOT NULL DEFAULT 0 CHECK(sent IN (0, 1))
            );
        """)

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.db.close()

    def admit(self, context: AdmissionContext) -> bool:
        origin = {"destination": "origin", "purpose": "create"}
        if not (
            context.writer == self.accepted_writer
            and context.object_type == "finance.sale"
            and context.use_context == SETTLE
            and context.groups == ["default"]
            and len(context.policies) == 1
            and context.governance.matches_contract(self.policy)
            and context.governance.fields == {**self.policy.fields, "release_context": origin}
        ):
            return False
        require_sqlite(context.governance, "lookup", {"sale_id": "sale_id"}, [])
        return True

    def admit_release(self, context: ReleaseContext) -> bool:
        return (
            context.destination == "settlement-client"
            and context.purpose == "receipt"
            and context.object_type == "finance.receipt"
            and all(p.matches_contract(self.policy) for p in context.policies)
            and set(context.data.groups["default"]) == {"sale_id", "credited"}
        )

    def apply(
        self, sealed: tn.GovernedObject, *, before_commit: Callable[[], None] | None = None
    ) -> bytes:
        data = self.session.receive(sealed, use=SETTLE, decide=self.admit)
        sale_id, amount = data.data["sale_id"], data.data["amount"]
        if not isinstance(sale_id, str) or not sale_id or type(amount) is not int or amount <= 0:
            raise ValueError("sale requires a business ID and positive integer amount")

        self.db.execute("BEGIN IMMEDIATE")
        try:
            prior = self.db.execute(
                "SELECT source_id, result_wire FROM effects WHERE sale_id = ?", (sale_id,)
            ).fetchone()
            if prior:
                if prior[0] != sealed.id:
                    raise ValueError("sale ID already belongs to a different signed request")
                self.db.commit()
                return bytes(prior[1])

            require_sqlite(
                data.governance, "insert", {"sale_id": "sale_id", "amount": "credited"},
                ["reconcile_credit"],
            )
            data.data.clear()
            data.data.update({"sale_id": sale_id, "credited": amount})
            reply = data.release(
                to="settlement-client",
                use=RECEIPT,
                object_type="finance.receipt",
                decide=self.admit_release,
            )
            wire = bytes(reply)
            self.db.execute("INSERT INTO inbox VALUES (?, ?)", (sealed.id, bytes(sealed)))
            self.db.execute(
                "INSERT INTO effects (sale_id, source_id, credited, result_id, result_wire) "
                "VALUES (?, ?, ?, ?, ?)",
                (sale_id, sealed.id, amount, reply.id, wire),
            )
            self.db.execute("INSERT INTO outbox(result_id, wire) VALUES (?, ?)", (reply.id, wire))
            if before_commit is not None:
                before_commit()
            self._reconcile(sealed.id, sale_id, amount)
            self.db.commit()
            return wire
        except BaseException:
            self.db.rollback()
            raise

    def _reconcile(self, source_id: str, sale_id: str, amount: int) -> None:
        stored = self.db.execute(
            "SELECT sale_id, credited FROM effects WHERE source_id = ?", (source_id,)
        ).fetchone()
        if stored != (sale_id, amount):
            raise tn.UseDenied("Stored credit differs from the sale")


def main() -> None:
    # This local fixture holds origin/receiver access together. Deployed services
    # load their own persistent contexts with Session.from_config(...).
    with tempfile.TemporaryDirectory() as directory, tn.Session(POLICY) as session:
        policy = session.policy("finance.sale")
        request = session.create(
            {"sale_id": "sale-1", "amount": 1200}, policy, object_type="finance.sale"
        ).snapshot
        database = Path(directory) / "settlement.sqlite"
        with CreditService(session, database, session.did, policy) as receiver:
            reply = receiver.apply(request)
        with CreditService(session, database, session.did, policy) as restarted:
            assert restarted.apply(request) == reply
            assert restarted.db.execute("SELECT COUNT(*) FROM effects").fetchone()[0] == 1
        print("One committed credit; exact signed receipt reused after service restart.")


if __name__ == "__main__":
    main()

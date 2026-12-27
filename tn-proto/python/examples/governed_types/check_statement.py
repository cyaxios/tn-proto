"""Run with python check_statement.py in the tn-governed environment."""

import unittest
from decimal import Decimal

import tn
from tn_governed.values import OperationDenied, TNNumeric, TNString
from tn_governed.values.evidence import check_monitor

from _accounts import accounts, verified_records
from statement import review, statement


def contracts(context, item):
    return {p.policy_ref for p in context.inspect(item).policies}


class StatementTests(unittest.TestCase):
    def test_field_references_and_combined_contracts(self):
        with accounts() as (context, label, fund, pension):
            with context:
                total = fund + pension
                amount = total.as_string()
                report = label.upper() + " $" + amount
            self.assertIsInstance(total, TNNumeric)
            self.assertIs(total.dtype, Decimal)
            self.assertIsInstance(amount, TNString)
            self.assertIsInstance(report, TNString)
            for item in (fund, pension, label, total, amount, report):
                obj = item.publication.object
                self.assertIsInstance(obj, tn.GovernedObject)
                self.assertEqual(context.session.verify(bytes(obj)).id, item.reference.object_id)
            parents = contracts(context, fund) | contracts(context, pension)
            self.assertEqual(len(parents), 2)
            self.assertEqual(contracts(context, total), parents)
            self.assertEqual(contracts(context, amount), parents)
            self.assertEqual(contracts(context, report), parents | contracts(context, label))
            self.assertEqual(len(contracts(context, report)), 3)

    def test_signed_monitoring_and_disclosure(self):
        with accounts() as inputs:
            self.assertEqual(review(*inputs), "BALANCE $39.00")
            records = verified_records(inputs[0])
            receipts = {r.id: r for r in records if r.body["kind"] == "Monitor"}
            decisions = [r for r in records if r.body["kind"] == "Decision"]
            for record in decisions:
                action, = record.body["details"]["discharged"]
                self.assertEqual(action["obligation"], "monitor")
                check_monitor(record, receipts[action["evidence"]])
            self.assertEqual([r.body["operation"] for r in decisions],
                             ["select"] * 3 + ["add", "upper", "to_string", "concat", "concat", "reveal"])
            self.assertEqual(records[-1].body["kind"], "Disclosure")
            self.assertEqual(records[-1].body["destination"], "internal-review")

    def test_conversion_and_destination(self):
        with accounts() as (context, label, fund, pension):
            with context:
                report = statement(label, fund, pension)
            with self.assertRaises(OperationDenied):
                str(report)
            with self.assertRaises(OperationDenied):
                fund.reveal(context, destination="internal-review")
            with self.assertRaises(OperationDenied):
                report.reveal(context, destination="public")
            self.assertFalse(any(r.body["kind"] == "Disclosure" for r in verified_records(context)))

    def test_missing_monitor_stops_arithmetic(self):
        with accounts() as (context, _, fund, pension):
            del context.obligations["monitor"]
            with context, self.assertRaises(OperationDenied):
                _ = fund + pension
            failure = verified_records(context)[-1].body
            self.assertEqual((failure["operation"], failure["kind"]), ("add", "Refusal"))


if __name__ == "__main__":
    unittest.main()

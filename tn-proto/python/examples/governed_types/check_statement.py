"""Check that the combined statement requires each signed input."""

import unittest

import tn
from _accounts import accounts
from statement import statement


class StatementTests(unittest.TestCase):
    def test_statement(self):
        with accounts() as (work, records, review):
            label, fund, pension = records
            self.assertIsInstance(label.value, tn.GovernedString)
            total = fund.value + pension.value
            self.assertIsInstance(total, tn.GovernedNumber)
            self.assertEqual(len(total.sources), 2)
            self.assertEqual(len(total.policies), 2)
            result = work.release(statement, *records)
            self.assertEqual(review(result), "BALANCE $39.00")

    def test_literal_heading_loses_a_source(self):
        with accounts() as (work, records, _):
            def without_label(fund, pension):
                whole, cents = divmod(fund.value + pension.value, 100)
                return {"line": f"BALANCE ${whole}.{cents:02d}"}

            with self.assertRaises(tn.UseDenied):
                work.release(without_label, *records[1:])

    def test_unreconciled_balance(self):
        with accounts() as (work, records, _):
            def changed(*rows):
                return {"line": statement(*rows)["line"] + "0"}

            with self.assertRaises(tn.UseDenied):
                work.release(changed, *records)


if __name__ == "__main__":
    unittest.main()

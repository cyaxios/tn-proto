"""Combine a governed account label with a total in dollars."""

from tn_governed.values import TNNumeric, TNString


def statement(label: TNString, fund: TNNumeric, pension: TNNumeric) -> TNString:
    total = fund + pension
    heading = label.upper()
    amount = total.as_string()
    return heading + " $" + amount


def review(context, label, fund, pension) -> str:
    with context:
        report = statement(label, fund, pension)
    return report.reveal(context, destination="internal-review")


if __name__ == "__main__":
    from _accounts import accounts

    with accounts() as (context, label, fund, pension):
        print(review(context, label, fund, pension))

"""Format signed balances in cents as a statement for an internal reviewer."""


def statement(label, fund, pension):
    total = fund.value + pension.value
    dollars, cents = divmod(total, 100)
    return {"line": f"{label.value.upper()} ${dollars}.{cents:02d}"}


if __name__ == "__main__":
    from _accounts import accounts

    with accounts() as (work, records, review):
        reply = work.release(statement, *records)
        print(review(reply))

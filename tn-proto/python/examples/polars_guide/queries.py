"""Polars Getting Started queries and a balance report.

Data and expressions adapted from https://docs.pola.rs/user-guide/getting-started/
See POLARS-LICENSE.txt for the Polars license.
"""

import polars as pl


def measurements(df):
    return df.select(
        pl.col("name"),
        pl.col("birthdate").dt.year().alias("birth_year"),
        (pl.col("weight") / (pl.col("height") ** 2)).alias("bmi"),
    )


def born_before_1990(df):
    return df.filter(pl.col("birthdate").dt.year() < 1990)


def average_weight(df):
    return df.select(pl.col("weight").mean().round(2).alias("avg_weight"))


def by_decade(df):
    return df.group_by(
        (pl.col("birthdate").dt.year() // 10 * 10).alias("decade"),
        maintain_order=True,
    ).agg(
        pl.len().alias("sample_size"),
        pl.col("weight").mean().round(2).alias("avg_weight"),
        pl.col("height").max().alias("tallest"),
    )


def with_family(df, df2):
    return df.join(df2, on="name", how="left")


def eligible_total(balances, eligibility):
    return (
        balances.join(eligibility, on="account", how="left")
        .filter(pl.col("eligible"))
        .select(pl.col("balance").sum().alias("total_cents"))
    )


def reports(people, family, balances, eligibility):
    older = born_before_1990(people)
    return {
        "Measurements": measurements(people),
        "Born before 1990": older,
        "Average weight for everyone": average_weight(people),
        "Average weight for people born before 1990": average_weight(older),
        "By decade": by_decade(people),
        "Family details": with_family(people, family),
        "Eligible balances": eligible_total(balances, eligibility),
    }


def tables():
    people = pl.DataFrame({
        "name": ["Alice Archer", "Ben Brown", "Chloe Cooper", "Daniel Donovan"],
        "birthdate": ["1997-01-10", "1985-02-15", "1983-03-22", "1981-04-30"],
        "weight": [57.9, 72.5, 53.6, 83.1],
        "height": [1.56, 1.77, 1.65, 1.75],
    }).with_columns(pl.col("birthdate").str.to_date())
    family = pl.DataFrame({
        "name": ["Ben Brown", "Daniel Donovan", "Alice Archer", "Chloe Cooper"],
        "parent": [True, False, False, False],
        "siblings": [1, 2, 3, 4],
    })
    balances = pl.DataFrame({"account": ["A", "B"], "balance": [2400, 1500]})
    eligibility = pl.DataFrame({"account": ["B", "A"], "eligible": [False, True]})
    return dict(people=people, family=family, balances=balances, eligibility=eligibility)


if __name__ == "__main__":
    for title, result in reports(**tables()).items():
        print(title)
        print(result)

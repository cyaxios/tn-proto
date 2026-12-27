"""Run each Polars query on the sample tables and verify its signed result."""

import json

import polars as pl

from _catalog import signed_tables
from queries import reports, tables


def explain(lineage, sources):
    def readable(root):
        source, column = root.split("::", 1)
        return f"{sources[source]}.{column}"

    for field, roots in lineage["columns"].items():
        labels = sorted(readable(root) for root in roots)
        print(f"  {field} from {', '.join(labels) or 'row count'}")
    selection = sorted(readable(root) for root in lineage["row_selection_sources"])
    if selection:
        print(f"  Row selection and grouping from {', '.join(selection)}")


def run():
    data = tables()
    reference = reports(**data)
    with signed_tables(data) as guide:
        for title, frame in reports(**guide.tables).items():
            message = guide.publish(frame)
            received = guide.read(message)
            result = received.get(group="result")
            if result["rows"] != json.loads(reference[title].write_json()):
                raise ValueError(f"Signed rows differ from Polars for {title}")
            print(title)
            print(pl.DataFrame(result["rows"]).select(reference[title].columns))
            destinations = sorted(received.governance.allowed_destinations())
            print("  Permitted audiences", ", ".join(destinations))
            explain(result["tn_polars_lineage"], guide.sources)


if __name__ == "__main__":
    run()

"""Query a fixed signed edition and follow an active Unity assignment."""

from tn_catalog import UnityCatalog
from tn_catalog.testing import example_server
from tn_duckdb import connect

from editions import Editions, sessions
from groups import checks, grouped_sum, reviewed, samples


def run(publisher, reader):
    editions = Editions(publisher)
    first = samples(editions, minimum=2)
    access = checks(publisher, reader)
    local = connect(reader, tables=[first], **access)
    print("Local minimum 2", reviewed(editions, reader, first, grouped_sum(local)))

    with example_server() as server:
        editions.publish(server, first)
        catalog = UnityCatalog(
            server.url, server.namespace, root=server.root,
            authority=publisher.did, source=server.sources.__getitem__,
        )
        online = connect(reader, catalog=catalog, purpose="summary", **access)
        print("Unity minimum 2", reviewed(editions, reader, first, grouped_sum(online)))

        second = samples(editions, minimum=3, version="v2")
        editions.publish(server, second)
        print("Unity minimum 3", reviewed(editions, reader, second, grouped_sum(online)))
        print("Local minimum 2", reviewed(editions, reader, first, grouped_sum(local)))


if __name__ == "__main__":
    with sessions("duckdb") as pair:
        run(*pair)

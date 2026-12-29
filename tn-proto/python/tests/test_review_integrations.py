"""Review adapter boundaries using Python source, without calling an integration."""

from textwrap import dedent

import pytest

from tn.review import review


def check_boundary(source, line, code="TN001"):
    findings = review(dedent(source).strip())
    assert [(item.line, item.code) for item in findings] == [(line, code)]
    assert 0 < findings[0].origin_line <= line
    assert findings[0].sink


@pytest.mark.parametrize("call, field", [
    ('responses.create(model="portfolio", input="Explain the total.")', "output_text"),
    ('chat.completions.create(model="portfolio", messages=messages)', "choices[0].message.content"),
])
def test_llama_text_sent_to_another_service(call, field):
    check_boundary(f"""
        from tn_llama_client.openai import OpenAI
        import requests
        client = OpenAI(reader=reader, model="portfolio")
        reply = client.{call}
        summary = reply.{field}
        requests.post(url, json={{"summary": summary}})
    """, 6)


def test_llama_report_distinguishes_forwarding_from_exported_text():
    setup = """
        from tn_llama_client.openai import OpenAI
        import httpx
        client = OpenAI(reader=reader, model="local")
        reply = client.chat.completions.create(model="local", messages=messages)
        report = reply.tn
    """
    assert review(dedent(setup) + "httpx.post(url, content=report.forward())") == []
    check_boundary(dedent(setup) + 'httpx.post(url, data=report.get("report_html"))', 6)


def test_llama_raw_response_keeps_the_signed_publication():
    source = """
        from tn_llama_client.openai import OpenAI
        import httpx
        client = OpenAI(reader=reader, model="portfolio")
        raw = client.responses.with_raw_response.create(model="portfolio", input="Explain the total.")
        report = raw.http_response.extensions["tn"]
        httpx.post(url, content=bytes(report.snapshot))
    """
    assert review(dedent(source)) == []


def test_llama_text_reissued_under_an_unrelated_policy():
    check_boundary("""
        import tn
        from tn_llama_client.openai import OpenAI
        def republish(session: tn.Session, reader, policy):
            client = OpenAI(reader=reader, model="portfolio")
            reply = client.responses.create(model="portfolio", input="Explain the total.")
            return session.create({"summary": reply.output_text}, policy)
    """, 6, "TN003")


def test_duckdb_signed_report_and_detached_rows():
    check_boundary("""
        import requests
        import tn_duckdb
        db = tn_duckdb.connect(session, catalog=catalog, purpose="sales",
                               audience="internal", accept=accept, release=release)
        result = db.sql(query)
        requests.post(url, data=bytes(result))
        rows = result.fetchall()
        requests.post(url, json={"rows": rows})
    """, 8)


def test_polars_materialization_and_signed_publication():
    check_boundary("""
        from tn_polars import GovernedLazyFrame
        import requests
        def deliver(frame: GovernedLazyFrame):
            signed = frame.release_tn(use=use, to="internal", decide=approve)
            requests.post(url, data=bytes(signed))
            decision, table = frame.evaluate_release(to="internal", use=use_dict)
            if decision.allow:
                requests.post(url, json=table.to_dicts())
    """, 8)


def test_revealed_statement_copied_into_a_new_destination():
    check_boundary("""
        import httpx
        from tn_governed.values import TNString
        def send(report: TNString, context):
            displayed = report.reveal(context, destination="internal-review")
            httpx.post(url, json={"description": displayed})
    """, 5)


def test_working_expression_requires_publication():
    check_boundary("""
        import tn
        import requests
        def deliver(work: tn.Workflow, wire: bytes):
            position = work.receive(wire)
            amount = position.value * 2
            requests.post(url, json={"amount": amount})
    """, 6, "TN002")


def test_effects_row_contains_plaintext_even_with_a_signed_receipt():
    check_boundary("""
        import tn
        def persist(session: tn.Session, db, sealed):
            sale = session.receive(sealed, use=settle, decide=admit)
            amount = sale.data["amount"]
            reply = sale.release(to="client", use=receipt, object_type="receipt", decide=approve)
            wire = bytes(reply)
            db.execute("INSERT INTO effects VALUES (?, ?)", (amount, wire))
            db.execute("INSERT INTO outbox VALUES (?)", (wire,))
    """, 7)


def test_ordinary_integrations_and_dictionary_lookups():
    source = """
        import duckdb
        import requests
        from openai import OpenAI
        client = OpenAI()
        reply = client.responses.create(model=model, input="Explain the total.")
        rows = duckdb.connect().sql(query).fetchall()
        config = {"region": "east"}
        requests.post(url, json={"region": config.get("region"), "rows": rows, "answer": reply.output_text})
    """
    assert review(dedent(source)) == []

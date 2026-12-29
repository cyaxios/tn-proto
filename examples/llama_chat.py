"""Request an encrypted report from a local TN-Llama server."""

import argparse
from pathlib import Path

from tn_llama_client.openai import OpenAI


def ask(client):
    prompt = "Read field_001 and submit the color as one word. Call exactly one tool and return no prose."
    raw = client.chat.completions.with_raw_response.create(
        model="local", messages=[{"role": "user", "content": prompt}],
    )
    report = raw.http_response.extensions["tn"]
    text = raw.parse().choices[0].message.content
    if not text.isalpha():
        raise ValueError("Expected a single color word")
    return report, text


def display(source, report, text):
    if not any(ref.object_id == source.id for ref in report.governance.sources):
        raise ValueError("The report does not identify the submitted sample")
    if report.forward() != bytes(report.snapshot) or text != report.get("report_html"):
        raise ValueError("The signed report and the displayed answer differ")
    print("field_001.ciphertext", source.envelope["field_001"]["ciphertext"][-48:])
    for group in ("default", "tn.agents"):
        print(f"{group}.ciphertext", report.snapshot.envelope[group]["ciphertext"][-48:])
    print("Report text", text)


def main():
    from llama_local import local_reader

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path, help="Path to the TN-Llama executable")
    parser.add_argument("model", type=Path, help="Path to a trusted GGUF model with tool support")
    parser.add_argument("--wire", action="store_true", help="Print only the encrypted TN report")
    args = parser.parse_args()
    with local_reader(args.server.resolve(strict=True), args.model.resolve(strict=True)) as settings:
        reader, url, key = settings
        with OpenAI(reader=reader, base_url=url, api_key=key, model="local") as client:
            report, text = ask(client)
        if args.wire:
            print(report.forward().decode("utf-8"))
        else:
            display(reader.expected_source, report, text)


if __name__ == "__main__":
    main()

"""Request an encrypted report from a local TN-Llama server."""

import argparse
from pathlib import Path

from tn_llama_client.openai import OpenAI


def ask(client):
    return client.chat.completions.create(
        model="tn-llama",
        messages=[{"role": "user", "content": "What color is the sample? Answer in one word."}],
    )


def check_sample(reply, expected_color):
    text = reply.choices[0].message.content
    if text != expected_color:
        raise ValueError("The answer does not match the sample color")
    return text


def display(source, report, text):
    print("Encrypted input", source.envelope["field_001"]["ciphertext"][-48:])
    print("Encrypted report", report.snapshot.envelope["default"]["ciphertext"][-48:])
    print("Encrypted policy", report.snapshot.envelope["tn.agents"]["ciphertext"][-48:])
    print("Report text", text)


def main():
    from llama_local import SAMPLE_COLOR, local_reader

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path, help="Path to the TN-Llama executable")
    parser.add_argument("model", type=Path, help="Path to a trusted GGUF model with tool support")
    parser.add_argument("--wire", action="store_true", help="Print only the encrypted TN report")
    args = parser.parse_args()
    with local_reader(args.server.resolve(strict=True), args.model.resolve(strict=True)) as settings:
        reader, url, key = settings
        with OpenAI(reader=reader, base_url=url, api_key=key) as client:
            reply = ask(client)
        text = check_sample(reply, SAMPLE_COLOR)
        if args.wire:
            print(reply.tn.forward().decode("utf-8"))
        else:
            display(reader.expected_source, reply.tn, text)


if __name__ == "__main__":
    main()

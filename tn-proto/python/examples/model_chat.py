"""Ask about a signed total with the OpenAI Python SDK."""

from tn_llama_client import NativeOutputReader
from tn_llama_client.openai import OpenAI


def reporting_client(reader: NativeOutputReader):
    """Bind the approved report once when the application opens it."""
    return OpenAI(reader=reader, model="portfolio")


def explain_total(client):
    response = client.chat.completions.create(
        model="portfolio",
        messages=[{"role": "user", "content": "Explain the total."}],
    )
    return response.choices[0].message.content


def explain_total_with_responses(client):
    response = client.responses.create(model="portfolio", input="Explain the total.")
    return response.output_text

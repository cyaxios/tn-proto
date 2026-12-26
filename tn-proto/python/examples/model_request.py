"""Build the TN-Llama request locally when the application owns the HTTP transport.

Pass a signed publication. The prompt is part of the HTTP body, so keep private
values inside the TN object. Building and hashing the request sends nothing.
"""

import tn
from tn_llama_client import build_model_request, model_request_digest

from _portfolio import peers
from portfolio_join import example_report


def prepare(report: tn.GovernedObject) -> bytes:
    use = tn.UseContext("tn-llama", "review", "explain_total")
    return build_model_request(
        report, "Explain the portfolio total in dollars.", use, destination="reporting",
    )


if __name__ == "__main__":
    with peers() as (first, second, policy):
        report = example_report(first, second, policy)
        body = prepare(report)
        print(model_request_digest(body))

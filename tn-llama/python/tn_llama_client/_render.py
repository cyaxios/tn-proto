"""Project approved report text onto one OpenAI response field."""

from pathlib import Path

from tn.policy import OpaEvaluator, PolicyDenied

RULES = Path(__file__).with_name("render.wasm")
RULES_SHA256 = "402ee8cae3a202b79907ad334feca19085f4e71619d1742b2e1e4b1b3bb89ed0"
_TARGET = {"messages": "message.content", "input": "output_text", "prompt": "text"}


def load_rules() -> OpaEvaluator:
    return OpaEvaluator.from_file(RULES, sha256=RULES_SHA256, entrypoint="tn/llama/client/decision")


def _destinations(contract):
    allowed = contract.allowed_destinations()
    return sorted(allowed) if allowed is not None else None


def _request(reader, report, endpoint):
    use = reader.release_use
    return {
        "operation": "render_text",
        "endpoint": endpoint,
        "writer": report.snapshot.writer,
        "type": report.object_type,
        "expected_writer": reader.expected_writer,
        "expected_type": reader.expected_object_type,
        "release": report.governance.get("release_context"),
        "use": {"application": use.application, "purpose": use.purpose, "operation": use.operation},
        "destination": reader.destination,
        "destinations": _destinations(report.governance),
        "contracts": [
            {"authority": p.governed_by, "policy": p.policy_ref, "revision": p.revision_id,
             "destinations": _destinations(p)}
            for p in report.policies
        ],
    }


def render_text(evaluator, reader, report, endpoint, digest):
    if endpoint not in _TARGET:
        raise PermissionError("Unknown report projection")
    try:
        evaluator.require(_request(reader, report, endpoint), actions=[
            {"action": "verify_request_digest"},
            {"action": "project", "source": "report_html", "target": _TARGET[endpoint]},
        ])
    except PolicyDenied as exc:
        raise PermissionError("Report projection refused") from exc
    if report.get("request_digest") != digest:
        raise ValueError("Signed report does not match the submitted request.")
    text = report.get("report_html")
    if not isinstance(text, str):
        raise ValueError("Expected a signed text report.")
    return text

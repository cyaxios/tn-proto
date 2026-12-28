"""Compliance webhook with a local delivery fallback."""
import hashlib
import json
import urllib.error
import urllib.request
from pathlib import Path

from .release import PolicyDenied


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _delivery(payload):
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    return body, hashlib.sha256(body).hexdigest()[:16]


def post_verified(webhook, payload):
    """Require the configured compliance sink to acknowledge this incident."""
    if not callable(getattr(webhook, "post", None)):
        raise PolicyDenied("The warning directive requires a compliance webhook")
    endpoint = getattr(webhook, "url", None)
    _, expected = _delivery(payload)
    receipt = webhook.post(payload)
    if (not isinstance(receipt, dict)
            or receipt.get("delivery") != "http"
            or not endpoint or receipt.get("endpoint") != endpoint
            or type(receipt.get("status")) is not int or not 200 <= receipt["status"] < 300
            or receipt.get("delivery_id") != expected):
        raise PolicyDenied("Invalid compliance delivery receipt")
    return receipt


class ComplianceWebhook:
    """POST violation payloads to a compliance endpoint, or append to a file."""

    def __init__(self, url, fallback_path):
        self.url = url
        self.fallback_path = Path(fallback_path)

    def post(self, payload):
        body, delivery_id = _delivery(payload)
        try:
            request = urllib.request.Request(
                self.url, data=body, method="POST",
                headers={"Content-Type": "application/json"})
            with _OPENER.open(request, timeout=2) as response:
                status = response.status
                if response.geturl() == self.url and 200 <= status < 300:
                    return {"delivery": "http", "delivery_id": delivery_id,
                            "endpoint": self.url, "status": status}
        except urllib.error.HTTPError as error:
            error.close()
        except OSError:
            pass
        return self._fallback(payload, delivery_id)

    def _fallback(self, payload, delivery_id):
        self.fallback_path.parent.mkdir(parents=True, exist_ok=True)
        with self.fallback_path.open("a", encoding="utf-8") as sink:
            sink.write(json.dumps({"delivery_id": delivery_id, "payload": payload}) + "\n")
        return {"delivery": "file_fallback", "delivery_id": delivery_id,
                "endpoint": str(self.fallback_path)}

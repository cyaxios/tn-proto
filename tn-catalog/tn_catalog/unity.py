"""Resolve an active TN edition through Unity schema properties and external volumes."""

from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, url2pathname
from uuid import UUID


class CatalogError(ValueError):
    """The policy server could not provide a consistent, verifiable selection."""


def check(ok, message):
    if not ok:
        raise CatalogError(message)


def properties(entries):
    data = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()
    return {**entries, "tn_manifest_sha256": sha256(data).hexdigest()}


def digest(identity):
    check(isinstance(identity, str) and re.fullmatch("sha256:[0-9a-f]{64}", identity), "invalid TN ID")
    return identity[7:]


def name(value):
    check(isinstance(value, str) and re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,254}", value),
          "invalid catalog name")
    return value


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise CatalogError("Unity redirected the policy request")


def _endpoint(url):
    parsed = urlsplit(url)
    host = parsed.hostname
    check(host and parsed.username is None and not parsed.query and not parsed.fragment,
          "invalid Unity URL")
    if parsed.scheme != "https":
        try:
            local = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            local = False
        check(parsed.scheme == "http" and local, "Unity requires HTTPS outside loopback")
    return url.rstrip("/") + "/api/2.1/unity-catalog"


def _pointer(value):
    check(isinstance(value, str), "no active dataset assignment")
    revision, _, volume = value.partition(":")
    digest("sha256:" + revision)
    try:
        check(str(UUID(volume)) == volume, "noncanonical volume ID")
    except ValueError as exc:
        raise CatalogError("invalid volume ID") from exc
    return revision, volume


class Unity:
    def __init__(self, url, namespace, root, token):
        self.url = _endpoint(url)
        self.catalog, self.schema = map(name, namespace.split("."))
        self.root = Path(root).resolve(strict=True)
        self.opener = build_opener(_NoRedirect())
        self.headers = {"Accept": "application/json", "Cache-Control": "no-cache"}
        if token:
            self.headers["Authorization"] = "Bearer " + token

    def _get(self, kind, full):
        request = Request(f"{self.url}/{kind}/{full}", headers=self.headers)
        try:
            with self.opener.open(request, timeout=5) as response:
                body = response.read(2**20 + 1)
            check(len(body) <= 2**20, "oversized Unity response")
            doc = json.loads(body)
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise CatalogError(f"Unity lookup failed for {full}") from exc
        check(isinstance(doc, dict) and doc.get("full_name") == full, "unexpected Unity record")
        return doc

    def current(self, datasets):
        schema = self._get("schemas", self.catalog + ".tn_policies")
        entries = schema.get("properties")
        check(isinstance(entries, dict), "missing Unity policy index")
        checksum = entries.pop("tn_manifest_sha256", None)
        check(properties(entries)["tn_manifest_sha256"] == checksum, "incomplete Unity policy index")
        return {key: _pointer(entries.get(f"{self.schema}.dataset.{name(key)}")) for key in datasets}

    def directory(self, revision, volume_id):
        full = f"{self.catalog}.{self.schema}.tn_edition_{revision}"
        volume = self._get("volumes", full)
        check(volume.get("volume_type") == "EXTERNAL" and volume.get("volume_id") == volume_id,
              "unexpected Unity volume")
        uri = urlsplit(volume.get("storage_location", ""))
        check(uri.scheme == "file" and not (uri.netloc or uri.query or uri.fragment),
              "expected a local Unity volume")
        path = Path(url2pathname(uri.path))
        check(path.is_absolute() and not path.anchor.startswith("\\\\") and
              path.resolve(strict=True) == self.root / revision, "unexpected bundle location")
        return self.root / revision

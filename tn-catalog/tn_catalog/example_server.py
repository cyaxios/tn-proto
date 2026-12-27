"""Publish sample editions to a fresh namespace on a local Unity test instance."""

from contextlib import ExitStack
import ipaddress
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from urllib.request import Request, build_opener
from uuid import uuid4

from .publication import stage_edition
from .unity import _NoRedirect, check, properties


class ExampleServer:
    """Create a separate catalog per run on a disposable loopback server."""

    def __init__(self, url):
        endpoint = urlsplit(url)
        check(endpoint.scheme == "http" and endpoint.hostname and ipaddress.ip_address(endpoint.hostname).is_loopback
              and endpoint.username is None and not endpoint.query and not endpoint.fragment,
              "the publisher example requires an isolated loopback Unity URL")
        self.url = url.rstrip("/")
        self.catalog = "example_" + uuid4().hex
        self.namespace = self.catalog + ".analytics"
        self.sources, self.entries = {}, {}
        self.opener = build_opener(_NoRedirect())

    def _request(self, method, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        request = Request(self.url + "/api/2.1/unity-catalog/" + path, method=method, data=data,
                          headers={"Content-Type": "application/json"})
        with self.opener.open(request, timeout=10) as response:
            return json.loads(response.read() or "{}")

    def __enter__(self):
        with ExitStack() as stack:
            self.root = Path(stack.enter_context(TemporaryDirectory()))
            self._request("POST", "catalogs", {"name": self.catalog})
            for schema in ("analytics", "tn_policies"):
                self._request("POST", "schemas", {"name": schema, "catalog_name": self.catalog})
            self._resources = stack.pop_all()
        return self

    def __exit__(self, *exc):
        self._resources.close()

    def publish(self, selection, revision, wire, *, artifacts=None):
        directory = stage_edition(self.root, selection, revision, artifacts=artifacts)
        digest = selection.record.id[7:]
        name = "tn_edition_" + digest
        self._request("POST", "volumes", {
            "name": name, "catalog_name": self.catalog, "schema_name": "analytics",
            "volume_type": "EXTERNAL", "storage_location": directory.resolve().as_uri(),
        })
        volume = self._request("GET", f"volumes/{self.namespace}.{name}")
        self.sources[selection.source_object_id] = bytes(wire)
        key = "analytics.dataset." + selection.dataset
        entries = {**self.entries, key: digest + ":" + volume["volume_id"]}
        target = "schemas/" + self.catalog + ".tn_policies"
        self._request("PATCH", target, {"properties": properties(entries)})
        check(self._request("GET", target)["properties"] == properties(entries), "Unity update failed")
        self.entries = entries

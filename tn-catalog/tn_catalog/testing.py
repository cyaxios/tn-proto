"""Loopback Unity Catalog endpoints for examples and integration tests."""

import json
import os
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from uuid import uuid4

from .publication import stage_edition
from .unity import properties

_API = "/api/2.1/unity-catalog"


def example_server():
    """Use the loopback fixture unless a disposable Unity instance is explicitly supplied."""
    url = os.environ.get("TN_EXAMPLE_UNITY_URL")
    if url is None:
        return UnityFixture()
    from .example_server import ExampleServer
    return ExampleServer(url)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        document = self.server.fixture.lookup(self.path)
        if document is None:
            self.send_error(404)
            return
        body = json.dumps(document).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class UnityFixture:
    """Serve the active policy index and edition locations on a temporary local port."""

    namespace = "quickstart.analytics"

    def __init__(self):
        self.sources = {}
        self.requests = []
        self.entries = {}
        self.volumes = {}

    def __enter__(self):
        with ExitStack() as stack:
            self.root = Path(stack.enter_context(TemporaryDirectory()))
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), _Handler))
            server.fixture = self
            self.url = f"http://127.0.0.1:{server.server_port}"
            worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            stack.callback(worker.join)
            stack.callback(server.shutdown)
            self._resources = stack.pop_all()
        return self

    def __exit__(self, *exc):
        self._resources.close()

    def lookup(self, path):
        self.requests.append(path)
        catalog = self.namespace.split(".")[0]
        name = f"{catalog}.tn_policies"
        if path == f"{_API}/schemas/{name}":
            return {"full_name": name, "properties": properties(self.entries.copy())}
        prefix = f"{_API}/volumes/"
        if path.startswith(prefix):
            return self.volumes.get(path[len(prefix):])
        return None

    def publish(self, selection, revision, wire, *, artifacts=None):
        """Publish the signed source and metadata before switching the active edition."""
        directory = stage_edition(self.root, selection, revision, artifacts=artifacts)
        digest = selection.record.id[7:]
        name = f"{self.namespace}.tn_edition_{digest}"
        volume = self.volumes.setdefault(name, {
            "full_name": name,
            "volume_type": "EXTERNAL",
            "volume_id": str(uuid4()),
            "storage_location": directory.resolve().as_uri(),
        })
        self.sources[selection.source_object_id] = bytes(wire)
        schema = self.namespace.split(".")[1]
        self.entries[f"{schema}.dataset.{selection.dataset}"] = f"{digest}:{volume['volume_id']}"

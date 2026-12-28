"""HTTP clients for governed tn-llama requests and recipient admission."""

import json
import math
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from types import MappingProxyType
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    import tn

from .protocol import NativeModelRelease, _without_duplicate_keys, build_model_request
from .tool_evidence import ToolEvidenceExpectation
from .transcript import HttpTranscript


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())
_HTTP_CLOCK = [0.0]


def model_http_seconds():
    """Wall-clock seconds this process has spent waiting on model-server responses."""
    return _HTTP_CLOCK[0]
_FOUNDATIONAL_OUTPUT_GOVERNANCE = frozenset(
    {
        "instruction",
        "use_for",
        "do_not_use_for",
        "consequences",
        "on_violation_or_error",
        "policy",
    }
)


class GovernedRequestDenied(Exception):
    def __init__(self, status: int, code: str, body: bytes) -> None:
        self.status = status
        self.code = code
        self.body = body
        super().__init__(f"governed request denied: {status} {code}")


class NativeOutputReader:
    """Admit a report only after its configured tool evidence has been verified.

    Tool expectations validate supplied completions. Required tools name the
    subset whose evidence must be present before report content is opened.
    Pass ToolEvidenceExpectation records in tool_expectations and their names
    in required_tools. Each record binds a name, input sections, and publication
    type; the reader also checks the source, release context, and run identity.
    Supplied completions must use distinct call identities and one request digest.

    required_tools defaults to empty for workflows without required tool calls.
    The expected_tool_name/sections/object_type arguments configure one
    optional expectation; name it in required_tools to require its completion.
    expected_request_digest binds completion to a trusted submitted request and
    requires signed tool evidence. An open-call digest cannot replace a different
    configured digest. Leaving both unset preserves workflows without tool calls.
    """

    def __init__(
        self, session: "tn.Session", *, expected_source: "tn.GovernedObject",
        expected_writer: str, use: "tn.UseContext", destination: str,
        catalog: "tn.DatasetCatalog", policy_dag: "tn.PolicyDag",
        decide: Callable[["tn.AdmissionContext"], bool],
        resolve_ancestor: Callable[[str], "tn.governed.GovernanceView"] | None = None,
        release_use: "tn.UseContext | None" = None, carried_policy: bool = False,
        expected_source_view: "tn.governed.GovernanceView | None" = None,
        source_edition_id: str | None = None,
        expected_object_type: str = "report.generated",
        expected_tool_object_type: str = "compliance.creation.logged",
        expected_tool_name: str | None = None,
        expected_tool_sections: Sequence[str] | None = None,
        tool_expectations: Sequence[ToolEvidenceExpectation] = (),
        required_tools: Sequence[str] = (),
        expected_request_digest: str | None = None,
        lineage_max_objects: int = 1024,
        lineage_max_depth: int = 64,
    ) -> None:
        import tn
        if not isinstance(expected_source, tn.GovernedObject) or not isinstance(use, tn.UseContext):
            raise TypeError("recipient requires its exact native source and UseContext")
        if release_use is not None and not isinstance(release_use, tn.UseContext):
            raise TypeError("release use must be a native UseContext")
        if (type(lineage_max_objects) is not int or not 1 <= lineage_max_objects <= 65536
                or type(lineage_max_depth) is not int or not 1 <= lineage_max_depth <= 256):
            raise ValueError("lineage limits require 1..65536 objects and 1..256 depth")
        self.lineage_verifier = tn.LineageVerifier(max_objects=lineage_max_objects,
                                                  max_depth=lineage_max_depth)
        self.session = session
        self.expected_source = expected_source
        self.expected_writer = expected_writer
        self.use = use
        self.destination = destination
        self.catalog = catalog
        self.policy_dag = policy_dag
        self._configure_source(carried_policy, expected_source_view, source_edition_id, resolve_ancestor)
        self.decide = decide
        self.release_use = release_use
        self.expected_object_type = expected_object_type
        self._configure_tools(
            expected_tool_object_type, expected_tool_name, expected_tool_sections,
            tool_expectations, required_tools,
        )
        self.expected_request_digest = self._request_digest(expected_request_digest)

    def _configure_source(self, carried_policy, expected_source_view, source_edition_id, resolve_ancestor):
        if carried_policy:
            from tn.governed import GovernanceView
            if not isinstance(expected_source_view, GovernanceView) or expected_source_view.object.id != self.expected_source.id:
                raise ValueError("carried-policy recipient requires the verified view of its exact model input")
        elif not callable(resolve_ancestor):
            raise ValueError("A catalog-bound report requires an ancestor resolver")
        self.source_binding = None
        if source_edition_id is not None:
            if not carried_policy or expected_source_view is None:
                raise ValueError("a source edition requires a current policy carrier")
            edition = self.catalog.get(source_edition_id)
            if edition is None:
                raise ValueError("source edition was not admitted by this recipient")
            selection = self.catalog.select(edition.dataset, edition.edition, source_edition_id, self.use)
            selection.verify_source(expected_source_view, self.use, edition.source_groups)
            self.source_binding = selection.binding
        self.expected_source_view = expected_source_view
        self.carried_policy = carried_policy
        self.resolve_ancestor = resolve_ancestor

    def _configure_tools(
        self, expected_tool_object_type, expected_tool_name, expected_tool_sections,
        tool_expectations, required_tools,
    ):
        self.expected_tool_object_type = expected_tool_object_type
        self.expected_tool_name = expected_tool_name
        self.expected_tool_sections = (
            None if expected_tool_sections is None else tuple(expected_tool_sections)
        )
        expectations = {}
        for expectation in tool_expectations:
            if not isinstance(expectation, ToolEvidenceExpectation):
                raise TypeError("tool expectations must be ToolEvidenceExpectation records")
            if expectation.name in expectations:
                raise ValueError("tool expectations must have unique names")
            expectations[expectation.name] = expectation
        if expected_tool_name is not None or expected_tool_sections is not None:
            if self.expected_tool_sections is None:
                raise TypeError("a named tool requires its expected sections")
            single_tool = ToolEvidenceExpectation(
                expected_tool_name, self.expected_tool_sections, expected_tool_object_type,
            )
            configured = expectations.get(single_tool.name)
            if configured is not None and configured != single_tool:
                raise ValueError("tool expectation differs from the single-tool configuration")
            expectations[single_tool.name] = single_tool
        if isinstance(required_tools, str):
            raise TypeError("required tools must be a sequence of configured names")
        required = tuple(required_tools)
        if any(not isinstance(name, str) or name not in expectations for name in required):
            raise ValueError("every required tool must have a configured evidence expectation")
        if len(set(required)) != len(required):
            raise ValueError("required tools must have unique names")
        if required and self.release_use is None:
            raise ValueError("required tool evidence needs the expected release use")
        self.tool_expectations = MappingProxyType(expectations)
        self.required_tools = frozenset(required)

    @staticmethod
    def _request_digest(value):
        if value is not None and (not isinstance(value, str)
                                  or not re.fullmatch(r"sha256:[0-9a-f]{64}", value)):
            raise ValueError("expected request digest must be a canonical sha256 identity")
        return value

    @staticmethod
    def _has_exact_sources(sources, expected_objects) -> bool:
        return len(sources) == len(expected_objects) and all(
            sum(reference.references(object) for reference in sources) == 1
            for object in expected_objects
        )

    @staticmethod
    def _matches_references(actual, expected):
        return len(actual) == len(expected) and all(
            any(ref.references_with_policy(view.object, view.governance)
                and set(ref.groups).issubset(view.object.group_names) for ref in actual)
            for view in expected
        )

    @staticmethod
    def _has_same_contracts(actual, expected, source_binding=None) -> bool:
        actual_contracts = actual.governance.policies
        expected_contracts = expected.governance.policies
        return (
            actual.governance.matches_contract(expected.governance)
            and len(actual_contracts) == len(expected_contracts)
            and all(
                sum(contract.matches_contract(source) for source in expected_contracts) == 1
                for contract in actual_contracts
            )
            and all(
                sum(contract.matches_contract(source) for contract in actual_contracts) == 1
                for source in expected_contracts
            )
            and actual.governance.dataset_bindings
            == ([source_binding] if source_binding is not None else expected.governance.dataset_bindings)
        )

    def _has_expected_release_context(self, view) -> bool:
        context = view.governance.get("release_context")
        return (
            isinstance(context, dict)
            and context.get("destination") == self.destination
            and (
                self.release_use is None
                or all(
                    context.get(key) == getattr(self.release_use, key)
                    for key in ["application", "purpose", "operation"]
                )
            )
        )

    def _accept(self, admission, object) -> bool:
        return (
            admission.writer == self.expected_writer
            and admission.object.id == object.id
            and admission.use_context == self.use
            and self.catalog.accepts(admission, self.policy_dag)
            and self.decide(admission)
        )

    def _validate_tool_payload(self, release, tool, payload):
        required = {
            "run_id", "request_digest", "tool_name", "model_tool_call_id",
            "source_object_id", "source_writer", "source_type",
            "selected_sections", "action",
        }
        if not isinstance(payload, Mapping) or set(payload) != required:
            raise ValueError("native tool payload does not have the exact configured shape")
        strings = required - {"selected_sections"}
        if any(not isinstance(payload[name], str) or not payload[name] for name in strings):
            raise ValueError("native tool payload requires nonempty string fields")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["request_digest"]):
            raise ValueError("native tool payload request digest is not canonical")
        if any(ord(character) < 32 or ord(character) == 127
               for character in payload["model_tool_call_id"]):
            raise ValueError("native tool payload call identity contains controls")
        expectation = self.tool_expectations.get(payload["tool_name"])
        if expectation is None:
            raise PermissionError("native tool is not configured for recipient admission")
        if tool.object_type != expectation.object_type:
            raise ValueError("native tool publication type differs from its configured tool")
        expected_action = self.release_use.operation if self.release_use is not None else None
        expected = {
            "run_id": release.run_id,
            "tool_name": expectation.name,
            "source_object_id": self.expected_source.id,
            "source_writer": self.expected_source.writer,
            "source_type": self.expected_source.object_type,
            "selected_sections": list(expectation.selected_sections),
            "action": expected_action,
        }
        if expected_action is None or any(payload[name] != value for name, value in expected.items()):
            raise ValueError("native tool payload differs from the configured request")
        return expectation.name, payload["model_tool_call_id"], payload["request_digest"]

    def open(
        self, release: NativeModelRelease, *, expected_request_digest: str | None = None,
    ) -> "tn.DataObject":
        """Check the response, signed source links and tool evidence before admission."""
        expected_digest = self._request_digest(expected_request_digest)
        if (expected_digest is not None and self.expected_request_digest is not None
                and expected_digest != self.expected_request_digest):
            raise ValueError("open request digest differs from the configured request digest")
        expected_digest = expected_digest or self.expected_request_digest
        if not isinstance(release, NativeModelRelease):
            raise TypeError("native recipient requires a version 2 release")
        output, view, tool_objects = self._verified_report(release, expected_digest)
        source_view = (self.expected_source_view if self.carried_policy
                       else self.resolve_ancestor(self.expected_source.id))
        if source_view.object.id != self.expected_source.id:
            raise PermissionError("ancestor resolver substituted the expected model input")
        tools = self._verified_tools(tool_objects, source_view)
        self._verify_lineage(view, source_view, tools)
        self._check_completions(release, tool_objects, expected_digest)
        return self._receive(output)

    def _verified_report(self, release, expected_digest):
        import tn
        output = release.output_object
        if not isinstance(output, tn.GovernedObject):
            raise TypeError("native release requires a verified GovernedObject")
        if (release.source_object_id != self.expected_source.id
                or release.output_object_id != output.id):
            raise ValueError("native release does not match the expected input/output identities")
        if output.writer != self.expected_writer:
            raise PermissionError("native report writer is not the configured model publisher")
        if output.object_type != self.expected_object_type:
            raise ValueError("native report does not match the configured report object type")
        if set(output.group_names) != {"default", "tn.agents"}:
            raise ValueError("native report must contain only the configured default report group")
        view = self.session.governance(output)
        if not self._has_expected_release_context(view):
            raise PermissionError("signed report use differs from the expected model operation")
        tool_objects = release.tool_objects
        if (
            not isinstance(tool_objects, tuple)
            or any(not isinstance(tool, tn.GovernedObject) for tool in tool_objects)
            or len({tool.id for tool in tool_objects}) != len(tool_objects)
        ):
            raise TypeError("native release tools must be unique verified GovernedObjects")
        if self.required_tools and not tool_objects:
            raise PermissionError("native report lacks required tool completion evidence")
        if expected_digest is not None and not tool_objects:
            raise PermissionError("native report lacks signed request binding evidence")
        expected_parents = (self.expected_source, *tool_objects)
        sources = view.governance.sources
        if not self._has_exact_sources(sources, expected_parents):
            raise PermissionError(
                "native report does not reference the exact input and tool publications"
            )
        return output, view, tool_objects

    def _check_destinations(self, result, parents):
        destinations = result.governance.allowed_destinations()
        if destinations is not None and self.destination not in destinations:
            raise PermissionError("recipient is outside the signed destination list")
        for parent in parents:
            limit = parent.governance.allowed_destinations()
            if limit is not None and (destinations is None or not destinations.issubset(limit)):
                raise PermissionError("publication broadens its input's destination list")

    def _verified_tools(self, tool_objects, source_view):
        tool_views = {}
        for tool in tool_objects:
            if tool.writer != self.expected_writer:
                raise PermissionError("native tool writer is not the configured model publisher")
            if not any(tool.object_type == expected.object_type
                       for expected in self.tool_expectations.values()):
                raise ValueError("native tool publication has an unconfigured object type")
            if set(tool.group_names) != {"default", "tn.agents"}:
                raise ValueError("native tool publication must contain only default and tn.agents")
            tool_view = self.session.governance(tool)
            self._check_destinations(tool_view, (source_view,))
            if not self._has_expected_release_context(tool_view):
                raise PermissionError("signed tool use differs from the expected model operation")
            if not self._has_exact_sources(
                tool_view.governance.sources, (self.expected_source,)
            ):
                raise PermissionError("native tool does not reference the exact model input")
            if self.carried_policy and not self._matches_references(tool_view.governance.sources, (source_view,)):
                raise PermissionError("native tool input does not match its signed source policy")
            if not self._has_same_contracts(tool_view, source_view, self.source_binding):
                raise PermissionError("native tool did not preserve source contracts and bindings")
            if not self.carried_policy:
                self.lineage_verifier.verify(
                    tool_view, self.catalog, self.policy_dag, self.resolve_ancestor,
                )
            tool_views[tool.id] = tool_view
        return tool_views

    def _verify_lineage(self, view, source_view, tool_views):
        self._check_destinations(view, (source_view, *tool_views.values()))
        sources = view.governance.sources
        if self.carried_policy:
            if not self._matches_references(sources, (source_view, *tool_views.values())):
                raise PermissionError("native report inputs do not match their signed source policies")
            # The catalog validates the complete content of each signed revision on
            # admission. The report must still carry every revision and edition of
            # the exact input whose authorized use it records.
            required = {policy.revision_id for policy in source_view.governance.policies}
            actual = {policy.revision_id for policy in view.governance.policies}
            if not required.issubset(actual) or any(
                binding not in view.governance.dataset_bindings
                for binding in ([self.source_binding] if self.source_binding is not None else source_view.governance.dataset_bindings)
            ):
                raise PermissionError("native report did not preserve source contracts and bindings")
        else:
            def resolve(identity):
                if identity in tool_views:
                    return tool_views[identity]
                return self.resolve_ancestor(identity)

            self.lineage_verifier.verify(view, self.catalog, self.policy_dag, resolve)

    def _check_completions(self, release, tool_objects, expected_digest):
        completed, call_ids, request_digests = set(), set(), set()
        for tool in tool_objects:
            admitted = self._receive(tool)
            name, call_id, request_digest = self._validate_tool_payload(
                release, tool, admitted.data,
            )
            if expected_digest is not None and request_digest != expected_digest:
                raise ValueError("native tool request digest differs from the trusted submitted request")
            if call_id in call_ids:
                raise ValueError("native tool completions reuse a model call identity")
            call_ids.add(call_id)
            request_digests.add(request_digest)
            if len(request_digests) != 1:
                raise ValueError("native tool completions have different request digests")
            completed.add(name)
        if not self.required_tools.issubset(completed):
            raise PermissionError("native report lacks required tool completion evidence")

    def _receive(self, publication: "tn.GovernedObject") -> "tn.DataObject":
        return self.session.receive(
            publication,
            use=self.use,
            groups=["default"],
            decide=lambda admission: self._accept(admission, publication),
        )


def _model_url(base_url: str) -> str:
    url = urlsplit(base_url)
    if (not url.hostname or url.username is not None or url.query or url.fragment
            or url.scheme not in {"http", "https"} or "\\" in base_url):
        raise ValueError("Expected the configured model server URL")
    if url.scheme == "http" and url.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Use HTTPS for a remote TN-Llama server")
    return base_url.rstrip("/")


class GovernedLlamaClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        transcript: HttpTranscript,
        *,
        timeout: float = 600.0,
        max_response_bytes: int = 512 * 1024 * 1024,
    ) -> None:
        self.base_url = _model_url(base_url)
        if type(timeout) not in (float, int) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Expected a positive finite timeout")
        if type(max_response_bytes) is not int or max_response_bytes < 1:
            raise ValueError("Expected a positive response size limit")
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.api_key = api_key
        self.transcript = transcript

    def submit_model(
        self, object: "tn.GovernedObject", prompt: str, use: "tn.UseContext", *, destination: str,
    ) -> NativeModelRelease:
        """Send a signed input. Pass the encrypted release to NativeOutputReader.open."""
        return self.submit_request(build_model_request(object, prompt, use, destination=destination))

    def submit_request(self, body: bytes) -> NativeModelRelease:
        value = json.loads(body, object_pairs_hook=_without_duplicate_keys)
        protocol = value.get("protocol") if isinstance(value, dict) else None
        if protocol != "tn.llama.request.v2":
            raise ValueError("request has an unsupported explicit protocol")
        import tn
        expected_source = tn.GovernedObject.parse(value["tn_object"]).id
        request = urllib.request.Request(
            self.base_url + "/v1/tn/chat/completions",
            data=body,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        self.transcript.log_request("llama", request, body)
        response_body = self._exchange(request)
        self.transcript.log_state(
            "encrypted_release_received", response_bytes=len(response_body)
        )
        release = NativeModelRelease.from_http_json(response_body)
        if release.source_object_id != expected_source:
            raise ValueError("native report response names a different model input")
        self.transcript.log_state(
            "native_release_parsed", source_object_id=release.source_object_id,
            output_object_id=release.output_object_id,
        )
        return release

    def _exchange(self, request: urllib.request.Request) -> bytes:
        started = time.perf_counter()
        try:
            with _OPENER.open(request, timeout=self.timeout) as response:
                body = self._read_response(request, response)
                _HTTP_CLOCK[0] += time.perf_counter() - started
                return body
        except urllib.error.HTTPError as error:
            with error:
                body = self._read_response(request, error)
            raise GovernedRequestDenied(error.code, _denial_code(body), body) from error

    def _read_response(self, request, response) -> bytes:
        body = response.read(self.max_response_bytes + 1)
        if len(body) > self.max_response_bytes:
            raise ValueError("TN-Llama response exceeds the configured limit")
        self.transcript.log_response("llama", request.full_url, response, body, method=request.get_method())
        return body


def _denial_code(body: bytes) -> str:
    try:
        value = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return "http_error"
    error = value.get("error") if isinstance(value, dict) else None
    if isinstance(error, dict) and isinstance(error.get("code"), str):
        return error["code"]
    return "http_error"

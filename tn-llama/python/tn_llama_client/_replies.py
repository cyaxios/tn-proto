"""Keep the admitted report on its own parsed reply, outside the JSON fields."""

import openai
from openai.types import Completion
from openai.types.chat import ChatCompletion
from openai.types.responses import Response

import tn


class _Report:
    __slots__ = ()

    @property
    def tn(self) -> "tn.DataObject":
        """The signed report admitted for this request."""
        report = getattr(self, "_report", None)
        if report is None:
            raise ValueError("Use the original reply to access its TN report.")
        self._check_report(report)
        return report

    def _check_report(self, report):
        if not isinstance(report, tn.DataObject) or report.has_unreleased_changes:
            raise ValueError("The response has no matching TN report.")
        if self.id != report.snapshot.id or self.tn_output_object_id != self.id:
            raise ValueError("The response has no matching TN report.")
        if not any(ref.object_id == self.tn_source_object_id for ref in report.governance.sources):
            raise ValueError("The response source differs from the TN report.")
        if self._answer() != report.get("report_html"):
            raise ValueError("The response text differs from the TN report.")


class _Chat(_Report, ChatCompletion):
    __slots__ = ("_report",)

    def _answer(self):
        return self.choices[0].message.content


class _Text(_Report, Completion):
    __slots__ = ("_report",)

    def _answer(self):
        return self.choices[0].text


class _Response(_Report, Response):
    __slots__ = ("_report",)

    def _answer(self):
        return self.output_text


_REPLIES = {ChatCompletion: _Chat, Completion: _Text, Response: _Response}


class _Replies:
    def _build_request(self, options, **kwargs):
        # SDK structured parsers rebuild the response and discard its verified report.
        if options.url in ("/chat/completions", "/responses") and callable(options.post_parser):
            raise ValueError("Use create() for TN-Llama text requests.")
        return super()._build_request(options, **kwargs)

    def _process_response_data(self, *, data, cast_to, response):
        """The SDK parses sync and async replies here, including deferred parsing."""
        model = _REPLIES.get(cast_to)
        result = super()._process_response_data(data=data, cast_to=model or cast_to, response=response)
        if model is None:
            return result
        report = response.extensions.get("tn")
        if not isinstance(result, model):
            raise ValueError("Expected a TN-Llama response.")
        result._check_report(report)
        # A slot keeps the report out of the SDK's extra fields, JSON and repr.
        object.__setattr__(result, "_report", report)
        return result


class Client(_Replies, openai.OpenAI):
    pass


class AsyncClient(_Replies, openai.AsyncOpenAI):
    pass

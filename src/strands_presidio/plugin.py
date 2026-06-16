"""Presidio PII-redaction plugin for Strands Agents.

``PresidioPlugin`` is a "Transform"-style redaction component: it hooks into the
agent lifecycle and mutates event content **in place** so that detected PII is
anonymized before it reaches the model, downstream tools, the conversation
history, or logs.

It scans three configurable surfaces (see
:class:`~strands_presidio.config.RedactionEvent`):

* ``TOOL_INPUT``  - tool-call arguments, before the tool runs
  (``BeforeToolCallEvent``).
* ``TOOL_OUTPUT`` - tool results, after the tool runs (``AfterToolCallEvent``).
* ``MESSAGE``     - every message added to history (``MessageAddedEvent``),
  covering user input, model output, and tool results as a catch-all.

The actual PII detection/anonymization is delegated to
:class:`~strands_presidio.redactor.PresidioRedactor`, which imports Microsoft
Presidio lazily. Constructing the plugin therefore does **not** require the
optional ``presidio`` extra; it is only needed at redaction time.

Example:
    ```python
    from strands import Agent
    from strands_presidio import PresidioPlugin, PresidioRedactionConfig

    plugin = PresidioPlugin(
        PresidioRedactionConfig(entities=("EMAIL_ADDRESS", "PHONE_NUMBER"))
    )
    agent = Agent(plugins=[plugin])
    ```
"""

from __future__ import annotations

import logging
from typing import Any

from strands.hooks import AfterToolCallEvent, BeforeToolCallEvent, MessageAddedEvent
from strands.plugins import Plugin, hook
from strands.types.citations import CitationsContentBlock
from strands.types.content import ContentBlock
from strands.types.media import DocumentContent
from strands.types.tools import ToolResult

from strands_presidio.config import PresidioRedactionConfig, RedactionEvent
from strands_presidio.redactor import PresidioRedactor

logger = logging.getLogger(__name__)


class PresidioPlugin(Plugin):
    """Redact PII from tool I/O and messages using Microsoft Presidio.

    Args:
        config: Redaction configuration. Defaults to a
            :class:`~strands_presidio.config.PresidioRedactionConfig` that scans
            tool inputs, tool outputs, and messages and replaces detected PII.
        redactor: A pre-built :class:`~strands_presidio.redactor.PresidioRedactor`.
            Mainly for testing or advanced customization; when omitted, one is
            created from ``config``.
    """

    name = "presidio-plugin"

    def __init__(
        self,
        config: PresidioRedactionConfig | None = None,
        *,
        redactor: PresidioRedactor | None = None,
    ) -> None:
        """Initialize the plugin without importing Presidio eagerly."""
        self.config = config or PresidioRedactionConfig()
        self._redactor = redactor or PresidioRedactor(self.config)
        super().__init__()

    @property
    def redactor(self) -> PresidioRedactor:
        """The underlying :class:`PresidioRedactor` used for detection."""
        return self._redactor

    # -- internal helpers ---------------------------------------------------

    def _redact_text(self, text: str) -> str:
        """Redact a single string, swallowing nothing (errors propagate)."""
        return self._redactor.redact(text)

    def _redact_value(self, value: Any) -> Any:
        """Recursively redact free-form data (tool inputs, JSON results).

        This is only ever called with free-form user/tool data — namely
        ``toolUse.input`` and ``toolResult.content[].json`` — never with
        structural identifiers (those live outside the values passed here, e.g.
        ``toolUse.toolUseId``/``toolUse.name`` are siblings of ``input``, not
        inside it). Every string leaf is therefore redacted, including ones
        under common PII-bearing keys such as ``name``. Dict keys themselves are
        left as-is; only their string *values* are scanned. Non-text scalars
        (numbers, bools, ``None``) and binary values (``bytes``) are returned
        unchanged.

        Args:
            value: Arbitrary JSON-like value to redact.

        Returns:
            The value with string leaves redacted.
        """
        if isinstance(value, str):
            return self._redact_text(value)
        if isinstance(value, dict):
            return {key: self._redact_value(val) for key, val in value.items()}
        if isinstance(value, list):
            return [self._redact_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._redact_value(item) for item in value)
        return value

    def _redact_content_block(self, block: ContentBlock) -> None:
        """Redact a single message ``ContentBlock`` in place.

        Touches every textual surface of a content block: top-level ``text``,
        nested ``toolUse.input``, ``toolResult`` content, ``reasoningContent``
        text, ``guardContent`` text, ``citationsContent`` (generated content,
        cited source content, and titles), and ``document`` text fields. Binary
        media (image/video/document bytes) and structural ids are left
        untouched.

        Args:
            block: The content block to mutate.
        """
        if not isinstance(block, dict):
            return

        if isinstance(block.get("text"), str):
            block["text"] = self._redact_text(block["text"])

        tool_use = block.get("toolUse")
        if isinstance(tool_use, dict) and "input" in tool_use:
            tool_use["input"] = self._redact_value(tool_use["input"])

        tool_result = block.get("toolResult")
        if isinstance(tool_result, dict):
            self._redact_tool_result(tool_result)

        reasoning = block.get("reasoningContent")
        if isinstance(reasoning, dict):
            reasoning_text = reasoning.get("reasoningText")
            if isinstance(reasoning_text, dict) and isinstance(reasoning_text.get("text"), str):
                reasoning_text["text"] = self._redact_text(reasoning_text["text"])

        guard = block.get("guardContent")
        if isinstance(guard, dict):
            guard_text = guard.get("text")
            if isinstance(guard_text, dict) and isinstance(guard_text.get("text"), str):
                guard_text["text"] = self._redact_text(guard_text["text"])

        citations = block.get("citationsContent")
        if isinstance(citations, dict):
            self._redact_citations_content(citations)

        document = block.get("document")
        if isinstance(document, dict):
            self._redact_document(document)

    def _redact_text_items(self, items: Any) -> None:
        """Redact the ``text`` field of each dict in a list, in place.

        Args:
            items: A list expected to hold dicts with optional ``text`` keys.
                Non-list / non-dict entries are ignored.
        """
        if not isinstance(items, list):
            return
        for item in items:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                item["text"] = self._redact_text(item["text"])

    def _redact_citations_content(self, citations: CitationsContentBlock) -> None:
        """Redact a ``CitationsContentBlock`` in place.

        Covers model-generated ``content[].text``, and each citation's
        ``sourceContent[].text`` and ``title`` — all of which can carry verbatim
        source-document PII.

        Args:
            citations: The citations content block to mutate.
        """
        self._redact_text_items(citations.get("content"))
        citation_list = citations.get("citations")
        if not isinstance(citation_list, list):
            return
        for citation in citation_list:
            if not isinstance(citation, dict):
                continue
            self._redact_text_items(citation.get("sourceContent"))
            if isinstance(citation.get("title"), str):
                citation["title"] = self._redact_text(citation["title"])

    def _redact_document(self, document: DocumentContent) -> None:
        """Redact the free-text fields of a ``DocumentContent`` in place.

        Redacts ``name`` and ``context`` (binary ``source.bytes`` is left
        untouched).

        Args:
            document: The document content to mutate.
        """
        if isinstance(document.get("name"), str):
            document["name"] = self._redact_text(document["name"])
        context = document.get("context")
        if isinstance(context, str):
            document["context"] = self._redact_text(context)

    def _redact_tool_result(self, result: ToolResult) -> None:
        """Redact a ``ToolResult``'s content list in place.

        Redacts ``text``, ``json``, and ``document`` text entries within each
        ``ToolResultContent``; preserves ``toolUseId`` and ``status`` (which are
        siblings of ``content``, not inside it) and binary image bytes.

        Args:
            result: The tool result to mutate.
        """
        content = result.get("content")
        if not isinstance(content, list):
            return
        for item in content:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("text"), str):
                item["text"] = self._redact_text(item["text"])
            if "json" in item:
                item["json"] = self._redact_value(item["json"])
            document = item.get("document")
            if isinstance(document, dict):
                self._redact_document(document)

    # -- hooks --------------------------------------------------------------

    @hook  # type: ignore[call-overload]
    def on_before_tool_call(self, event: BeforeToolCallEvent) -> None:
        """Redact tool-call inputs before the tool executes.

        Mutates ``event.tool_use['input']`` in place when ``TOOL_INPUT`` scanning
        is enabled. No-op otherwise.

        Args:
            event: The before-tool-call event.
        """
        if not self.config.scans(RedactionEvent.TOOL_INPUT):
            return
        tool_use = event.tool_use
        if isinstance(tool_use, dict) and "input" in tool_use:
            tool_use["input"] = self._redact_value(tool_use["input"])

    @hook  # type: ignore[call-overload]
    def on_after_tool_call(self, event: AfterToolCallEvent) -> None:
        """Redact tool results after the tool executes.

        Mutates ``event.result`` in place when ``TOOL_OUTPUT`` scanning is
        enabled. No-op otherwise.

        Args:
            event: The after-tool-call event.
        """
        if not self.config.scans(RedactionEvent.TOOL_OUTPUT):
            return
        result = event.result
        if isinstance(result, dict):
            self._redact_tool_result(result)

    @hook  # type: ignore[call-overload]
    def on_message_added(self, event: MessageAddedEvent) -> None:
        """Redact every content block of a message added to history.

        Mutates ``event.message['content']`` in place when ``MESSAGE`` scanning
        is enabled. No-op otherwise.

        Args:
            event: The message-added event.
        """
        if not self.config.scans(RedactionEvent.MESSAGE):
            return
        message = event.message
        if not isinstance(message, dict):
            return
        content = message.get("content")
        if isinstance(content, list):
            for block in content:
                self._redact_content_block(block)


__all__ = ["PresidioPlugin"]

"""Unit tests for the Presidio PII-redaction plugin.

These tests never import Microsoft Presidio or spaCy. The detection engine is
replaced with a deterministic fake redactor (or, for the lazy-import tests,
monkeypatched ``sys.modules``), so the suite runs without the optional
``presidio`` extra installed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import pytest

from strands_presidio import (
    PresidioPlugin,
    PresidioRedactionConfig,
    PresidioRedactor,
    RedactionEvent,
)

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


class FakeRedactor:
    """Deterministic stand-in for :class:`PresidioRedactor`.

    Replaces any email-looking substring with ``<EMAIL>`` and records every
    string it was asked to redact, so tests can assert on which surfaces were
    scanned.
    """

    def __init__(self) -> None:
        self.seen: list[str] = []

    def redact(self, text: str) -> str:
        self.seen.append(text)
        return EMAIL_RE.sub("<EMAIL>", text)


# --- lightweight fake hook events -----------------------------------------
# The real SDK events guard attribute writes and require a full Agent. The
# plugin only reads ``.tool_use`` / ``.result`` / ``.message`` and mutates the
# dicts they hold in place, so simple mutable containers are faithful here.


@dataclass
class FakeBeforeToolCallEvent:
    tool_use: dict[str, Any]


@dataclass
class FakeAfterToolCallEvent:
    result: dict[str, Any]


@dataclass
class FakeMessageAddedEvent:
    message: dict[str, Any]


@pytest.fixture
def fake_redactor() -> FakeRedactor:
    return FakeRedactor()


@pytest.fixture
def plugin(fake_redactor: FakeRedactor) -> PresidioPlugin:
    return PresidioPlugin(redactor=fake_redactor)  # type: ignore[arg-type]


# --- construction / API ----------------------------------------------------


def test_plugin_init_default_config() -> None:
    """Plugin constructs with a default config and exposes a redactor."""
    plugin = PresidioPlugin()
    assert plugin.name == "presidio-plugin"
    assert isinstance(plugin.config, PresidioRedactionConfig)
    assert isinstance(plugin.redactor, PresidioRedactor)


def test_plugin_discovers_hooks_and_no_tools() -> None:
    """All three lifecycle hooks are auto-discovered; the plugin adds no tools."""
    plugin = PresidioPlugin()
    assert len(plugin.hooks) == 3
    assert plugin.tools == []


def test_default_config_scans_all_events() -> None:
    cfg = PresidioRedactionConfig()
    assert cfg.scans(RedactionEvent.TOOL_INPUT)
    assert cfg.scans(RedactionEvent.TOOL_OUTPUT)
    assert cfg.scans(RedactionEvent.MESSAGE)


# --- tool input redaction --------------------------------------------------


def test_before_tool_call_redacts_input(plugin: PresidioPlugin) -> None:
    event = FakeBeforeToolCallEvent(
        tool_use={
            "toolUseId": "abc",
            "name": "send_email",
            "input": {"to": "alice@example.com", "body": "ping bob@corp.io"},
        }
    )
    plugin.on_before_tool_call(event)  # type: ignore[arg-type]
    assert event.tool_use["input"]["to"] == "<EMAIL>"
    assert event.tool_use["input"]["body"] == "ping <EMAIL>"
    # Structural identifiers untouched.
    assert event.tool_use["toolUseId"] == "abc"
    assert event.tool_use["name"] == "send_email"


def test_before_tool_call_redacts_nested_collections(plugin: PresidioPlugin) -> None:
    event = FakeBeforeToolCallEvent(
        tool_use={
            "toolUseId": "x",
            "name": "t",
            "input": {"users": [{"email": "a@b.com"}, {"email": "c@d.com"}]},
        }
    )
    plugin.on_before_tool_call(event)  # type: ignore[arg-type]
    emails = [u["email"] for u in event.tool_use["input"]["users"]]
    assert emails == ["<EMAIL>", "<EMAIL>"]


def test_before_tool_call_disabled_is_noop(fake_redactor: FakeRedactor) -> None:
    plugin = PresidioPlugin(
        PresidioRedactionConfig(events=frozenset({RedactionEvent.MESSAGE})),
        redactor=fake_redactor,  # type: ignore[arg-type]
    )
    event = FakeBeforeToolCallEvent(tool_use={"toolUseId": "x", "name": "t", "input": {"to": "a@b.com"}})
    plugin.on_before_tool_call(event)  # type: ignore[arg-type]
    assert event.tool_use["input"]["to"] == "a@b.com"
    assert fake_redactor.seen == []


# --- tool output redaction -------------------------------------------------


def test_after_tool_call_redacts_text_and_json(plugin: PresidioPlugin) -> None:
    event = FakeAfterToolCallEvent(
        result={
            "toolUseId": "abc",
            "status": "success",
            "content": [
                {"text": "contact me at dave@example.com"},
                {"json": {"owner": "eve@corp.io", "count": 3}},
            ],
        }
    )
    plugin.on_after_tool_call(event)  # type: ignore[arg-type]
    assert event.result["content"][0]["text"] == "contact me at <EMAIL>"
    assert event.result["content"][1]["json"]["owner"] == "<EMAIL>"
    assert event.result["content"][1]["json"]["count"] == 3
    assert event.result["toolUseId"] == "abc"
    assert event.result["status"] == "success"


def test_after_tool_call_disabled_is_noop(fake_redactor: FakeRedactor) -> None:
    plugin = PresidioPlugin(
        PresidioRedactionConfig(events=frozenset({RedactionEvent.TOOL_INPUT})),
        redactor=fake_redactor,  # type: ignore[arg-type]
    )
    event = FakeAfterToolCallEvent(result={"toolUseId": "x", "status": "success", "content": [{"text": "a@b.com"}]})
    plugin.on_after_tool_call(event)  # type: ignore[arg-type]
    assert event.result["content"][0]["text"] == "a@b.com"
    assert fake_redactor.seen == []


# --- message redaction -----------------------------------------------------


def test_message_added_redacts_text_block(plugin: PresidioPlugin) -> None:
    event = FakeMessageAddedEvent(message={"role": "user", "content": [{"text": "I am at me@home.com"}]})
    plugin.on_message_added(event)  # type: ignore[arg-type]
    assert event.message["content"][0]["text"] == "I am at <EMAIL>"
    assert event.message["role"] == "user"


def test_message_added_redacts_tooluse_input(plugin: PresidioPlugin) -> None:
    event = FakeMessageAddedEvent(
        message={
            "role": "assistant",
            "content": [
                {
                    "toolUse": {
                        "toolUseId": "1",
                        "name": "lookup",
                        "input": {"q": "find x@y.com"},
                    }
                }
            ],
        }
    )
    plugin.on_message_added(event)  # type: ignore[arg-type]
    tu = event.message["content"][0]["toolUse"]
    assert tu["input"]["q"] == "find <EMAIL>"
    assert tu["toolUseId"] == "1"
    assert tu["name"] == "lookup"


def test_message_added_redacts_toolresult_block(plugin: PresidioPlugin) -> None:
    event = FakeMessageAddedEvent(
        message={
            "role": "user",
            "content": [
                {
                    "toolResult": {
                        "toolUseId": "1",
                        "status": "success",
                        "content": [{"text": "ssn owner a@b.com"}],
                    }
                }
            ],
        }
    )
    plugin.on_message_added(event)  # type: ignore[arg-type]
    tr = event.message["content"][0]["toolResult"]
    assert tr["content"][0]["text"] == "ssn owner <EMAIL>"
    assert tr["status"] == "success"


def test_message_added_redacts_reasoning_text(plugin: PresidioPlugin) -> None:
    event = FakeMessageAddedEvent(
        message={
            "role": "assistant",
            "content": [{"reasoningContent": {"reasoningText": {"text": "user is z@z.com"}}}],
        }
    )
    plugin.on_message_added(event)  # type: ignore[arg-type]
    text = event.message["content"][0]["reasoningContent"]["reasoningText"]["text"]
    assert text == "user is <EMAIL>"


def test_message_added_preserves_binary_media(plugin: PresidioPlugin) -> None:
    """Image/document bytes must not be touched."""
    raw = {"image": {"format": "png", "source": {"bytes": b"\x89PNG\r\n"}}}
    event = FakeMessageAddedEvent(message={"role": "user", "content": [raw]})
    plugin.on_message_added(event)  # type: ignore[arg-type]
    assert event.message["content"][0]["image"]["source"]["bytes"] == b"\x89PNG\r\n"


def test_message_added_redacts_guard_content(plugin: PresidioPlugin) -> None:
    event = FakeMessageAddedEvent(
        message={
            "role": "user",
            "content": [{"guardContent": {"text": {"qualifiers": ["query"], "text": "reach a@b.com"}}}],
        }
    )
    plugin.on_message_added(event)  # type: ignore[arg-type]
    assert event.message["content"][0]["guardContent"]["text"]["text"] == "reach <EMAIL>"


def test_message_added_redacts_citations_content(plugin: PresidioPlugin) -> None:
    event = FakeMessageAddedEvent(
        message={
            "role": "assistant",
            "content": [
                {
                    "citationsContent": {
                        "content": [{"text": "summary for a@b.com"}],
                        "citations": [
                            {
                                "title": "contact c@d.com",
                                "sourceContent": [{"text": "src e@f.com"}],
                            }
                        ],
                    }
                }
            ],
        }
    )
    plugin.on_message_added(event)  # type: ignore[arg-type]
    cc = event.message["content"][0]["citationsContent"]
    assert cc["content"][0]["text"] == "summary for <EMAIL>"
    assert cc["citations"][0]["title"] == "contact <EMAIL>"
    assert cc["citations"][0]["sourceContent"][0]["text"] == "src <EMAIL>"


def test_message_added_redacts_document_text(plugin: PresidioPlugin) -> None:
    event = FakeMessageAddedEvent(
        message={
            "role": "user",
            "content": [
                {
                    "document": {
                        "format": "txt",
                        "name": "owner g@h.com",
                        "context": "see i@j.com",
                        "source": {"bytes": b"\x00raw"},
                    }
                }
            ],
        }
    )
    plugin.on_message_added(event)  # type: ignore[arg-type]
    doc = event.message["content"][0]["document"]
    assert doc["name"] == "owner <EMAIL>"
    assert doc["context"] == "see <EMAIL>"
    # Binary payload untouched.
    assert doc["source"]["bytes"] == b"\x00raw"


def test_redacts_pii_under_common_key_names(plugin: PresidioPlugin) -> None:
    """Regression: free-form keys like 'name'/'role'/'type' must NOT be skipped.

    These are structural identifiers only at tool/result boundaries; inside
    free-form ``input``/``json`` payloads they are ordinary PII carriers.
    """
    event = FakeBeforeToolCallEvent(
        tool_use={
            "toolUseId": "t",
            "name": "register",
            "input": {
                "name": "contact n@m.com",
                "role": "owner o@p.com",
                "type": "q@r.com",
                "status": "s@t.com",
            },
        }
    )
    plugin.on_before_tool_call(event)  # type: ignore[arg-type]
    inp = event.tool_use["input"]
    assert inp["name"] == "contact <EMAIL>"
    assert inp["role"] == "owner <EMAIL>"
    assert inp["type"] == "<EMAIL>"
    assert inp["status"] == "<EMAIL>"
    # The tool_use-level structural identifiers are siblings of input and stay intact.
    assert event.tool_use["toolUseId"] == "t"
    assert event.tool_use["name"] == "register"


def test_after_tool_call_redacts_document_content(plugin: PresidioPlugin) -> None:
    event = FakeAfterToolCallEvent(
        result={
            "toolUseId": "abc",
            "status": "success",
            "content": [{"document": {"format": "md", "name": "u@v.com", "context": "w@x.com"}}],
        }
    )
    plugin.on_after_tool_call(event)  # type: ignore[arg-type]
    doc = event.result["content"][0]["document"]
    assert doc["name"] == "<EMAIL>"
    assert doc["context"] == "<EMAIL>"


def test_message_added_disabled_is_noop(fake_redactor: FakeRedactor) -> None:
    plugin = PresidioPlugin(
        PresidioRedactionConfig(events=frozenset()),
        redactor=fake_redactor,  # type: ignore[arg-type]
    )
    event = FakeMessageAddedEvent(message={"role": "user", "content": [{"text": "a@b.com"}]})
    plugin.on_message_added(event)  # type: ignore[arg-type]
    assert event.message["content"][0]["text"] == "a@b.com"
    assert fake_redactor.seen == []


# --- fully-unconfigured (empty events) no-op -------------------------------


def test_empty_events_is_total_noop(fake_redactor: FakeRedactor) -> None:
    plugin = PresidioPlugin(
        PresidioRedactionConfig(events=frozenset()),
        redactor=fake_redactor,  # type: ignore[arg-type]
    )
    plugin.on_before_tool_call(
        FakeBeforeToolCallEvent(tool_use={"toolUseId": "x", "name": "t", "input": {"e": "a@b.com"}})  # type: ignore[arg-type]
    )
    plugin.on_after_tool_call(
        FakeAfterToolCallEvent(result={"toolUseId": "x", "status": "success", "content": [{"text": "a@b.com"}]})  # type: ignore[arg-type]
    )
    plugin.on_message_added(
        FakeMessageAddedEvent(message={"role": "user", "content": [{"text": "a@b.com"}]})  # type: ignore[arg-type]
    )
    assert fake_redactor.seen == []

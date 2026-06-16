"""Unit tests for the configuration types."""

from __future__ import annotations

from strands_presidio import (
    AnonymizerOperator,
    PresidioRedactionConfig,
    RedactionEvent,
)


def test_config_is_frozen() -> None:
    cfg = PresidioRedactionConfig()
    try:
        cfg.language = "fr"  # type: ignore[misc]
    except Exception as exc:  # noqa: BLE001
        assert exc.__class__.__name__ == "FrozenInstanceError"
    else:  # pragma: no cover - defensive
        raise AssertionError("config should be immutable")


def test_default_config_values() -> None:
    cfg = PresidioRedactionConfig()
    assert cfg.language == "en"
    assert cfg.score_threshold == 0.5
    assert cfg.operator is AnonymizerOperator.REPLACE
    assert cfg.replacement is None
    assert cfg.entities is None
    assert cfg.events == frozenset({RedactionEvent.TOOL_INPUT, RedactionEvent.TOOL_OUTPUT, RedactionEvent.MESSAGE})


def test_scans_helper() -> None:
    cfg = PresidioRedactionConfig(events=frozenset({RedactionEvent.MESSAGE}))
    assert cfg.scans(RedactionEvent.MESSAGE)
    assert not cfg.scans(RedactionEvent.TOOL_INPUT)
    assert not cfg.scans(RedactionEvent.TOOL_OUTPUT)


def test_empty_events_scans_nothing() -> None:
    cfg = PresidioRedactionConfig(events=frozenset())
    assert not cfg.scans(RedactionEvent.MESSAGE)
    assert not cfg.scans(RedactionEvent.TOOL_INPUT)
    assert not cfg.scans(RedactionEvent.TOOL_OUTPUT)


def test_enum_string_values() -> None:
    assert RedactionEvent.TOOL_INPUT.value == "tool_input"
    assert AnonymizerOperator.MASK.value == "mask"

"""Unit tests for :class:`PresidioRedactor` and lazy Presidio imports.

The Presidio engines are replaced with fakes; the optional ``presidio`` extra
is never required. The lazy-import failure path is exercised by monkeypatching
:func:`strands_presidio.redactor._import_engines`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

import strands_presidio.redactor as redactor_mod
from strands_presidio import (
    AnonymizerOperator,
    PresidioRedactionConfig,
    PresidioRedactor,
)

# --- fakes mirroring the Presidio engine surface --------------------------


@dataclass
class FakeRecognizerResult:
    """Mimics ``presidio_analyzer.RecognizerResult``."""

    entity_type: str
    start: int
    end: int
    score: float


class FakeAnalyzer:
    """Fake ``AnalyzerEngine`` that flags a fixed substring as an entity."""

    def __init__(self, target: str = "secret@x.com", entity: str = "EMAIL_ADDRESS") -> None:
        self.target = target
        self.entity = entity
        self.calls: list[dict[str, Any]] = []

    def analyze(
        self,
        *,
        text: str,
        language: str,
        entities: list[str] | None,
        score_threshold: float,
    ) -> list[FakeRecognizerResult]:
        self.calls.append(
            {
                "text": text,
                "language": language,
                "entities": entities,
                "score_threshold": score_threshold,
            }
        )
        idx = text.find(self.target)
        if idx == -1:
            return []
        return [FakeRecognizerResult(self.entity, idx, idx + len(self.target), 0.99)]


@dataclass
class FakeAnonymizerResult:
    text: str


class FakeAnonymizer:
    """Fake ``AnonymizerEngine`` honouring the ``DEFAULT`` operator config."""

    def __init__(self) -> None:
        self.last_operators: dict[str, Any] | None = None

    def anonymize(
        self,
        *,
        text: str,
        analyzer_results: list[FakeRecognizerResult],
        operators: dict[str, Any],
    ) -> FakeAnonymizerResult:
        self.last_operators = operators
        op = operators["DEFAULT"]
        out = text
        # Apply right-to-left so indices stay valid.
        for res in sorted(analyzer_results, key=lambda r: r.start, reverse=True):
            span = text[res.start : res.end]
            replacement = _apply_operator(op, res.entity_type, span)
            out = out[: res.start] + replacement + out[res.end :]
        return FakeAnonymizerResult(out)


class FakeOperatorConfig:
    """Mimics ``presidio_anonymizer.entities.OperatorConfig``."""

    def __init__(self, operator_name: str, params: dict[str, Any] | None = None) -> None:
        self.operator_name = operator_name
        self.params = params or {}


def _apply_operator(op: FakeOperatorConfig, entity_type: str, span: str) -> str:
    name = op.operator_name
    params = op.params
    if name == "replace":
        return str(params.get("new_value", f"<{entity_type}>"))
    if name == "mask":
        char = params["masking_char"]
        n = min(params["chars_to_mask"], len(span))
        if params.get("from_end"):
            return span[: len(span) - n] + char * n
        return char * n + span[n:]
    if name == "hash":
        return f"<{params.get('hash_type', 'sha256')}:{len(span)}>"
    if name == "redact":
        return ""
    raise AssertionError(f"unexpected operator {name}")


@pytest.fixture
def engines(monkeypatch: pytest.MonkeyPatch) -> tuple[FakeAnalyzer, FakeAnonymizer]:
    """Patch ``_import_engines`` so the redactor builds fakes lazily."""
    analyzer = FakeAnalyzer()
    anonymizer = FakeAnonymizer()

    def fake_import() -> tuple[type, type, type]:
        return (lambda: analyzer), (lambda: anonymizer), FakeOperatorConfig  # type: ignore[return-value]

    monkeypatch.setattr(redactor_mod, "_import_engines", fake_import)
    return analyzer, anonymizer


# --- core redaction behaviour ---------------------------------------------


def test_redact_replaces_detected_entity(engines: tuple[FakeAnalyzer, FakeAnonymizer]) -> None:
    redactor = PresidioRedactor()
    out = redactor.redact("mail me at secret@x.com please")
    assert out == "mail me at <EMAIL_ADDRESS> please"


def test_redact_empty_and_whitespace_short_circuit(
    engines: tuple[FakeAnalyzer, FakeAnonymizer],
) -> None:
    analyzer, _ = engines
    assert PresidioRedactor().redact("") == ""
    assert PresidioRedactor().redact("   ") == "   "
    # Analyzer should never have been called for blank input.
    assert analyzer.calls == []


def test_redact_no_detection_returns_input(engines: tuple[FakeAnalyzer, FakeAnonymizer]) -> None:
    redactor = PresidioRedactor()
    assert redactor.redact("nothing to see here") == "nothing to see here"


def test_redact_passes_config_to_analyzer(engines: tuple[FakeAnalyzer, FakeAnonymizer]) -> None:
    analyzer, _ = engines
    cfg = PresidioRedactionConfig(
        entities=("EMAIL_ADDRESS", "PHONE_NUMBER"),
        language="es",
        score_threshold=0.75,
    )
    PresidioRedactor(cfg).redact("secret@x.com")
    call = analyzer.calls[-1]
    assert call["entities"] == ["EMAIL_ADDRESS", "PHONE_NUMBER"]
    assert call["language"] == "es"
    assert call["score_threshold"] == 0.75


def test_redact_entities_none_passes_none(engines: tuple[FakeAnalyzer, FakeAnonymizer]) -> None:
    analyzer, _ = engines
    PresidioRedactor(PresidioRedactionConfig(entities=None)).redact("secret@x.com")
    assert analyzer.calls[-1]["entities"] is None


# --- operator wiring -------------------------------------------------------


def test_operator_replace_custom_value(engines: tuple[FakeAnalyzer, FakeAnonymizer]) -> None:
    cfg = PresidioRedactionConfig(operator=AnonymizerOperator.REPLACE, replacement="[PII]")
    assert PresidioRedactor(cfg).redact("secret@x.com") == "[PII]"


def test_operator_mask(engines: tuple[FakeAnalyzer, FakeAnonymizer]) -> None:
    cfg = PresidioRedactionConfig(operator=AnonymizerOperator.MASK, masking_char="#", chars_to_mask=3)
    # "secret@x.com" -> first 3 chars masked
    assert PresidioRedactor(cfg).redact("secret@x.com") == "###ret@x.com"


def test_operator_hash(engines: tuple[FakeAnalyzer, FakeAnonymizer]) -> None:
    cfg = PresidioRedactionConfig(operator=AnonymizerOperator.HASH, hash_type="md5")
    out = PresidioRedactor(cfg).redact("secret@x.com")
    assert out == "<md5:12>"


def test_operator_redact_removes_span(engines: tuple[FakeAnalyzer, FakeAnonymizer]) -> None:
    cfg = PresidioRedactionConfig(operator=AnonymizerOperator.REDACT)
    assert PresidioRedactor(cfg).redact("a secret@x.com b") == "a  b"


# --- lazy import & injected engines ---------------------------------------


def test_missing_extra_raises_helpful_importerror(monkeypatch: pytest.MonkeyPatch) -> None:
    """When Presidio is absent, the helpful ImportError fires only on use."""
    import builtins

    real_import = builtins.__import__

    def blocking_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("presidio"):
            raise ImportError(f"No module named {name!r}")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocking_import)

    redactor = PresidioRedactor()  # construction must NOT raise
    with pytest.raises(ImportError, match=r"strands-presidio\[presidio\]"):
        redactor.redact("secret@x.com")


def test_injected_engines_skip_lazy_import(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pre-built engines are used without importing the Presidio packages."""
    analyzer = FakeAnalyzer()
    anonymizer = FakeAnonymizer()
    redactor = PresidioRedactor(analyzer=analyzer, anonymizer=anonymizer)  # type: ignore[arg-type]
    # Only OperatorConfig is needed lazily inside _build_operators; provide it
    # via the fake importer so the real Presidio package is never touched.
    monkeypatch.setattr(
        redactor_mod,
        "_import_engines",
        lambda: (FakeAnalyzer, FakeAnonymizer, FakeOperatorConfig),
    )
    assert redactor.redact("secret@x.com") == "<EMAIL_ADDRESS>"
    assert analyzer.calls

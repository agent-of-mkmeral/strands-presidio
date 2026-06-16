"""Lazy Presidio engine wrapper that turns text into redacted text.

The heavy Presidio / spaCy dependencies are imported lazily inside
:class:`PresidioRedactor` so that:

* importing ``strands_presidio`` never pulls in Presidio or spaCy, and
* unit tests can run without the optional extra installed.

Install the optional dependencies with ``pip install strands-presidio[presidio]``
and download a spaCy model (``python -m spacy download en_core_web_lg``) before
using this at runtime.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from strands_presidio.config import AnonymizerOperator, PresidioRedactionConfig

if TYPE_CHECKING:  # pragma: no cover - typing only
    from presidio_analyzer import AnalyzerEngine
    from presidio_anonymizer import AnonymizerEngine


_IMPORT_ERROR_MESSAGE = (
    "strands-presidio requires the optional 'presidio' extra. Install it with:\n"
    "    pip install strands-presidio[presidio]\n"
    "and download a spaCy model, e.g.:\n"
    "    python -m spacy download en_core_web_lg"
)


def _import_engines() -> tuple[type[AnalyzerEngine], type[AnonymizerEngine], type[Any]]:
    """Import Presidio engine classes lazily.

    Returns:
        A tuple of ``(AnalyzerEngine, AnonymizerEngine, OperatorConfig)``.

    Raises:
        ImportError: If the optional ``presidio`` extra is not installed. The
            message points the caller at the correct install command.
    """
    try:
        from presidio_analyzer import AnalyzerEngine
        from presidio_anonymizer import AnonymizerEngine
        from presidio_anonymizer.entities import OperatorConfig
    except ImportError as exc:  # pragma: no cover - exercised via monkeypatch
        raise ImportError(_IMPORT_ERROR_MESSAGE) from exc

    return AnalyzerEngine, AnonymizerEngine, OperatorConfig


class PresidioRedactor:
    """Detect and anonymize PII in text using Microsoft Presidio.

    The analyzer and anonymizer engines are constructed lazily on first use so
    that constructing the redactor (and the owning plugin) is cheap and free of
    the optional Presidio/spaCy dependencies.

    Args:
        config: Redaction configuration. Defaults to a fresh
            :class:`~strands_presidio.config.PresidioRedactionConfig`.
        analyzer: Pre-built Presidio ``AnalyzerEngine``. Mainly for testing or
            advanced customization. When provided, the optional dependency is
            not imported for the analyzer.
        anonymizer: Pre-built Presidio ``AnonymizerEngine``. Mainly for testing
            or advanced customization.
    """

    def __init__(
        self,
        config: PresidioRedactionConfig | None = None,
        *,
        analyzer: AnalyzerEngine | None = None,
        anonymizer: AnonymizerEngine | None = None,
    ) -> None:
        """Initialize the redactor without importing Presidio eagerly."""
        self.config = config or PresidioRedactionConfig()
        self._analyzer = analyzer
        self._anonymizer = anonymizer

    @property
    def analyzer(self) -> AnalyzerEngine:
        """The Presidio ``AnalyzerEngine``, built on first access."""
        if self._analyzer is None:
            analyzer_cls, _, _ = _import_engines()
            self._analyzer = analyzer_cls()
        return self._analyzer

    @property
    def anonymizer(self) -> AnonymizerEngine:
        """The Presidio ``AnonymizerEngine``, built on first access."""
        if self._anonymizer is None:
            _, anonymizer_cls, _ = _import_engines()
            self._anonymizer = anonymizer_cls()
        return self._anonymizer

    def _build_operators(self) -> dict[str, Any]:
        """Build the Presidio operator config keyed by ``"DEFAULT"``.

        Returns:
            A mapping suitable for ``AnonymizerEngine.anonymize(operators=...)``.
        """
        _, _, operator_config_cls = _import_engines()
        cfg = self.config

        params: dict[str, Any]
        if cfg.operator is AnonymizerOperator.REPLACE:
            params = {} if cfg.replacement is None else {"new_value": cfg.replacement}
        elif cfg.operator is AnonymizerOperator.MASK:
            params = {
                "masking_char": cfg.masking_char,
                "chars_to_mask": cfg.chars_to_mask,
                "from_end": cfg.mask_from_end,
            }
        elif cfg.operator is AnonymizerOperator.HASH:
            params = {"hash_type": cfg.hash_type}
        else:  # AnonymizerOperator.REDACT
            params = {}

        return {"DEFAULT": operator_config_cls(cfg.operator.value, params)}

    def redact(self, text: str) -> str:
        """Detect and anonymize PII in ``text``.

        Args:
            text: The text to scan.

        Returns:
            The text with detected PII anonymized. Returns the input unchanged
            when it is empty/whitespace or when no PII is detected.
        """
        if not text or not text.strip():
            return text

        cfg = self.config
        entities = list(cfg.entities) if cfg.entities is not None else None

        results = self.analyzer.analyze(
            text=text,
            language=cfg.language,
            entities=entities,
            score_threshold=cfg.score_threshold,
        )
        if not results:
            return text

        anonymized = self.anonymizer.anonymize(
            text=text,
            analyzer_results=results,
            operators=self._build_operators(),
        )
        # ``AnonymizerResult.text`` holds the redacted string.
        return str(anonymized.text)


__all__ = ["PresidioRedactor"]

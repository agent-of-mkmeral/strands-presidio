"""Configuration types for the Presidio PII-redaction plugin."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RedactionEvent(str, Enum):
    """Agent-lifecycle points at which PII redaction can be applied.

    Each member maps to a public Strands hook event. The plugin only scans the
    events listed in :attr:`PresidioRedactionConfig.events`, so an empty set
    makes the plugin a no-op.

    Attributes:
        TOOL_INPUT: Redact tool-call inputs before the tool executes
            (``BeforeToolCallEvent``). Stops PII in tool arguments from reaching
            external systems the tool talks to (logs, APIs, shells).
        TOOL_OUTPUT: Redact tool results after the tool executes
            (``AfterToolCallEvent``). Stops PII returned by a tool from entering
            the model context or conversation history.
        MESSAGE: Redact every message added to the conversation history
            (``MessageAddedEvent``). Catch-all that covers user input, model
            output, and tool results as they land in history / logs.
    """

    TOOL_INPUT = "tool_input"
    TOOL_OUTPUT = "tool_output"
    MESSAGE = "message"


class AnonymizerOperator(str, Enum):
    """How detected PII spans are anonymized.

    Maps to Presidio ``AnonymizerEngine`` operators.

    Attributes:
        REPLACE: Replace the span with :attr:`PresidioRedactionConfig.replacement`
            (or Presidio's ``<ENTITY_TYPE>`` placeholder when unset).
        MASK: Overwrite characters with a masking character.
        HASH: Replace the span with a cryptographic hash of its value.
        REDACT: Remove the span entirely.
    """

    REPLACE = "replace"
    MASK = "mask"
    HASH = "hash"
    REDACT = "redact"


# Default events scanned when the caller does not specify any. Covers tool
# inputs, tool outputs, and conversation messages so PII is caught on every
# common path by default.
_DEFAULT_EVENTS: frozenset[RedactionEvent] = frozenset(
    {RedactionEvent.TOOL_INPUT, RedactionEvent.TOOL_OUTPUT, RedactionEvent.MESSAGE}
)


@dataclass(frozen=True)
class PresidioRedactionConfig:
    """Immutable configuration for :class:`~strands_presidio.plugin.PresidioPlugin`.

    Attributes:
        events: Lifecycle events to scan for PII. Defaults to all of
            ``TOOL_INPUT``, ``TOOL_OUTPUT`` and ``MESSAGE``. An empty set turns
            the plugin into a no-op.
        entities: Presidio entity types to detect (e.g. ``("EMAIL_ADDRESS",
            "PHONE_NUMBER")``). ``None`` (default) lets Presidio detect every
            entity its recognizers support.
        language: Two-letter language code passed to the analyzer. Defaults to
            ``"en"``.
        score_threshold: Minimum analyzer confidence (0.0-1.0) for a detection
            to be redacted. Defaults to ``0.5``.
        operator: How to anonymize detected spans. Defaults to
            :attr:`AnonymizerOperator.REPLACE`.
        replacement: Replacement string for the ``REPLACE`` operator. ``None``
            (default) uses Presidio's ``<ENTITY_TYPE>`` placeholder.
        masking_char: Character used by the ``MASK`` operator. Defaults to
            ``"*"``.
        chars_to_mask: Number of characters the ``MASK`` operator overwrites.
            Defaults to ``12``.
        mask_from_end: Whether the ``MASK`` operator masks from the end of the
            span. Defaults to ``False``.
        hash_type: Hash algorithm for the ``HASH`` operator (``"md5"``,
            ``"sha256"`` or ``"sha512"``). Defaults to ``"sha256"``.
    """

    events: frozenset[RedactionEvent] = _DEFAULT_EVENTS
    entities: tuple[str, ...] | None = None
    language: str = "en"
    score_threshold: float = 0.5
    operator: AnonymizerOperator = AnonymizerOperator.REPLACE
    replacement: str | None = None
    masking_char: str = "*"
    chars_to_mask: int = 12
    mask_from_end: bool = False
    hash_type: str = "sha256"

    def scans(self, event: RedactionEvent) -> bool:
        """Return whether ``event`` should be scanned under this config.

        Args:
            event: The lifecycle event to check.

        Returns:
            ``True`` if the event is in :attr:`events`, ``False`` otherwise.
        """
        return event in self.events


# Re-exported for callers that build their own event sets.
__all__ = [
    "AnonymizerOperator",
    "PresidioRedactionConfig",
    "RedactionEvent",
]

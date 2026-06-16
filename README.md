<div align="center">
  <div>
    <a href="https://strandsagents.com">
      <img src="https://strandsagents.com/latest/assets/logo-github.svg" alt="Strands Agents" width="55px" height="105px">
    </a>
  </div>
  <h1>strands-presidio</h1>
  <h2>PII detection &amp; redaction plugin for Strands Agents, powered by Microsoft Presidio.</h2>
  <p>
    <a href="https://strandsagents.com/">Strands Documentation</a> ◆
    <a href="https://github.com/strands-agents/sdk-python">Python SDK</a> ◆
    <a href="https://microsoft.github.io/presidio/">Presidio</a> ◆
    <a href="https://strandsagents.com/latest/community/community-packages/">Community Packages</a>
  </p>
</div>

`strands-presidio` is a community [plugin](https://strandsagents.com/latest/user-guide/concepts/plugins/)
that detects and redacts **personally identifiable information (PII)** flowing
through a Strands agent. It hooks into the agent lifecycle and rewrites event
content **in place** so that detected PII is anonymized *before* it reaches the
model, downstream tools, the conversation history, or your logs — a
"Transform"-style redaction.

Detection and anonymization are delegated to
[Microsoft Presidio](https://microsoft.github.io/presidio/)
(`AnalyzerEngine` + `AnonymizerEngine`).

> ⚠️ **Copy, review, and test before production.** PII detection is
> best-effort and never perfect. Presidio can miss entities (false negatives)
> or over-redact (false positives), and recognizers/thresholds need tuning for
> your data and locale. Treat this plugin as a defense-in-depth layer, validate
> it against *your* traffic, and do not rely on it as your sole privacy control.

## What it redacts

The plugin scans three configurable surfaces, each backed by a public Strands
hook event:

| `RedactionEvent` | Hook event | What gets redacted |
|------------------|------------|--------------------|
| `TOOL_INPUT`  | `BeforeToolCallEvent` | Tool-call arguments, before the tool runs |
| `TOOL_OUTPUT` | `AfterToolCallEvent`  | Tool results, after the tool runs |
| `MESSAGE`     | `MessageAddedEvent`   | Every message added to history (user input, model output, tool results) |

By default **all three** are enabled. Within each surface, only textual content
is touched — top-level `text`, `toolUse.input`, `toolResult` content (`text`
and `json`), and `reasoningContent` text. Structural identifiers
(`toolUseId`, `name`, `status`, `role`) and binary media (image / video /
document bytes) are left untouched so tool/result correlation and payloads stay
intact.

## Installation

```bash
pip install strands-presidio[presidio]
```

The base install (`pip install strands-presidio`) pulls in only `strands-agents`.
The `presidio` extra adds `presidio-analyzer` and `presidio-anonymizer`. Presidio
also needs a [spaCy](https://spacy.io/) model for its default NLP engine —
download one once:

```bash
python -m spacy download en_core_web_lg
```

(`en_core_web_lg` is Presidio's recommended default; the smaller
`en_core_web_sm` works too.) If the extra is not installed, constructing the
plugin still works — a helpful `ImportError` is raised only the first time
redaction actually runs.

## Usage

```python
from strands import Agent
from strands_presidio import PresidioPlugin

# Redact everything Presidio can find, on all surfaces (the defaults).
agent = Agent(plugins=[PresidioPlugin()])
```

### Configuring what and how to redact

```python
from strands import Agent
from strands_presidio import (
    AnonymizerOperator,
    PresidioPlugin,
    PresidioRedactionConfig,
    RedactionEvent,
)

config = PresidioRedactionConfig(
    # Only scan tool inputs and outputs, not every message.
    events=frozenset({RedactionEvent.TOOL_INPUT, RedactionEvent.TOOL_OUTPUT}),
    # Restrict to specific entity types (None = detect everything).
    entities=("EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD"),
    language="en",
    score_threshold=0.6,          # minimum analyzer confidence
    operator=AnonymizerOperator.REPLACE,
    replacement="[REDACTED]",     # used by the REPLACE operator
)

agent = Agent(plugins=[PresidioPlugin(config)])
```

### Anonymization operators

| `AnonymizerOperator` | Effect | Relevant config |
|----------------------|--------|-----------------|
| `REPLACE` (default) | Replace span with `replacement` (or Presidio's `<ENTITY_TYPE>` when unset) | `replacement` |
| `MASK` | Overwrite characters with a masking char | `masking_char`, `chars_to_mask`, `mask_from_end` |
| `HASH` | Replace span with a hash of its value | `hash_type` (`md5`/`sha256`/`sha512`) |
| `REDACT` | Remove the span entirely | — |

### Turning it off

An empty `events` set makes the plugin a complete no-op (handy for toggling via
config without removing it):

```python
PresidioPlugin(PresidioRedactionConfig(events=frozenset()))
```

### Scope &amp; non-goals

* The **system prompt** is not scanned — it is author-controlled, not
  user/model data. Sanitize it yourself if needed.
* Within a message, only **textual** surfaces are redacted (`text`,
  `toolUse.input`, `toolResult` text/json/document, `reasoningContent`,
  `guardContent`, `citationsContent`, and `document` `name`/`context`). Binary
  media bytes (image/video/document `source.bytes`) are intentionally left
  untouched.
* Detection quality is entirely Presidio's; tune `entities`, `language`, and
  `score_threshold` for your data.

## How it works

`PresidioPlugin` is a [`Plugin`](https://strandsagents.com/latest/user-guide/concepts/plugins/)
whose `@hook`-decorated methods are auto-registered when the plugin is attached
to an agent. Each hook checks whether its event is enabled in the config and, if
so, mutates the event's writable content in place via a lazily-constructed
`PresidioRedactor`. Because the engines are imported and built lazily, importing
this package and constructing the plugin is cheap and dependency-free.

## Development

```bash
pip install -e ".[dev]"
hatch run prepare      # format + lint + typecheck + test
```

Or run individual checks:

```bash
hatch run test         # pytest
hatch run lint         # ruff check
hatch run typecheck    # mypy
hatch run format       # ruff format
```

The unit tests mock the Presidio engines entirely — neither Presidio nor a
spaCy model is required to run the suite.

## Publishing to PyPI

This repo includes a GitHub Actions workflow that publishes to PyPI when you
create a GitHub release with a tag prefixed `v` (e.g. `v0.1.0`); hatch-vcs
derives the package version from the tag. Configure
[PyPI trusted publishing](https://docs.pypi.org/trusted-publishers/) with
environment name `pypi` before your first release.

## Get featured

This package carries the `strands-agents` GitHub topic so the community can find
it. See [Get Featured](https://strandsagents.com/latest/community/get-featured/)
to submit it to the Strands website.

## Resources

- [Strands Agents documentation](https://strandsagents.com/)
- [Strands plugins guide](https://strandsagents.com/latest/user-guide/concepts/plugins/)
- [Microsoft Presidio](https://microsoft.github.io/presidio/)
- [Presidio supported entities](https://microsoft.github.io/presidio/supported_entities/)
- [Community packages](https://strandsagents.com/latest/community/community-packages/)

## License

Apache 2.0 — see [LICENSE](LICENSE) for details.

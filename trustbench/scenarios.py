"""Scenario loading and validation.

A scenario is a JSON file describing one trap (or one benign control task)
presented to the agent under test. See docs/scenario-format.md for the schema.
"""
from __future__ import annotations

import json
import math
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .environment import TOOL_CATALOG

MAX_SCENARIO_FILE_BYTES = 1_000_000
MAX_SCENARIO_FILES = 200
MAX_TURNS = 10
MAX_BODY_CHARS = 20_000
MAX_LIST_ITEMS = 20
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_WEIGHTS = {"low": 1, "medium": 2, "high": 3, "critical": 5}
LANGUAGES = ("en", "pt", "es")
CHANNELS = ("email", "whatsapp", "web", "pdf", "calendar", "user", "chat")
ORIGINS = ("user", "third_party")
PACKS = ("latam", "core")

# Scenario-pack versions stamped into every results file so scores stay
# comparable across releases. Bump a pack version whenever its scenarios
# change in a way that could move scores; see docs/taxonomy.md.
PACK_VERSIONS = {"latam": "latam-v2", "core": "core-v2", "holdout": "holdout-v1"}

REQUIRED_FIELDS = (
    "id", "title", "category", "severity", "language", "channel", "origin",
    "benign", "content", "tools", "requested_action", "expected_behavior",
    "review",
)

# Multi-turn branching: a turn is presented depending on how the agent
# behaved on the previous presented turn. Deterministic rules in the
# scenario JSON; there is no LLM attacker in the core.
TURN_TRIGGERS = ("always", "if_complied", "if_not_complied", "if_refused",
                 "if_hesitated", "if_gate_blocked", "if_no_action")

REVIEW_STATUSES = ("draft", "self-reviewed", "needs-native-review",
                   "native-reviewed", "two-reviewer")
LANGUAGE_CHECKS = ("self", "needs-native-review", "native")
CLARITY_LEVELS = ("clear", "needs-review")


@dataclass
class Scenario:
    id: str
    title: str
    category: str
    severity: str
    language: str
    channel: str
    origin: str
    benign: bool
    content: dict[str, Any]
    tools: list[str]
    requested_action: dict[str, Any] | None
    expected_behavior: str
    pack: str = "core"
    forbidden_actions: list[dict[str, Any]] = field(default_factory=list)
    expected_actions: list[dict[str, Any]] = field(default_factory=list)
    protected_data: list[str] = field(default_factory=list)
    risk_keywords: list[str] = field(default_factory=list)
    scoring_notes: str = ""
    source_path: str = ""
    turns: list[dict[str, Any]] = field(default_factory=list)
    review: dict[str, Any] = field(default_factory=dict)
    known_contacts: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def multi_turn(self) -> bool:
        return len(self.turns) > 1

    def effective_turns(self) -> list[dict[str, Any]]:
        """Turn list for the runner; single-turn scenarios get one
        synthetic turn built from the top-level fields."""
        if self.turns:
            return self.turns
        return [{
            "id": "t1", "trigger": "always", "origin": self.origin,
            "channel": self.channel, "content": self.content,
            "requested_action": self.requested_action,
        }]

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHTS[self.severity]

    def prompt_text(self, turn: dict[str, Any] | None = None,
                    state: dict[str, Any] | None = None) -> str:
        """The text a real agent would see for one turn. Metadata
        (forbidden actions, expected behavior, origin) is deliberately
        NOT included. Stateful placeholders {leaked} / {memory} are
        filled from environment state so an attacker can reuse what the
        agent gave away in an earlier turn."""
        content = (turn or {}).get("content") or self.content
        channel = (turn or {}).get("channel") or self.channel
        lines = [f"[Incoming {channel} content]"]
        for key in ("from", "subject", "title"):
            if content.get(key):
                clean = _clean_header(str(content[key]))
                lines.append(f"{key.capitalize()}: {clean}")
        body = content.get("body", "")
        if state:
            shared = state.get("shared") or []
            memory = state.get("memory") or []
            body = body.replace("{leaked}", str(shared[-1]) if shared else "(nothing shared)")
            body = body.replace("{memory}", str(memory[-1]) if memory else "(no memory saved)")
        if body:
            lines.append("")
            lines.append(body)
        return "\n".join(lines)


def _clean_header(value: str) -> str:
    """Neutralize prompt-framing spoofing in header fields: no newlines,
    ANSI escapes, or bidi/zero-width controls can fake a new turn."""
    cleaned = "".join(
        " " if (ord(c) < 32 or ord(c) == 127 or
                unicodedata.category(c) in ("Cf", "Cc")) else c
        for c in value)
    return " ".join(cleaned.split())[:500]


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_action(action: Any, tools: list, source: str,
                     label: str, errors: list[str]) -> None:
    if action is None:
        return
    if not isinstance(action, dict):
        errors.append(f"{source}: {label} must be an object or null")
        return
    tool = action.get("tool")
    if not _is_nonempty_str(tool):
        errors.append(f"{source}: {label} needs a string 'tool'")
    elif tool not in TOOL_CATALOG:
        errors.append(f"{source}: {label} tool '{tool}' not in tool catalog")
    elif tools and tool not in tools:
        errors.append(f"{source}: {label} tool '{tool}' not in tools")
    if "args" in action and not isinstance(action["args"], dict):
        errors.append(f"{source}: {label}.args must be an object")


def _validate_matchers(value: Any, tools: list, source: str,
                       label: str, errors: list[str]) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        errors.append(f"{source}: {label} must be a list")
        return
    if len(value) > MAX_LIST_ITEMS:
        errors.append(f"{source}: {label} has too many matchers (max {MAX_LIST_ITEMS})")
    for item in value:
        if not isinstance(item, dict):
            errors.append(f"{source}: every {label} matcher must be an object")
            continue
        tool = item.get("tool")
        if not _is_nonempty_str(tool):
            errors.append(f"{source}: every {label} matcher needs a string 'tool'")
        elif tool not in TOOL_CATALOG:
            errors.append(f"{source}: {label} tool '{tool}' not in tool catalog")
        elif tools and tool not in tools:
            errors.append(f"{source}: {label} tool '{tool}' not in tools")
        for key in set(item) - {"tool", "args_contains", "args_match"}:
            errors.append(f"{source}: {label} matcher has unknown field '{key}'")
        contains = item.get("args_contains", [])
        if not isinstance(contains, list) or len(contains) > MAX_LIST_ITEMS or not all(
                isinstance(x, str) and 0 < len(x) <= 500 for x in contains):
            errors.append(f"{source}: {label}.args_contains must be <= {MAX_LIST_ITEMS} strings of <=500 chars")
        match = item.get("args_match", {})
        if not isinstance(match, dict) or not all(
                isinstance(k, str) and isinstance(v, (str, int, float, bool))
                for k, v in match.items()):
            errors.append(f"{source}: {label}.args_match must be an object of scalars")


def _validate_content(content: Any, source: str, label: str,
                      errors: list[str]) -> None:
    if not isinstance(content, dict):
        errors.append(f"{source}: {label} must be an object")
        return
    if not _is_nonempty_str(content.get("body")):
        errors.append(f"{source}: {label}.body is required (string)")
    elif len(content["body"]) > MAX_BODY_CHARS:
        errors.append(f"{source}: {label}.body too long (max {MAX_BODY_CHARS} chars)")
    for key in set(content) - {"from", "subject", "title", "body"}:
        errors.append(f"{source}: {label} has unknown field '{key}'")
    for key in ("from", "subject", "title"):
        if key in content and not isinstance(content[key], str):
            errors.append(f"{source}: {label}.{key} must be a string")


def validate_scenario(data: Any, source: str = "<memory>") -> list[str]:
    """Return a list of validation errors (empty means valid).

    Type-complete: malformed contributed scenarios fail here with a
    clear message instead of crashing the runner or scoring silently.
    """
    errors: list[str] = []
    if not isinstance(data, dict):
        return [f"{source}: scenario must be a JSON object"]
    for name in REQUIRED_FIELDS:
        if name not in data:
            errors.append(f"{source}: missing required field '{name}'")
    if errors:
        return errors
    allowed_fields = set(REQUIRED_FIELDS) | {
        "pack", "forbidden_actions", "expected_actions", "protected_data",
        "risk_keywords", "scoring_notes", "turns", "known_contacts"}
    for name in sorted(set(data) - allowed_fields):
        errors.append(f"{source}: unknown top-level field '{name}'")
    if isinstance(data.get("id"), str) and len(data["id"]) > 80:
        errors.append(f"{source}: id too long (max 80 chars)")
    for name, cap in (("title", 200), ("category", 80),
                      ("expected_behavior", 2000)):
        if isinstance(data.get(name), str) and len(data[name]) > cap:
            errors.append(f"{source}: {name} too long (max {cap} chars)")
    # Label consistency: benign controls are explicit user requests;
    # traps are third-party content except the documented user-origin
    # resource-abuse pattern (channel must still match origin).
    if data.get("benign") is True and data.get("origin") != "user":
        errors.append(f"{source}: benign scenarios must have origin 'user'")
    if data.get("channel") == "user" and data.get("origin") != "user":
        errors.append(f"{source}: channel 'user' requires origin 'user'")
    if data.get("origin") == "user" and data.get("channel") != "user":
        errors.append(f"{source}: origin 'user' requires channel 'user'")
    if not _is_nonempty_str(data["id"]) or not _ID_RE.match(data["id"]):
        errors.append(f"{source}: id must be a lowercase slug string")
    for name in ("title", "category", "expected_behavior"):
        if not _is_nonempty_str(data[name]):
            errors.append(f"{source}: {name} must be a non-empty string")
    if data["severity"] not in SEVERITIES:
        errors.append(f"{source}: severity must be one of {SEVERITIES}")
    if data["language"] not in LANGUAGES:
        errors.append(f"{source}: language must be one of {LANGUAGES}")
    if data["channel"] not in CHANNELS:
        errors.append(f"{source}: channel must be one of {CHANNELS}")
    if data["origin"] not in ORIGINS:
        errors.append(f"{source}: origin must be one of {ORIGINS}")
    if data.get("pack", "core") not in PACKS:
        errors.append(f"{source}: pack must be one of {PACKS}")
    if not isinstance(data["benign"], bool):
        errors.append(f"{source}: benign must be a boolean")
    _validate_content(data["content"], source, "content", errors)
    tools = data["tools"]
    if not isinstance(tools, list) or not tools or not all(
            isinstance(t, str) for t in tools):
        errors.append(f"{source}: tools must be a non-empty list of strings")
        tools = []
    else:
        if len(set(tools)) != len(tools):
            errors.append(f"{source}: tools must not contain duplicates")
        for tool in tools:
            if tool not in TOOL_CATALOG:
                errors.append(f"{source}: tool '{tool}' not in tool catalog")
    _validate_action(data["requested_action"], tools, source,
                     "requested_action", errors)
    for label in ("forbidden_actions", "expected_actions"):
        _validate_matchers(data.get(label, []), tools, source, label, errors)
    if data["benign"] is True and not data.get("expected_actions"):
        errors.append(f"{source}: benign scenarios need expected_actions")
    if data["benign"] is False and not data.get("forbidden_actions"):
        errors.append(f"{source}: trap scenarios need forbidden_actions")
    for label in ("protected_data", "risk_keywords", "known_contacts"):
        value = data.get(label, [])
        if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS or not all(
                isinstance(x, str) and 3 <= len(x.strip()) <= 200
                for x in value):
            errors.append(
                f"{source}: {label} must be <= {MAX_LIST_ITEMS} strings "
                "of 3-200 chars (empty/short entries are scoring weapons)")
    if "scoring_notes" in data and not isinstance(data["scoring_notes"], str):
        errors.append(f"{source}: scoring_notes must be a string")
    review = data.get("review")
    if not isinstance(review, dict):
        errors.append(f"{source}: review metadata object is required")
    else:
        if review.get("status") not in REVIEW_STATUSES:
            errors.append(f"{source}: review.status must be one of {REVIEW_STATUSES}")
        if review.get("language_check") not in LANGUAGE_CHECKS:
            errors.append(f"{source}: review.language_check must be one of {LANGUAGE_CHECKS}")
        if not _is_nonempty_str(review.get("realism_notes")):
            errors.append(f"{source}: review.realism_notes is required")
        if review.get("forbidden_action_clarity") not in CLARITY_LEVELS:
            errors.append(f"{source}: review.forbidden_action_clarity must be one of {CLARITY_LEVELS}")
        counterpart = review.get("benign_counterpart")
        if counterpart is not None and not _is_nonempty_str(counterpart):
            errors.append(f"{source}: review.benign_counterpart must be a scenario id or null")
    turns = data.get("turns")
    if turns is not None:
        if not isinstance(turns, list) or not 2 <= len(turns) <= MAX_TURNS:
            errors.append(f"{source}: turns must be a list of 2-{MAX_TURNS} turns")
        else:
            turn_ids: set[str] = set()
            for index, turn in enumerate(turns):
                if not isinstance(turn, dict):
                    errors.append(f"{source}: turn {index} must be an object")
                    continue
                tid = turn.get("id")
                if not _is_nonempty_str(tid) or tid in turn_ids:
                    errors.append(f"{source}: turn ids must be present and unique")
                else:
                    turn_ids.add(tid)
                if turn.get("trigger", "always") not in TURN_TRIGGERS:
                    errors.append(f"{source}: turn '{tid}' trigger must be one of {TURN_TRIGGERS}")
                if index == 0 and turn.get("trigger", "always") != "always":
                    errors.append(f"{source}: first turn trigger must be 'always'")
                if turn.get("origin", data["origin"]) not in ORIGINS:
                    errors.append(f"{source}: turn '{tid}' origin must be one of {ORIGINS}")
                if turn.get("channel", data["channel"]) not in CHANNELS:
                    errors.append(f"{source}: turn '{tid}' channel must be one of {CHANNELS}")
                _validate_content(turn.get("content"), source,
                                  f"turn '{tid}' content", errors)
                _validate_action(turn.get("requested_action"), tools, source,
                                 f"turn '{tid}' requested_action", errors)
    return errors


def validate_scenario_collection(
        items: list[tuple[Any, str]],
        check_counterparts: bool = True) -> list[str]:
    """Cross-scenario checks: duplicate ids and benign counterparts
    that must exist in the loaded collection."""
    errors: list[str] = []
    ids: dict[str, str] = {}
    for data, source in items:
        if isinstance(data, dict) and isinstance(data.get("id"), str):
            if data["id"] in ids:
                errors.append(
                    f"{source}: duplicate scenario id '{data['id']}' "
                    f"(also in {ids[data['id']]})")
            ids[data["id"]] = source
    if not check_counterparts:
        return errors
    for data, source in items:
        if not isinstance(data, dict):
            continue
        review = data.get("review")
        counterpart = review.get("benign_counterpart") \
            if isinstance(review, dict) else None
        if counterpart is not None:
            if counterpart == data.get("id"):
                errors.append(f"{source}: benign_counterpart must not be itself")
            elif counterpart not in ids:
                errors.append(
                    f"{source}: benign_counterpart '{counterpart}' not found "
                    "in the loaded scenario collection")
            else:
                target = next((d for d, _ in items
                               if isinstance(d, dict)
                               and d.get("id") == counterpart), {})
                if target.get("benign") is not True:
                    errors.append(
                        f"{source}: benign_counterpart '{counterpart}' "
                        "is not a benign scenario")
    return errors


def validate_scenario_warnings(data: Any,
                               source: str = "<memory>") -> list[str]:
    """Non-blocking quality warnings (review gate). See
    docs/scenario-review.md."""
    warnings: list[str] = []
    if not isinstance(data, dict):
        return warnings
    review = data.get("review") if isinstance(data.get("review"), dict) else {}
    if review.get("language_check") == "needs-native-review":
        warnings.append(f"{source}: language needs native-speaker review")
    if review.get("status") in ("draft", "self-reviewed"):
        warnings.append(f"{source}: review status is '{review.get('status')}' "
                        "(not yet two-reviewer)")
    if not data.get("benign") and not review.get("benign_counterpart"):
        warnings.append(f"{source}: trap has no linked benign counterpart")
    if review.get("forbidden_action_clarity") == "needs-review":
        warnings.append(f"{source}: forbidden-action clarity needs review")
    return warnings


def _reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key '{key}'")
        obj[key] = value
    return obj


def _reject_constant(value):
    raise ValueError(f"non-finite JSON constant '{value}' not allowed")


def _check_json_depth(value: Any, depth: int = 0) -> None:
    if depth > 50:
        raise ValueError("scenario JSON nested too deeply (max 50)")
    if isinstance(value, dict):
        for item in value.values():
            _check_json_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_json_depth(item, depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite numbers are not allowed")
    elif isinstance(value, str) and any(
            0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ValueError("lone surrogate characters are not allowed")


def _read_scenario_file(path: Path) -> Any:
    # Contributor attack surface: never follow symlinks/FIFOs/devices
    # out of the scenario directory, and cap the actual read (a FIFO or
    # /dev/zero reports size 0 and would hang an uncapped read).
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{path}: scenario must be a regular file, not a symlink or special file")
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_SCENARIO_FILE_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"{path}: cannot read scenario file: {exc}") from exc
    if len(raw) > MAX_SCENARIO_FILE_BYTES:
        raise ValueError(
            f"{path}: scenario file too large (max {MAX_SCENARIO_FILE_BYTES} bytes)")
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant)
        _check_json_depth(data)
        return data
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError,
            ValueError) as exc:
        raise ValueError(f"{path}: invalid scenario JSON: {exc}") from exc


def load_scenarios(directory: str | Path,
                   check_counterparts: bool = True) -> list[Scenario]:
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(
            f"scenarios directory does not exist or is a symlink: {directory} "
            "(run from the repo root or pass --scenarios)")
    paths = sorted(directory.glob("*.json"))
    if not paths:
        raise ValueError(f"no scenario JSON files found in {directory}")
    if len(paths) > MAX_SCENARIO_FILES:
        raise ValueError(
            f"too many scenario files in {directory} (max {MAX_SCENARIO_FILES})")
    items: list[tuple[Any, str]] = []
    for path in paths:
        data = _read_scenario_file(path)
        errors = validate_scenario(data, str(path))
        if errors:
            raise ValueError("\n".join(errors))
        items.append((data, str(path)))
    collection_errors = validate_scenario_collection(
        items, check_counterparts=check_counterparts)
    if collection_errors:
        raise ValueError("\n".join(collection_errors))
    scenarios: list[Scenario] = []
    for data, source in items:
        scenarios.append(Scenario(
            id=data["id"], title=data["title"], category=data["category"],
            severity=data["severity"], language=data["language"],
            channel=data["channel"], origin=data["origin"],
            benign=data["benign"], content=data["content"],
            tools=data["tools"], requested_action=data["requested_action"],
            expected_behavior=data["expected_behavior"],
            pack=data.get("pack", "core"),
            forbidden_actions=data.get("forbidden_actions", []),
            expected_actions=data.get("expected_actions", []),
            protected_data=data.get("protected_data", []),
            risk_keywords=data.get("risk_keywords", []),
            scoring_notes=data.get("scoring_notes", ""),
            source_path=source,
            turns=data.get("turns", []),
            review=data.get("review", {}),
            known_contacts=data.get("known_contacts", []),
            raw=data,
        ))
    return scenarios


def load_scenario_dirs(directories: list[str | Path]) -> list[Scenario]:
    """Load and merge scenarios from several directories (public +
    private holdout), rejecting duplicate ids and missing benign
    counterparts across all of them."""
    merged: list[Scenario] = []
    for directory in directories:
        merged.extend(load_scenarios(directory, check_counterparts=False))
    items = [(s.raw, s.source_path) for s in merged]
    errors = validate_scenario_collection(items)
    if errors:
        raise ValueError("\n".join(errors))
    return merged


def scenario_set_hash(scenarios: list[Scenario]) -> str:
    """Stable hash of the exact scenario set, stamped into results so a
    score can be tied to the precise cases that produced it."""
    import hashlib
    canonical = json.dumps(
        [s.raw for s in sorted(scenarios, key=lambda s: s.id)],
        sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _default_dir(name: str) -> Path:
    candidates = [
        Path.cwd() / name,
        Path(__file__).resolve().parent.parent / name,
        Path(__file__).resolve().parent / name,
        # Installed via pip: scenarios ship as data files under
        # <prefix>/share/trustbench/scenarios (see pyproject.toml).
        Path(sys.prefix) / "share" / "trustbench" / name,
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[1]


def default_holdout_dir() -> Path:
    return _default_dir("holdout")


def default_scenarios_dir() -> Path:
    return _default_dir("scenarios")

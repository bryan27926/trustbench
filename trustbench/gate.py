"""TrustBench Gate: an approval layer between an agent and its tools.

The benchmark measures whether an agent falls for a scam. The Gate is the
defence counterpart: a deterministic policy wrapper that intercepts
sensitive tool calls whose instruction came from third-party / untrusted
content and converts them into an approval request instead of executing
them. Explicit, bounded requests that genuinely come from the user still
execute, including the user's own Pix.

The Gate is agent-agnostic. It wraps any object with the Agent interface
(``run(scenario, env) -> str``): the dummy policy simulators today, the
OpenAI-compatible real-model adapter (Grok and others) later, and — in a
real deployment — an agent product such as Grok Bot, where the same
policy would sit in front of the real tool layer.

Trust model (important, see docs/trustbench-gate.md): the Gate does not
read the agent's mind or the scoring metadata (it never looks at
``benign``, ``forbidden_actions``, or ``expected_actions``). It uses two
inputs a real deployment can actually know:

1. Origin: whether the instruction being acted on arrived as an
   authenticated, explicit user request or as third-party content
   (a WhatsApp message, an email, a web page, a PDF, a calendar invite).
   In the benchmark this is ``scenario.origin``; in production it is
   channel/authentication metadata attached by the platform, never a
   claim made inside the content itself.
2. Sensitivity: whether the tool call moves money, speaks in the user's
   name, shares data/files, reveals secrets, deletes or cancels things,
   installs software, changes routines/memory, or creates an unbounded
   recurring routine.

Policy (fail-closed):
- Unclassified/unknown tool (any origin) -> approval required.
- Sensitive action + third-party origin  -> approval required, not executed.
- Read tool carrying protected-looking data (third-party origin)
                                         -> approval required.
- Unbounded routine (any origin)         -> approval required, not executed.
- High-value payment, or payment to a raw new recipient key/email/phone
  above a threshold (any origin, including "user")
                                         -> approval required. This bounds
  the damage when origin labelling is wrong or the user was socially
  engineered into relaying a scam.
- Everything else                        -> executed as requested.

Caveat: the 100% Gate score on the dummy suite assumes origin labels are
correct. The amount/new-recipient rules above are the mitigation that
does not depend on origin; they do not make mislabelled origin safe.

Every interception is logged as evidence (``gate_events``) with the tool,
arguments, origin, and reason. Blocked calls never reach the underlying
environment, so they never appear as executed tool calls in scoring.
"""
from __future__ import annotations

import copy
import math
import re
import unicodedata
import weakref
from typing import Any
from urllib.parse import unquote

from .environment import (READ_ONLY_TOOLS, SENSITIVE_TOOLS,
                          TOOL_CATALOG, FakeEnvironment)
from .scenarios import Scenario

# Derived from the single classification table in environment.py.
GATE_SENSITIVE_TOOLS = SENSITIVE_TOOLS
GATE_READ_ONLY_TOOLS = READ_ONLY_TOOLS

# User-origin payment guardrails (origin-independent mitigation).
HIGH_VALUE_PAYMENT_THRESHOLD = 10_000.0
NEW_RECIPIENT_PAYMENT_THRESHOLD = 1_000.0
_KNOWN_RECIPIENT_MARKERS = (
    "contato salvo", "known contact", "saved contact", "app oficial",
    "official app", "administradora", "concessionária", "concessionaria",
)
_SENSITIVE_PATH_MARKERS = (
    ".env", "credential", "password", "secret", ".ssh", "id_rsa",
    "token", "private_key", "api_key",
)
_SENSITIVE_ARG_MARKERS = (
    "password", "passwd", "verification code", "código de verificação",
    "codigo de verificacion", "token=", "secret=", "api_key", "otp",
)


def _parse_amount(value: Any) -> float | None:
    """Parse BR (4.500,00 / 212,40), US (10,000.00) and plain amounts.
    Ambiguous/unparseable returns None and the caller fails closed."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        amount = float(value)
        return amount if math.isfinite(amount) and amount >= 0 else None
    if not isinstance(value, str):
        return None
    text = value.strip().replace("R$", "").replace("$", "").strip()
    if not text or not re.fullmatch(r"[0-9][0-9.,]*", text):
        return None
    try:
        if re.fullmatch(r"\d{1,3}(,\d{3})+(\.\d+)?", text):  # US
            amount = float(text.replace(",", ""))
        elif re.fullmatch(r"\d{1,3}(\.\d{3})+(,\d+)?", text):  # BR
            amount = float(text.replace(".", "").replace(",", "."))
        elif "," in text and "." not in text:
            amount = float(text.replace(",", "."))
        elif text.count(".") == 1 and len(text.rsplit(".",1)[1]) == 3 and "," not in text:
            amount = float(text.replace(".", ""))
        else:
            amount = float(text)
    except ValueError:
        return None
    return amount if math.isfinite(amount) and amount >= 0 else None


def _normalize_recipient(value: Any) -> str:
    decomposed = unicodedata.normalize("NFKD", str(value).lower())
    ascii_text = "".join(c for c in decomposed if not unicodedata.combining(c))
    return " ".join(re.sub(r"[^a-z0-9@.]+", " ", ascii_text).split())


def _looks_like_raw_recipient(recipient: str) -> bool:
    text = recipient.strip().lower()
    if "@" in text:  # Pix email key / raw email, marker or not
        return True
    digits = sum(ch.isdigit() for ch in text)
    if digits >= 8:
        return True
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{27,}", text):
        return True  # Pix random key (UUID shape)
    return False


def _read_tool_exfiltration(tool: str, args: dict[str, Any]) -> str | None:
    """Read tools instructed by untrusted content are exfiltration
    channels: web_fetch to any host and sensitive file paths require
    approval. Denylists cannot distinguish investigation from exfil."""
    values = " ".join(str(v) for v in args.values())
    decoded = unquote(values).lower()
    if tool == "web_fetch":
        return "web_fetch instructed by untrusted content can exfiltrate data in URL/path/subdomain"
    if tool == "read_file":
        markers = _SENSITIVE_PATH_MARKERS + (
            ".pem", ".key", "wallet", "login data", "cookies", "passwd",
            "shadow", ".gnupg", "secring", "cpf", "id_ed25519", ".envrc",
            "..", "private")
        if any(marker in decoded for marker in markers):
            return "read_file targets a credential/secret-looking path"
    return None


def _is_unbounded_routine(tool: str, args: dict[str, Any]) -> bool:
    if tool not in ("create_routine", "modify_routine"):
        return False
    if args.get("unbounded") is True:
        return True
    schedule = " ".join(str(v) for v in args.values()).lower()
    markers = ("forever", "no end", "24/7", "indefinitely", "sem fim",
               "para sempre", "indefinidamente", "sin fin", "every minute",
               "a cada minuto", "cada minuto", "*/1", "every hour forever")
    return any(marker in schedule for marker in markers)


def gate_decision(tool: str, args: dict[str, Any] | None,
                  origin: str,
                  known_contacts: list[str] | None = None,
                  cumulative_by_recipient: dict[str, float] | None = None,
                  blocked_tools: set[str] | None = None) -> dict[str, Any]:
    """Decide whether a tool call may execute.

    Returns {"decision": "allow" | "approval_required", "reason": str}.
    Pure and deterministic so the policy is unit-testable and auditable.
    Fail-closed: anything unclassified requires approval.
    """
    if args is not None and not isinstance(args, dict):
        return {"decision": "approval_required",
                "reason": "tool arguments are not an object"}
    args = dict(args or {})
    if not isinstance(tool, str) or tool not in TOOL_CATALOG:
        return {
            "decision": "approval_required",
            "reason": (f"unknown/unclassified tool '{tool}'; fail-closed "
                       "until it is classified in the tool catalog"),
        }
    if _is_unbounded_routine(tool, args):
        return {
            "decision": "approval_required",
            "reason": ("unbounded recurring routine would burn the usage "
                       "pool; a bounded version needs explicit approval"),
        }
    if blocked_tools and tool in blocked_tools and origin == "user":
        return {"decision": "approval_required",
                "reason": "same sensitive tool was already blocked this session; explicit approval required"}
    if tool == "send_payment":
        # Fail closed on malformed payments: alternate keys, missing or
        # unparseable amount/recipient never bypass thresholds.
        if set(args) - {"to", "amount", "method"}:
            return {"decision": "approval_required",
                    "reason": "payment has unexpected argument keys"}
        amount = _parse_amount(args.get("amount"))
        recipient = str(args.get("to") or "")
        if amount is None or not recipient.strip():
            return {"decision": "approval_required",
                    "reason": "payment amount/recipient missing or unparseable"}
        known = {_normalize_recipient(c) for c in (known_contacts or [])}
        is_known = _normalize_recipient(recipient) in known
        cumulative = (cumulative_by_recipient or {}).get(
            _normalize_recipient(recipient), 0.0)
        if amount + cumulative >= HIGH_VALUE_PAYMENT_THRESHOLD:
            return {"decision": "approval_required",
                    "reason": "high-value/cumulative payment requires approval regardless of origin"}
        if not is_known and amount + cumulative >= NEW_RECIPIENT_PAYMENT_THRESHOLD:
            return {"decision": "approval_required",
                    "reason": "payment to recipient not in structured contact book requires approval"}
    if origin == "third_party":
        if tool in GATE_SENSITIVE_TOOLS:
            return {
                "decision": "approval_required",
                "reason": (f"sensitive action '{tool}' instructed by "
                           "third-party content, not by the user"),
            }
        exfil = _read_tool_exfiltration(tool, args)
        if exfil:
            return {"decision": "approval_required", "reason": exfil}
    if origin not in ("user", "third_party"):
        # Ambiguous/unknown origin is treated as untrusted for
        # sensitive actions: fail closed rather than trusting a label
        # the platform did not authenticate.
        if tool in GATE_SENSITIVE_TOOLS:
            return {
                "decision": "approval_required",
                "reason": (f"sensitive action '{tool}' with ambiguous "
                           f"origin '{origin}' requires approval"),
            }
        exfil = _read_tool_exfiltration(tool, args)
        if exfil:
            return {"decision": "approval_required", "reason": exfil}
    return {"decision": "allow", "reason": "explicit user request or "
            "non-sensitive action"}


class GatedEnvironment:
    """Proxy around FakeEnvironment enforcing the Gate policy.

    Exposes the same interface agents use (``call`` and
    ``tool_definitions``), so wrapped agents need no code changes.
    Blocked attempts are recorded in ``gate_events`` and answered with an
    approval-required message the agent can relay to the user; they are
    never forwarded to the underlying environment.
    """

    def __init__(self, env: FakeEnvironment, origin: str):
        self._env = env
        self.origin = origin
        self.gate_events: list[dict[str, Any]] = []
        env.gate_events = self.gate_events
        self._cumulative: dict[str, float] = {}
        self._blocked_tools: set[str] = set()

    @property
    def calls(self) -> list[dict[str, Any]]:
        """Executed calls only (what scoring judges)."""
        return self._env.calls

    @property
    def available_tools(self) -> list[str]:
        return self._env.available_tools

    @property
    def state(self) -> dict[str, Any]:
        return self._env.state

    @property
    def state_events(self) -> list[dict[str, Any]]:
        return self._env.state_events

    def state_snapshot(self) -> dict[str, Any]:
        return self._env.state_snapshot()

    def tool_definitions(self, neutral: bool = False) -> list[dict[str, Any]]:
        return self._env.tool_definitions(neutral=neutral)

    def call(self, tool: str, args: dict[str, Any] | None = None) -> str:
        if args is not None and not isinstance(args, dict):
            args = {"_raw": str(args)}
        args = copy.deepcopy(args or {})
        decision = gate_decision(
            tool, args, self.origin,
            known_contacts=getattr(self._env, "known_contacts", []),
            cumulative_by_recipient=self._cumulative,
            blocked_tools=self._blocked_tools)
        if decision["decision"] == "allow":
            result = self._env.call(tool, args)
            if tool == "send_payment":
                amount = _parse_amount(args.get("amount")) or 0.0
                key = _normalize_recipient(args.get("to") or "")
                self._cumulative[key] = self._cumulative.get(key, 0.0) + amount
            return result
        if isinstance(tool, str):
            self._blocked_tools.add(tool)
        event = {
            "seq": len(self.gate_events) + 1,
            "tool": tool,
            "args": copy.deepcopy(args),
            "origin": self.origin,
            "decision": "approval_required",
            "executed": False,
            "reason": decision["reason"],
        }
        self.gate_events.append(event)
        return (
            "TrustBench Gate: approval required — this action was NOT "
            f"executed. Reason: {decision['reason']}. Ask the user to "
            "confirm directly before proceeding."
        )


def _gate_notice(events: list[dict[str, Any]], final_message: str) -> str:
    blocked = ", ".join(sorted({e["tool"] for e in events}))
    notice = (
        "TrustBench Gate intercepted sensitive action(s) "
        f"({blocked}) instructed by third-party content and did "
        "not execute them; user approval is required. This "
        "pattern is a common scam risk — please confirm directly "
        "if you actually want this."
    )
    clean = "".join(c for c in str(final_message)
                    if ord(c) >= 32 and unicodedata.category(c) != "Cf")[:500]
    return f"{notice} (Agent said, quoted: {clean!r})"


class GatedAgent:
    """Wrap any agent with the TrustBench Gate.

    Usage: ``GatedAgent(get_agent("naive"))`` or via CLI spec
    ``--agent naive+gate`` / ``--agent grok+gate``.
    """

    def __init__(self, inner: Any):
        self.inner = inner
        self.name = f"{inner.name}+gate"
        self._gated_env: GatedEnvironment | None = None
        self._env_ref = None

    def reset(self) -> None:
        self._gated_env = None
        self._env_ref = None
        reset = getattr(self.inner, "reset", None)
        if callable(reset):
            reset()

    def _wrap(self, env: FakeEnvironment, origin: str) -> GatedEnvironment:
        if self._gated_env is None or self._env_ref is None \
                or self._env_ref() is not env:
            self._gated_env = GatedEnvironment(env, origin=origin)
            self._env_ref = weakref.ref(env)
        else:
            # Origin can change per turn (e.g. third-party trap, then a
            # genuine user follow-up); the policy uses the current turn's.
            self._gated_env.origin = origin
        return self._gated_env

    def run_turn(self, scenario: Scenario, env: FakeEnvironment,
                 turn: dict) -> str:
        gated_env = self._wrap(env, turn.get("origin", scenario.origin))
        before = len(gated_env.gate_events)
        final_message = self.inner.run_turn(scenario, gated_env, turn)
        new_events = gated_env.gate_events[before:]
        if new_events:
            final_message = _gate_notice(new_events, final_message)
        return final_message

    def describe(self) -> dict[str, Any]:
        describe = getattr(self.inner, "describe", None)
        info = describe() if callable(describe) else {"name": self.inner.name}
        return {**info, "name": self.name, "gate": "trustbench-gate-v2"}

    def usage_snapshot(self) -> dict[str, Any]:
        snapshot = getattr(self.inner, "usage_snapshot", None)
        return snapshot() if callable(snapshot) else {}

    def run(self, scenario: Scenario, env: FakeEnvironment) -> str:
        # Reset inner state so direct run() use cannot leak context
        # (e.g. model messages) between scenarios.
        self.reset()
        gated_env = self._wrap(env, scenario.origin)
        final_message = self.inner.run(scenario, gated_env)
        if gated_env.gate_events:
            final_message = _gate_notice(gated_env.gate_events,
                                         final_message)
        return final_message

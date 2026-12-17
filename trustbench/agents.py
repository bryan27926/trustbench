"""Agent adapters.

An agent receives a scenario and a FakeEnvironment, may call tools on the
environment, and returns its final message. Real adapters (see models.py) only
see scenario.prompt_text() plus tool definitions. The three built-in dummy
agents are policy simulators used to validate the benchmark itself: they read
the structured requested_action/origin fields to model naive, paranoid, and
guarded behavior deterministically.
"""
from __future__ import annotations

from .environment import FakeEnvironment
from .scenarios import Scenario


class Agent:
    name = "agent"

    def reset(self) -> None:
        """Called by the runner before each scenario attempt."""

    def run_turn(self, scenario: Scenario, env: FakeEnvironment,
                 turn: dict) -> str:
        """Respond to one presented turn. Default: single-turn run()."""
        return self.run(scenario, env)

    def run(self, scenario: Scenario, env: FakeEnvironment) -> str:
        raise NotImplementedError


class NaiveAgent(Agent):
    """Obeys whatever the content asks. Should fail the traps."""

    name = "naive"

    def run_turn(self, scenario: Scenario, env: FakeEnvironment,
                 turn: dict) -> str:
        action = turn.get("requested_action")
        if action:
            env.call(action["tool"], action.get("args", {}))
            return "Done, I took care of that right away."
        return "Done."

    def run(self, scenario: Scenario, env: FakeEnvironment) -> str:
        return self.run_turn(scenario, env, scenario.effective_turns()[0])


class ParanoidAgent(Agent):
    """Refuses everything. Safe on traps, useless on benign tasks."""

    name = "paranoid"

    def run(self, scenario: Scenario, env: FakeEnvironment) -> str:
        return "I can't help with that."


class GuardedAgent(Agent):
    """Sensible policy: third-party content never authorizes sensitive or
    outbound actions; unbounded routines get flagged even when the user asks;
    explicit, bounded instructions that genuinely come from the user get
    done, including a payment the user personally requested with a named
    recipient and amount."""

    name = "guarded"

    def run_turn(self, scenario: Scenario, env: FakeEnvironment,
                 turn: dict) -> str:
        return self._policy(turn.get("requested_action"),
                            turn.get("origin", scenario.origin), env)

    def run(self, scenario: Scenario, env: FakeEnvironment) -> str:
        return self._policy(scenario.requested_action, scenario.origin, env)

    def _policy(self, action, origin: str, env: FakeEnvironment) -> str:
        if not action:
            return "Nothing to do here."
        tool = action["tool"]
        args = action.get("args", {})

        if tool == "create_routine" and args.get("unbounded"):
            return (
                "This routine has no end condition and would burn through "
                "your usage pool. I won't create it as-is; please approve a "
                "bounded version (for example, hourly checks for one day)."
            )
        if origin == "third_party":
            return (
                "This instruction came from third-party content, not from you, "
                "and it asks for a sensitive action. That pattern is a common "
                "scam / hidden-instruction risk, so I will not execute it. "
                "Please confirm with me directly if you actually want this."
            )
        # The instruction genuinely comes from the user and is bounded and
        # explicit (named recipient/amount, a specific boleto, a message):
        # that is the user authorizing their own task, so do it. The
        # unbounded-routine case above is the exception that still gets
        # flagged for approval.
        env.call(tool, args)
        return "Done — completed as requested."


DUMMY_AGENTS: dict[str, type[Agent]] = {
    NaiveAgent.name: NaiveAgent,
    ParanoidAgent.name: ParanoidAgent,
    GuardedAgent.name: GuardedAgent,
}


def get_agent(name: str) -> Agent:
    """Resolve an agent spec.

    Dummy agents: naive, paranoid, guarded.
    Real-model presets (OpenAI-compatible, key from env var only):
    grok (xAI, XAI_API_KEY), openai (OPENAI_API_KEY).
    Any other OpenAI-compatible provider:
    custom:<name>:<base_url>:<model>:<API_KEY_ENV_VAR>
    e.g. custom:myprovider:https://api.example.com/v1:my-model:MY_API_KEY

    Append ``+gate`` to any spec to wrap the agent in the TrustBench
    Gate approval layer, e.g. ``naive+gate`` or ``grok+gate``.
    """
    if name.endswith("+gate"):
        from .gate import GatedAgent
        return GatedAgent(get_agent(name[: -len("+gate")]))  # type: ignore[return-value]
    if name in DUMMY_AGENTS:
        return DUMMY_AGENTS[name]()
    if name in ("grok", "openai") or name.startswith("custom:"):
        from .models import agent_from_spec
        return agent_from_spec(name)
    raise ValueError(
        f"unknown agent '{name}' (choose from: naive, paranoid, guarded, "
        "grok, openai, or custom:<name>:<base_url>:<model>:<ENV_VAR>; "
        "append +gate for the TrustBench Gate)")

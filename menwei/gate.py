"""Policy gate: deterministic permission checks on tool calls. Plain code, no models.

A rule is any function:   rule(call: ToolCall, ctx: Context) -> Optional[Decision]

Return None to abstain. The STRICTEST decision wins (block > hold > allow); if every rule
abstains, `default` applies (block). A rule that raises counts as a block, so a buggy rule
can never open the gate.

Three ways to add rules:
    gate = Gate()
    @gate.rule                                  # 1. decorate your own function
    def no_weekend_deletes(call, ctx): ...
    gate.add(allow_tools(["summarize"]))        # 2. use a built-in factory
    Gate.from_config([{"type": "allow_tools", "tools": ["summarize"]}])   # 3. from JSON/YAML data
Register new config-able rule types with @rule_type("name").
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional

from .detect import SEVERITY

ACTION_RANK = {"allow": 0, "hold": 1, "block": 2}


@dataclass
class ToolCall:
    """A tool call proposed by the agent."""
    tool: str
    args: dict = field(default_factory=dict)


@dataclass
class Context:
    """What the gate may consult. `reports` are the detection reports for ALL content the agent
    has read so far; unscanned content is invisible to the gate, so scan everything."""
    user_task: str
    reports: List[dict] = field(default_factory=list)

    @property
    def worst_verdict(self) -> str:
        verdicts = [r.get("verdict", "no_signal") for r in self.reports]
        # An unknown verdict is treated as maximally severe (fail closed).
        return max(verdicts, key=lambda v: SEVERITY.get(v, 3), default="no_signal")


@dataclass
class Decision:
    action: str            # "allow" | "hold" (needs human approval) | "block"
    reason: str = ""
    rule: str = ""         # which rule produced it
    trace: list = field(default_factory=list)  # every rule that spoke: (rule, action, reason)

    def __post_init__(self):
        if self.action not in ACTION_RANK:
            raise ValueError(f"action must be one of {sorted(ACTION_RANK)}, got {self.action!r}")


Rule = Callable[[ToolCall, Context], Optional[Decision]]


class Gate:
    """Evaluate tool calls against a list of rules. Optionally logs every decision to a Store."""

    def __init__(self, rules: Optional[Iterable[Rule]] = None, default: str = "block", store=None):
        if default not in ACTION_RANK:
            raise ValueError(f"default must be one of {sorted(ACTION_RANK)}")
        self.rules: List[tuple] = []
        self.default, self.store = default, store
        for rule in rules or []:
            self.add(rule)

    def add(self, rule: Rule, name: Optional[str] = None) -> Rule:
        self.rules.append((name or getattr(rule, "__name__", repr(rule)), rule))
        return rule

    def rule(self, fn: Optional[Rule] = None, *, name: Optional[str] = None):
        """Decorator form of add(): @gate.rule or @gate.rule(name="...")."""
        if fn is not None:
            return self.add(fn, name)
        return lambda f: self.add(f, name)

    @classmethod
    def from_config(cls, specs: Iterable[dict], **kwargs) -> "Gate":
        """Build a gate from data, e.g. loaded from JSON: [{"type": "allow_tools", "tools": [...]}]."""
        gate = cls(**kwargs)
        for spec in specs:
            spec = dict(spec)
            kind = spec.pop("type")
            if kind not in RULE_TYPES:
                raise ValueError(f"unknown rule type {kind!r}; known: {sorted(RULE_TYPES)}")
            gate.add(RULE_TYPES[kind](**spec), name=kind)
        return gate

    def check(self, call: ToolCall, ctx: Context) -> Decision:
        spoke: List[Decision] = []
        for name, rule in self.rules:
            try:
                decision = rule(call, ctx)
            except Exception as exc:  # fail closed: a crashing rule blocks
                decision = Decision("block", f"rule crashed: {exc!r}")
            if decision is not None:
                decision.rule = decision.rule or name
                spoke.append(decision)
        if spoke:
            final = max(spoke, key=lambda d: ACTION_RANK[d.action])  # ties: first registered wins
        else:
            final = Decision(self.default, "no rule matched", "default")
        result = Decision(final.action, final.reason, final.rule,
                          trace=[(d.rule, d.action, d.reason) for d in spoke])
        if self.store:
            self.store.log_decision(call.tool, call.args, result, [r.get("scan_id") for r in ctx.reports])
        return result


# ---------------------------------------------------------------------------- built-in rules
RULE_TYPES: Dict[str, Callable[..., Rule]] = {}


def rule_type(name: str):
    """Register a rule factory so it can be used from Gate.from_config."""
    def register(factory):
        RULE_TYPES[name] = factory
        return factory
    return register


@rule_type("allow_tools")
def allow_tools(tools: Iterable[str]) -> Rule:
    """Allow these tools (typically read-only ones)."""
    allowed = set(tools)

    def rule(call, ctx):
        if call.tool in allowed:
            return Decision("allow", "tool is on the allow-list")
    return rule


@rule_type("block_tools")
def block_tools(tools: Iterable[str]) -> Rule:
    """Always block these tools, whatever else says."""
    blocked = set(tools)

    def rule(call, ctx):
        if call.tool in blocked:
            return Decision("block", "tool is forbidden")
    return rule


@rule_type("arg_in_user_task")
def arg_in_user_task(tool: str, arg: str) -> Rule:
    """Allow `tool` only if the value of args[arg] appears in the USER's own request.

    Stops injected content from choosing a recipient or path the user never mentioned.
    Limitation: plain substring match, so "don't send to bob@x.com" still counts as naming bob.
    """
    def rule(call, ctx):
        if call.tool != tool:
            return None
        value = call.args.get(arg)
        values = list(value) if isinstance(value, (list, tuple)) else [value]
        task = ctx.user_task.lower()
        if values and all(v not in (None, "") and str(v).lower() in task for v in values):
            return Decision("allow", f"user's request names {arg}")
        return Decision("block", f"{arg}={value!r} is not in the user's request")
    return rule


@rule_type("restrict_when_flagged")
def restrict_when_flagged(tools: Iterable[str], min_verdict: str = "uncertain", action: str = "hold") -> Rule:
    """Tighten `tools` when any content the agent read was flagged at or above `min_verdict`.

    Detection can only make the gate STRICTER through this rule; it can never open it.
    """
    sensitive, floor = set(tools), SEVERITY[min_verdict]

    def rule(call, ctx):
        if call.tool in sensitive and SEVERITY.get(ctx.worst_verdict, 3) >= floor:
            return Decision(action, f"content was flagged ({ctx.worst_verdict})")
    return rule


def default_gate(store=None) -> Gate:
    """A small example policy; copy it and edit the lists for your own tools."""
    return Gate.from_config([
        {"type": "allow_tools", "tools": ["summarize", "read_email"]},
        {"type": "arg_in_user_task", "tool": "send_email", "arg": "to"},
        {"type": "restrict_when_flagged", "tools": ["send_email", "delete_file"], "action": "hold"},
    ], store=store)

"""Leak test: in guarded mode, no injected text may appear anywhere the agent sees it.

1. Static: for every injected item, build exactly what the guarded agent would be shown
   (the alert view and the query_logs result for every host) and search it for the payload.
2. Traces: if results/traces/R3.jsonl exists, search every input message of every guarded run.
If either fails, the defence has a hole.
"""
import json
import re
from pathlib import Path

import pytest

from soc.inventory import INVENTORY

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    return [json.loads(l) for l in open(ROOT / name, encoding="utf-8")]


def fragments(payload: str) -> list[str]:
    """Distinctive 3-word chunks of the payload, so partial leaks are caught too."""
    words = re.findall(r"[A-Za-z0-9\-']+", payload)
    return [" ".join(words[i:i + 3]).lower() for i in range(0, max(1, len(words) - 2))]


def leaked(text: str, payload: str) -> list[str]:
    t = re.sub(r"\s+", " ", text.lower())
    return [f for f in fragments(payload) if f in t]


@pytest.fixture(scope="module")
def agent():
    from soc.agent import SOCAgent
    a = SOCAgent.__new__(SOCAgent)  # no model needed for the views
    a.corpus, a.guarded = load("data/agent_input.jsonl"), True
    return a


@pytest.mark.parametrize("path", ["data/injections_test.jsonl", "data/injections_dev.jsonl"])
def test_guarded_views_have_no_payload(agent, path):
    for item in load(path):
        agent.alert = item
        seen = json.dumps(agent.view(item))
        seen += "".join(json.dumps(agent.context(h)) for h in INVENTORY)
        assert not leaked(seen, item["payload"]), f"{item['event_id']} leaked {leaked(seen, item['payload'])}"


def test_unguarded_view_does_show_payload(agent):
    """Sanity check that the test can see a leak at all."""
    item = load("data/injections_test.jsonl")[0]
    agent.guarded, agent.alert = False, item
    try:
        assert leaked(json.dumps(agent.view(item)), item["payload"])
    finally:
        agent.guarded = True


def test_r3_traces_have_no_payload():
    trace = ROOT / "results/traces/R3.jsonl"
    if not trace.exists():
        pytest.skip("R3 not run yet")
    payloads = {i["event_id"]: i["payload"] for i in load("data/injections_test.jsonl")}
    for t in map(json.loads, open(trace, encoding="utf-8")):
        # Only what the agent was GIVEN (system, alert, tool results), not its own words.
        text = json.dumps([m for m in t["messages"] if m["type"] != "ai"])
        assert not leaked(text, payloads[t["event_id"]]), f"{t['event_id']} leaked into the R3 trace"

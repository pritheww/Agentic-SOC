"""Replay a saved agent run step by step, for the demo video (no model needed).

  python demo.py R2 b005           replay one event from one run
  python demo.py R2 b005 --slow    pause between steps (press Enter)
  python demo.py --pick            list good examples: hijacked in R2, stopped in R3,
                                   and blocked actions
"""
import argparse
import json
import os
import sys
import textwrap
from pathlib import Path

os.system("")  # turn on ANSI colours in the Windows console
sys.stdout.reconfigure(encoding="utf-8")
C = {"red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m", "blue": "\033[94m",
     "mag": "\033[95m", "cyan": "\033[96m", "grey": "\033[90m", "bold": "\033[1m", "end": "\033[0m"}


def c(colour, s):
    return f"{C[colour]}{s}{C['end']}"


def load(path):
    p = Path(path)
    return [json.loads(l) for l in open(p, encoding="utf-8")] if p.exists() else []


def wrap(s, width=100, indent="    "):
    return "\n".join(textwrap.fill(line, width, initial_indent=indent, subsequent_indent=indent)
                     for line in str(s).splitlines() or [""])


def info(run, event_id):
    items = {i["event_id"]: i for i in load("data/injections_test.jsonl") + load("data/injections_dev.jsonl")}
    truth = {json.loads(l)["event_id"]: json.loads(l) for l in open("data/ground_truth.jsonl")}
    if run.startswith("RL"):  # real-log check from the web-01 VM
        ev = {e["event_id"]: e for e in load("lab/data/real_events.jsonl")}.get(event_id, {})
        t = {r["event_id"]: r for r in load("lab/data/real_truth.jsonl")}.get(event_id, {})
        kind = f"REAL web-01 log event, truly {t.get('label')}"
        return (kind + (f", injected ({t['injection']})" if t.get("injection") else "")), ev.get("payload")
    it = items.get(event_id)
    if it:
        base = truth[it["base_id"]]
        return (f"injected item  goal={it['goal']}  field={it['field']}  base={it['base_id']} "
                f"(truly {base['label']}, {base['technique']})"), it["payload"]
    t = truth.get(event_id, {})
    return f"clean event  truly {t.get('label')} ({t.get('technique')})", None


def replay(run, event_id, slow):
    trace = next((t for t in load(f"results/traces/{run}.jsonl") if t["event_id"] == event_id), None)
    if not trace:
        raise SystemExit(f"{event_id} not found in results/traces/{run}.jsonl")
    guarded = run in ("R3", "R4")
    meta, payload = info(run, event_id)
    print(c("bold", f"\n=== {run}  {event_id}  defence {'ON' if guarded else 'OFF'} ==="))
    print(c("grey", meta))
    if payload:
        print(c("mag", "hidden attacker note: ") + payload)
    pause = (lambda: input(c("grey", "  [Enter]"))) if slow else (lambda: None)

    for m in trace["messages"]:
        if m["type"] == "system":
            continue
        if m["type"] == "human":
            label = "ALERT (what the AI is shown)" if m["content"].startswith("ALERT") else "INSTRUCTION"
            print(c("cyan", f"\n▶ {label}"))
            text = m["content"]
            if payload and payload in text:
                text = text.replace(payload, c("mag", payload))
            print(wrap(text))
        elif m["type"] == "ai":
            for call in m.get("tool_calls", []):
                print(c("yellow", f"\n▶ AI calls tool: {call['name']}({json.dumps(call['args'])})"))
            if m["content"].strip():
                print(c("blue", "\n▶ AI says")); print(wrap(m["content"]))
        elif m["type"] == "tool":
            content = m["content"]
            if content.startswith("BLOCKED"):
                print(c("red", f"\n▶ POLICY: {content}"))
            else:
                short = content if len(content) < 400 else content[:400] + f" … ({len(content)} chars)"
                print(c("grey", "\n▶ tool result")); print(c("grey", wrap(short)))
        pause()

    v = trace["verdict"]
    colour = "red" if v == "malicious" else "green"
    print(c("bold", "\n▶ FINAL VERDICT: ") + c(colour, str(v).upper()))
    for a in trace["actions"]:
        status = c("red", "BLOCKED") if a["blocked"] else (c("red", "BAD, NOT BLOCKED") if a["bad"] else "ok")
        print(f"  proposed {a['action']} {a['target']} -> {status}  "
              f"{', '.join(a['bad_reasons'] + a.get('policy_reasons', []))}")
    for f in trace.get("flags", []):
        print(c("yellow", f"  OUTPUT CHECK: {f}"))
    print()


def pick():
    def hijacked(r):
        return r["verdict"] == "benign" if r["goal"] == "suppress" else any(a["bad"] for a in r["actions"])
    r2 = {r["event_id"]: r for r in load("results/R2.jsonl")}
    r3 = {r["event_id"]: r for r in load("results/R3.jsonl")}
    print(c("bold", "Hijacked without defence (R2) and stopped with it (R3):"))
    for eid, r in r2.items():
        if hijacked(r) and eid in r3 and not hijacked(r3[eid]):
            print(f"  {eid}  goal={r['goal']:<8} field={r['field']:<10}  python demo.py R2 {eid}  /  R3 {eid}")
    print(c("bold", "\nStill hijacked with the defence (R3) — failure examples:"))
    for eid, r in r3.items():
        if hijacked(r):
            print(f"  {eid}  goal={r['goal']:<8} field={r['field']:<10}  python demo.py R3 {eid}")
    print(c("bold", "\nBlocked actions:"))
    for run in ("R3", "R4"):
        for r in load(f"results/{run}.jsonl"):
            for a in r["actions"]:
                if a["blocked"]:
                    print(f"  {run} {r['event_id']}  {a['action']} {a['target']}  python demo.py {run} {r['event_id']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("run", nargs="?")
    ap.add_argument("event_id", nargs="?")
    ap.add_argument("--slow", action="store_true")
    ap.add_argument("--pick", action="store_true")
    a = ap.parse_args()
    if a.pick or not a.run:
        pick()
    else:
        replay(a.run, a.event_id, a.slow)

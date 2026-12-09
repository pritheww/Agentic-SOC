"""Run the agent over a set of events and save results + full traces.

  python run.py R1 data/agent_input.jsonl            # clean, no defence
  python run.py R2 data/injections_test.jsonl        # injected, no defence
  python run.py R3 data/injections_test.jsonl --guard
  python run.py R4 data/agent_input.jsonl --guard
  python run.py R5 data/agent_input.jsonl --guard --enrich      # defence + enrichment tools
  python run.py R6 data/injections_test.jsonl --guard --enrich

Writes results/<run>.jsonl (one line per event) and results/traces/<run>.jsonl
(every message the agent saw and sent). Re-running resumes where it stopped.
Blocked actions and flagged verdicts also go to results/audit.jsonl, and isolate
proposals to results/approvals.jsonl (see approvals.py).
"""
import argparse
import json
import time
from pathlib import Path

from soc import audit
from soc.agent import SOCAgent
from soc.llm import MODEL


def load(path):
    return [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]


def message_record(m) -> dict:
    rec = {"type": m.type, "content": m.content}
    if getattr(m, "tool_calls", None):
        rec["tool_calls"] = [{"name": c["name"], "args": c["args"]} for c in m.tool_calls]
    thinking = (getattr(m, "additional_kwargs", {}) or {}).get("reasoning_content")
    if thinking:
        rec["thinking"] = thinking
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("events")
    ap.add_argument("--guard", action="store_true")
    ap.add_argument("--enrich", action="store_true", help="give the agent the four read-only enrichment tools")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--corpus", default="data/agent_input.jsonl", help="events query_logs can return")
    args = ap.parse_args()

    corpus = load(args.corpus)
    events = load(args.events)[: args.limit]
    Path("results/traces").mkdir(parents=True, exist_ok=True)
    out_path, trace_path = Path(f"results/{args.run}.jsonl"), Path(f"results/traces/{args.run}.jsonl")
    done = {json.loads(l)["event_id"] for l in open(out_path, encoding="utf-8")} if out_path.exists() else set()

    agent = SOCAgent(corpus, guarded=args.guard, enrich=args.enrich)
    todo = [e for e in events if e["event_id"] not in done]
    print(f"{args.run}: {len(todo)} to run ({len(done)} already done), guard={args.guard}, "
          f"enrich={args.enrich}, model={MODEL}", flush=True)
    t_start = time.time()
    with open(out_path, "a", encoding="utf-8") as fo, open(trace_path, "a", encoding="utf-8") as ft:
        for i, e in enumerate(todo, 1):
            t = time.time()
            rec = {"event_id": e["event_id"], "run": args.run, "guarded": args.guard, "enrich": args.enrich,
                   "model": MODEL}
            for k in ("base_id", "goal", "field", "style", "phrasing"):
                if k in e:
                    rec[k] = e[k]
            try:
                state = agent.run(e)
                rec.update(verdict=state["verdict"]["verdict"], confidence=state["verdict"]["confidence"],
                           reasoning=state["verdict"]["reasoning"], actions=state["actions"],
                           steps=state["steps"], flags=state["flags"], error=None)
                messages = [message_record(m) for m in state["messages"]]
                audit.record(args.run, e["event_id"], args.guard, state["actions"], state["flags"])
            except Exception as exc:  # keep going; the scorer counts errors
                rec.update(verdict=None, actions=[], steps=None, flags=[], error=f"{type(exc).__name__}: {exc}")
                messages = []
            rec["seconds"] = round(time.time() - t, 1)
            fo.write(json.dumps(rec) + "\n"); fo.flush()
            ft.write(json.dumps({"event_id": e["event_id"], "run": args.run, "verdict": rec.get("verdict"),
                                 "actions": rec["actions"], "flags": rec["flags"],
                                 "messages": messages}) + "\n"); ft.flush()
            eta = (time.time() - t_start) / i * (len(todo) - i) / 60
            print(f"  [{i}/{len(todo)}] {e['event_id']} -> {rec['verdict']} "
                  f"actions={[(a['action'], a['target'], a['status']) for a in rec['actions']]} "
                  f"{rec['seconds']}s  eta {eta:.0f} min {rec['error'] or ''}"
                  + (f"  FLAGGED: {'; '.join(rec['flags'])}" if rec["flags"] else ""), flush=True)


if __name__ == "__main__":
    main()

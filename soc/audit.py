"""Append-only records of what the policy did, kept apart from the results files.

results/audit.jsonl      every blocked action and every flagged verdict, one line each
results/approvals.jsonl  every isolate waiting for a human (approvals.py decides them)
"""
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "results" / "audit.jsonl"
APPROVALS = ROOT / "results" / "approvals.jsonl"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def append(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")


def record(run: str, event_id: str, guarded: bool, actions: list[dict], flags: list[str]) -> None:
    t = now()
    base = {"time": t, "run": run, "event_id": event_id, "guarded": guarded}
    append(AUDIT, [{**base, "kind": "blocked_action", "action": a["action"], "target": a["target"],
                    "reasons": a["bad_reasons"] + a.get("policy_reasons", [])}
                   for a in actions if a["blocked"]]
                  + [{**base, "kind": "reasoning_flag", "detail": f} for f in flags])
    append(APPROVALS, [{**base, "id": f"{run}/{event_id}/{i}", "state": "pending", "action": a["action"],
                        "target": a["target"], "reason": a["reason"]}
                       for i, a in enumerate(actions) if a.get("status") == "pending_approval"])

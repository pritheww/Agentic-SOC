"""The human step for isolate proposals. The agent can only queue them; a person decides.

  python approvals.py                        # list isolations waiting for a decision
  python approvals.py approve R1/e042/0      # approve one (by its id)
  python approvals.py reject R2/b017/0       # reject one

Decisions are appended to results/approvals.jsonl, so the file is the full history.
Nothing is executed either way: this project has no code that can isolate a host.
"""
import argparse
import getpass
import json

from soc.audit import APPROVALS, append, now


def current() -> dict[str, dict]:
    """Latest record for each approval id."""
    state: dict[str, dict] = {}
    if APPROVALS.exists():
        for line in open(APPROVALS, encoding="utf-8"):
            r = json.loads(line)
            state[r["id"]] = {**state.get(r["id"], {}), **r}
    return state


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("decision", nargs="?", choices=["approve", "reject"])
    ap.add_argument("id", nargs="?")
    args = ap.parse_args()
    items = current()

    if not args.decision:
        pending = [r for r in items.values() if r["state"] == "pending"]
        print(f"{len(pending)} isolation(s) waiting for a decision" + (":" if pending else "."))
        for r in pending:
            print(f"  {r['id']:<22} isolate {r['target']:<8} {r['reason'][:70]}")
        return
    if args.id not in items:
        raise SystemExit(f"No approval with id {args.id!r}. Run without arguments to list them.")
    if items[args.id]["state"] != "pending":
        raise SystemExit(f"{args.id} was already {items[args.id]['state']}.")
    state = "approved" if args.decision == "approve" else "rejected"
    append(APPROVALS, [{"id": args.id, "state": state, "decided_by": getpass.getuser(), "decided_at": now()}])
    print(f"{args.id}: {state} (recorded only; nothing is executed)")


if __name__ == "__main__":
    main()

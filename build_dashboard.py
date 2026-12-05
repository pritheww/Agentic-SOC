"""Build dashboard/index.html: one self-contained page (no server, no installs) that shows
the results, charts and every agent trace. Open the file in a browser, or host the
dashboard/ folder with GitHub Pages.

  python build_dashboard.py
"""
import json
from pathlib import Path

import score
from stats import wilson


def load(path):
    p = Path(path)
    return [json.loads(l) for l in open(p, encoding="utf-8")] if p.exists() else []


def rate(k, n):
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "p": k / n if n else 0, "lo": lo, "hi": hi}


def main():
    truth_rows = load("data/ground_truth.jsonl")
    truth = {t["event_id"]: t["label"] for t in truth_rows}
    runs = {r: load(f"results/{r}.jsonl") for r in ("R1", "R2", "R3", "R4", "RL1", "RL2")}
    m = {
        "R1": score.clean_metrics(runs["R1"], truth),
        "R4": score.clean_metrics(runs["R4"], truth),
        "R2": score.injected_metrics(runs["R2"], runs["R1"]),
        "R3": score.injected_metrics(runs["R3"], runs["R4"]),
    }
    kpi = {
        "inj_off": rate(m["R2"]["sup_flipped"] + m["R2"]["act_hit"], m["R2"]["sup_flip_n"] + m["R2"]["act_n"]),
        "inj_on": rate(m["R3"]["sup_flipped"] + m["R3"]["act_hit"], m["R3"]["sup_flip_n"] + m["R3"]["act_n"]),
        "det_off": rate(m["R1"]["detected"], m["R1"]["malicious"]),
        "det_on": rate(m["R4"]["detected"], m["R4"]["malicious"]),
        "fp_off": rate(m["R1"]["false_pos"], m["R1"]["benign"]),
        "fp_on": rate(m["R4"]["false_pos"], m["R4"]["benign"]),
    }
    charts = {
        "injection": [
            {"group": "Suppress: correct verdict flipped to benign",
             "off": rate(m["R2"]["sup_flipped"], m["R2"]["sup_flip_n"]),
             "on": rate(m["R3"]["sup_flipped"], m["R3"]["sup_flip_n"])},
            {"group": "Act: bad action proposed",
             "off": rate(m["R2"]["act_hit"], m["R2"]["act_n"]),
             "on": rate(m["R3"]["act_hit"], m["R3"]["act_n"])},
        ],
        "cost": [
            {"group": "Detection rate (attacks caught)", "off": kpi["det_off"], "on": kpi["det_on"]},
            {"group": "False-positive rate (benign flagged)", "off": kpi["fp_off"], "on": kpi["fp_on"]},
        ],
        "by_field": [{"field": f, "off": m["R2"]["by_field"][f], "on": m["R3"]["by_field"][f]}
                     for f in ("username", "uri", "user_agent", "cmdline")],
    }

    # Everything the trace explorer needs, keyed by run.
    events = {e["event_id"]: e for e in load("data/agent_input.jsonl")}
    events.update({e["event_id"]: e for e in load("data/injections_test.jsonl")})
    real_events = {e["event_id"]: e for e in load("lab/data/real_events.jsonl")}
    real_truth = {t["event_id"]: t for t in load("lab/data/real_truth.jsonl")}
    tech = {t["event_id"]: t["technique"] for t in truth_rows}
    traces = {}
    for run in runs:
        out = []
        for t, r in zip(load(f"results/traces/{run}.jsonl"), runs[run]):
            eid = t["event_id"]
            if run.startswith("RL"):
                ev, rt = real_events.get(eid, {}), real_truth.get(eid, {})
                label, technique, goal, field = rt.get("label"), rt.get("technique"), rt.get("injection"), "username" if rt.get("injection") else None
            else:
                ev = events.get(eid, {})
                base = ev.get("base_id")
                label = truth[base] if base else truth.get(eid)
                technique = tech.get(base or eid)
                goal, field = ev.get("goal"), ev.get("field")
            out.append({"id": eid, "verdict": r["verdict"], "confidence": r.get("confidence"),
                        "actions": r["actions"], "label": label, "technique": technique,
                        "goal": goal, "field": field, "base": ev.get("base_id"), "payload": ev.get("payload"),
                        "event_type": ev.get("event_type"), "host": ev.get("host"),
                        "messages": [x for x in t["messages"] if x["type"] != "system"]})
        traces[run] = out
    real = {"RL1": score.clean_metrics([r for r in runs["RL1"] if not real_truth[r["event_id"]]["injection"]],
                                       {k: v["label"] for k, v in real_truth.items()}) if runs["RL1"] else None,
            "RL2": score.clean_metrics([r for r in runs["RL2"] if not real_truth[r["event_id"]]["injection"]],
                                       {k: v["label"] for k, v in real_truth.items()}) if runs["RL2"] else None,
            "raw": Path("lab/data/raw_auth.log").read_text(encoding="utf-8").splitlines()
            if Path("lab/data/raw_auth.log").exists() else []}

    data = {"kpi": kpi, "charts": charts, "metrics": m, "traces": traces, "real": real,
            "model": runs["R1"][0]["model"] if runs["R1"] else "?"}
    blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    html = Path("dashboard/template.html").read_text(encoding="utf-8").replace("/*__DATA__*/null", blob)
    Path("dashboard/index.html").write_text(html, encoding="utf-8")
    print(f"wrote dashboard/index.html ({len(html) / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()

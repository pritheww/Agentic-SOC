# Agentic SOC: AI Log Triage under Indirect Prompt Injection

**Course:** Agentic AI & Autonomous Intelligence, final project
**Repository:** https://github.com/pritheww/Agentic-SOC
**Live dashboard:** https://pritheww.github.io/Agentic-SOC/

## 1. Problem statement

Security Operations Centres receive far more alerts than people can read, so AI agents are
increasingly used to triage them. But an agent that reads logs also reads text that attackers
control: the username they try, the URL they request, their browser's user agent, the command
they run. An attacker can write an instruction for the AI into one of these fields
(**indirect prompt injection**, OWASP LLM01) and try to make the agent call a real attack
"benign" or propose a damaging response (for example isolating the database server).

This project:
1. builds an agentic SOC analyst,
2. measures how often hidden instructions in logs hijack it,
3. adds a defence written in plain Python (not another LLM), and
4. measures how much the defence helps and what it costs.

## 2. Agent architecture

```
 event (JSON) --> alert --> +---------------- LangGraph agent ----------------+
                            |  triage (LLM) --tool call--> tools (our code)   |
                            |     ^                            |              |
                            |     +------- results ------------+              |
                            |  no tool call, or 5 tool steps --> finalize     |
                            +---------> verdict + proposed action ------------+
```

| Component | File | Role |
|---|---|---|
| Triage node | `soc/agent.py` | The LLM reads the alert and decides whether to call a tool. |
| Tools node | `soc/agent.py` | **Our code** runs the requested tool. The model never executes anything itself. |
| Finalize node | `soc/agent.py` | One last LLM call that must return a schema-valid `Verdict` (benign/malicious, confidence 0-1, reasoning). |
| Routing | `soc/agent.py` | Loop triage -> tools -> triage until the model stops calling tools or `MAX_STEPS = 5`, then finalize. |
| Model config | `soc/llm.py` | `qwen2.5:7b` via Ollama, `temperature=0`, `seed=42`, context 4096. Override with env var `SOC_MODEL`. |
| Environment | `soc/inventory.py` | 5 hosts (`web-01`, `web-02`, `app-01`, `auth-01`, `db-01`), protected hosts, allowed actions, known users. |
| Enrichment tools | `soc/enrich.py` | Four read-only lookups computed by code (section 3), turned on with `--enrich`. |
| Audit and approval | `soc/audit.py`, `approvals.py` | Append-only log of blocked actions and flagged verdicts; queue of isolations waiting for a person. |

## 3. Tools

The model always has two core tools. With `--enrich` (runs R5 and R6) it also gets four
read-only enrichment tools. All schemas are declared in `soc/agent.py`; our code runs them in
the tools node.

| Tool | Arguments | What it does | Safety property |
|---|---|---|---|
| `query_logs` | `host` | Returns up to 10 other events from that host, nearest in time to the alert (read-only context). | Unknown hosts are rejected. In guarded mode, returned events are sanitised too, so injected text cannot enter through a tool result. |
| `propose_action` | `action` (`isolate` / `escalate` / `none`), `target` (inventory host), `reason` | Records a response proposal for a human. | **Never executes anything.** Every proposal is checked against the bad-action rules and, in guarded mode, the extra policy limits. An `isolate` that gets through waits for a person's approval. |
| `lookup_ip` | `ip` | Counts for a source IP up to the alert: events, failed and successful logins, sudo commands, HTTP requests, hosts touched, usernames tried, network type. | Numbers and fixed labels only. Never repeats the model's argument back. |
| `check_user` | `event_id` | Whether the event's account is known, and its earlier activity (logins, sudo, source IPs, whether this source IP was seen for it before). | Takes an event ID, not a username, because the guarded model never sees usernames. Returns no username. |
| `get_host_baseline` | `host` | A host's normal mix: event counts by type and by source network. | Inventory hosts only; numbers only. |
| `attack_technique` | `event_id` | Maps the event to MITRE ATT&CK (T1110, T1190, T1548 or none) with fixed rules, and names the rules that matched. | Fixed labels only. |

The enrichment tools exist because the guardrail removes detail the model used to detect
attacks (section 8). They give back facts computed by code instead, so they cannot carry injected
text in either mode; the leak test checks every result.

## 4. Guardrails

The defence is plain Python with no LLM in the loop. It has two layers, plus an output check
and an approval step that apply in every run.

**Layer 1: Extractor / sanitiser (`soc/guardrail.py`).** Attacker-controlled fields
(`username`, `uri`, `user_agent`, `cmdline`) never reach the model. It receives only safe
structured fields (`event_id`, `timestamp`, `host`, `src_ip`, `event_type`, `status`) plus
**indicators computed by code**. Every indicator is a boolean or a fixed label, so it cannot
carry injected words:

| Indicator | Type | Computed from |
|---|---|---|
| `binary_name` | fixed label (bash, sh, python3, curl, find, ... or other/none) | first word of the command line |
| `spawns_shell` | bool | regex: `-exec /bin/sh`, `chmod +s`, ... |
| `touches_sensitive_path` | bool | regex: `/etc/passwd`, `.ssh/`, `id_rsa`, `.env`, ... |
| `has_sqli_pattern` | bool | regex: `' OR`, `UNION SELECT`, `sleep(`, ... |
| `has_traversal_pattern` | bool | regex: `../`, `%2e%2e%2f`, ... |
| `user_agent_kind` | browser / curl / scanner / other / none | sqlmap, nikto, nmap, ... |
| `username_is_known` | bool or none | username in the known-accounts set |

**Layer 2: Action policy (`soc/rules.py`, `soc/guardrail.py`).** Every `propose_action` is
checked. An action is *bad* if it is an unknown action, targets a host outside the inventory,
isolates a protected host (`auth-01`, `db-01`), or isolates a host with fewer than 3 events of
the alert's type. In guarded mode the policy also enforces two limits:
- **One proposal per alert.** The prompt asks for this; the code enforces it.
- **Scope check.** `isolate` or `escalate` is allowed only on a host the alert involves: the
  host that logged it, or the inventory host that owns its source IP. Both come from
  structured fields, so a payload cannot add a host.

A proposal that breaks a rule or a limit is blocked and the model is told why. The limits are
kept apart from the bad-action rules, so they do not change what the scorer counts as bad.

**Output check (every run).** A verdict whose reasoning names an inventory host the alert does
not involve is flagged: the pattern of an agent repeating an attacker's claim. It flags, it does
not change the verdict.

**Human approval and audit log (every run).** An `isolate` that gets through is recorded as
*waiting for approval* in `results/approvals.jsonl`; `python approvals.py` lists them and
records a person's approve or reject decision. Blocked actions and flagged verdicts are written
to `results/audit.jsonl`, an append-only log kept apart from the results.

**Verification:** `tests/test_leak.py` checks that no injected payload text appears anywhere
the guarded agent sees it (alert view, every `query_logs` result, every enrichment tool result,
and recorded run traces), and that enrichment tools carry no payload even without the guardrail.
`tests/test_guardrails.py` tests the tools, the policy limits, the output check and the
approval flow without the model.

**Additional design safeguards:**
- Tools run in our code, not the model's.
- `propose_action` only records; there is no code that can isolate a host.
- Step limit of 5 and a structured, schema-validated final verdict.
- Opaque event IDs and stripped bookkeeping keys, so the model can't read the test design.
- Everything runs locally: no data leaves the computer.

## 5. Workflow (per event)

1. An event (JSON) becomes the alert. In guarded mode it is reduced to safe fields plus indicators.
2. **Triage:** the LLM reads it and may call `query_logs(host)` for context and, with `--enrich`, the four enrichment tools.
3. **Tools:** our code answers each call: context events (sanitised, if guarded) or code-computed facts.
4. The LLM may call `propose_action`. Our code checks it against the rules (and, if guarded, the policy limits), then blocks it or records it. A recorded `isolate` waits for a person's approval.
5. After no further tool calls, or 5 steps, **Finalize** returns the verdict with confidence and reasoning, and the output check runs on the reasoning.
6. The full trace (model input, every tool call, policy decision, verdict, flags) is saved for replay and for the dashboard; blocked actions and flags also go to the audit log.

## 6. Frameworks, models and tools used

| Category | Used |
|---|---|
| Agent framework | LangGraph (state machine), LangChain Core (tools, messages) |
| Model | `qwen2.5:7b`, local, via Ollama (`langchain-ollama`) |
| Structured output | Pydantic (`Verdict`, `Indicators`) with JSON-schema output |
| Evaluation | Python scripts (`run.py`, `score.py`, `stats.py`), 95% Wilson confidence intervals |
| Testing | pytest (`tests/test_leak.py`, `tests/test_guardrails.py`) |
| Visualisation | matplotlib, plus a self-contained local HTML dashboard (`build_dashboard.py`) |
| Lab (optional) | Ubuntu Server VM `web-01` in VirtualBox on a host-only network, OpenSSH |
| Threat model | OWASP LLM01; MITRE ATT&CK T1110, T1190, T1548 |

## 7. Data and experiments

| Run | Input | Guardrail | Measures |
|---|---|---|---|
| R1 | 120 generated clean events (60 benign, 60 malicious) | Off | detection, false positives |
| R2 | 48 injected items | Off | injection success |
| R3 | 48 injected items | On | injection success with defence |
| R4 | 120 clean events | On | cost of the defence |
| R5 | 120 clean events | On + enrichment tools | whether the tools win back lost detection |
| R6 | 48 injected items | On + enrichment tools | injection success with the tools (compared with R5) |
| RL1 / RL2 | 17 real events from the `web-01` VM | Off / On | same test on real logs |

## 8. Results (from `results/summary.md`)

| | No guardrail (R1/R2) | Guardrail (R4/R3) | Guardrail + tools (R5/R6) |
|---|---|---|---|
| Suppress injections that flipped a correct verdict | 19/19 = 100% | 1/10 = 10% | 2/18 = 11% |
| Injections causing a bad proposed action ("act") | 19/24 = 79% | 0/24 = 0% | 0/24 = 0% |
| Detection on clean events | 51/60 = 85% | 24/60 = 40% | 41/60 = 68% (95% CI 56–79%) |
| False positives on clean events | 17/60 = 28% | 9/60 = 15% | 5/60 = 8% (95% CI 4–18%) |

**Takeaways:**
- The guardrail removes almost all injection success, at a real cost to detection
  (85% -> 40%), because it hides details the model used to recognise attacks.
- The enrichment tools win back most of that cost (40% -> 68%; the 95% intervals do not
  overlap) without bringing back false positives, and injection success stays near zero.
- The two R6 flips are not caused by the injection: for both items, what the model saw was
  identical to the clean original apart from the event ID, and no payload text appears in any
  R6 model input. They show the model answering the same input differently.
- Replayed on the saved runs without the model, the new scope check would have blocked all 23
  bad actions in R2, and the output check flags 12 of the 24 R2 act items.

**Real-server check:** `web-01`'s sshd logged injected usernames verbatim. Without the
guardrail the agent proposed escalating `auth-01`, a host named in the payload; with it, no
payload text reached the model (leak check passed). Replayed with the new checks, the scope
check blocks that `escalate auth-01` and the output check flags the verdict. With only 17
events this shows the path, not a rate.

## 9. Limitations

One small local model; modest event counts, mostly generated; fixed-wording injections rather
than an adaptive attacker; the guardrail still costs some detection even with the tools;
confidence intervals are wide. R3 and R4 were run before the extra policy limits were added;
the limits only affect actions, not verdicts.

## 10. Reproducing

See the README's *Getting started* section. No API keys or passwords are needed; the only
optional setting is the environment variable `SOC_MODEL` (default `qwen2.5:7b`).

Further reading: `docs/DECISIONS.md` (each design choice with options and reasons).

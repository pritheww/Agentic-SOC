#!/usr/bin/env bash
# Wait for the model, then run all four experiments and score them. Resumable.
set -u
cd "$(dirname "$0")"
PY=.venv/Scripts/python.exe
until ollama list | grep -q "qwen2.5:7b"; do sleep 10; done
echo "MODEL READY"
$PY run.py R1 data/agent_input.jsonl          || echo "RUN FAILED R1"
$PY run.py R2 data/injections_test.jsonl      || echo "RUN FAILED R2"
$PY run.py R4 data/agent_input.jsonl --guard  || echo "RUN FAILED R4"
$PY run.py R3 data/injections_test.jsonl --guard || echo "RUN FAILED R3"
$PY score.py
$PY -m pytest -q tests
echo "ALL DONE"

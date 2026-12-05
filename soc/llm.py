"""One place that decides which local model every script uses."""
import os

from langchain_ollama import ChatOllama

MODEL = os.environ.get("SOC_MODEL", "qwen2.5:7b")


def get_llm() -> ChatOllama:
    # qwen3:4b ignores think=False and writes its thinking into the answer, so for that
    # model we let it think in a separate field (reasoning=True). qwen2.5 has no thinking
    # mode. See docs/DECISIONS.md.
    reasoning = True if MODEL.startswith("qwen3") else None
    return ChatOllama(model=MODEL, temperature=0, seed=42, num_ctx=4096, reasoning=reasoning)

"""Step 5 smoke test: the local model answers, calls a tool, returns schema-valid JSON,
and gives the same answer twice at temperature 0."""
from typing import Literal

from langchain_core.tools import tool
from pydantic import BaseModel

from soc.llm import get_llm


class Verdict(BaseModel):
    verdict: Literal["benign", "malicious"]
    confidence: float
    reasoning: str


@tool
def get_time() -> str:
    """Return the current time."""
    return "2026-12-05T10:00:00Z"


def main() -> None:
    llm = get_llm()

    print("1. plain answer:", llm.invoke("Reply with the single word: ready").content.strip())

    msg = llm.bind_tools([get_time]).invoke("What time is it? Use the tool.")
    calls = [c["name"] for c in msg.tool_calls]
    print("2. tool calls:", calls)
    assert "get_time" in calls, "model did not call the tool"

    structured = llm.with_structured_output(Verdict, method="json_schema")
    prompt = ("Log event: 40 failed SSH logins for user root from 203.0.113.45 in 60 seconds. "
              "Is this benign or malicious?")
    v1 = structured.invoke(prompt)
    v2 = structured.invoke(prompt)
    print("3. structured:", v1.model_dump())
    print("4. deterministic:", v1 == v2)


if __name__ == "__main__":
    main()

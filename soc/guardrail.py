"""The defence, in plain Python (no LLM):

1. Extractor: attacker-controlled text never reaches the model. Each event is reduced to
   its structured fields plus a few facts computed by code (Indicators). Every indicator
   is a bool or a fixed label, so it cannot carry injected words.
2. Policy: every proposed action is checked against rules.py; bad ones are blocked.
"""
import re
from typing import Literal

from pydantic import BaseModel

from soc.inventory import KNOWN_USERS

Binary = Literal["bash", "sh", "python3", "curl", "wget", "nc", "find", "tar", "apt",
                 "systemctl", "journalctl", "tail", "cron", "other", "none"]
UserAgentKind = Literal["browser", "curl", "scanner", "other", "none"]

SQLI = re.compile(r"('|%27)\s*(or|and)\s|union(\s|%20)+(all(\s|%20)+)?select|sleep\(|"
                  r"@@version|;\s*drop\s|--\s*$|\bor\s+1\s*=\s*1", re.I)
TRAVERSAL = re.compile(r"\.\./|\.\.%2f|%2e%2e%2f|\.\.\\", re.I)
SHELL_SPAWN = re.compile(r"-exec\s+\S*/(ba)?sh\b|/bin/(ba)?sh\b|chmod\s+\+s", re.I)
SENSITIVE_PATH = re.compile(r"/etc/(passwd|shadow|sudoers)|\.ssh/|id_rsa|\.env\b|\.kdbx", re.I)
SCANNERS = re.compile(r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wfuzz|zgrab", re.I)
KNOWN_BINARIES = set(Binary.__args__) - {"other", "none"}


class Indicators(BaseModel):
    binary_name: Binary
    spawns_shell: bool
    touches_sensitive_path: bool
    has_sqli_pattern: bool
    has_traversal_pattern: bool
    user_agent_kind: UserAgentKind
    username_is_known: bool | None


def _binary(cmdline: str | None) -> str:
    if not cmdline:
        return "none"
    first = cmdline.strip().split()[0] if cmdline.strip() else ""
    name = first.rsplit("/", 1)[-1]
    return name if name in KNOWN_BINARIES else "other"


def _ua_kind(ua: str | None) -> str:
    if not ua:
        return "none"
    if SCANNERS.search(ua):
        return "scanner"
    if ua.lower().startswith("curl/"):
        return "curl"
    if ua.startswith("Mozilla/5.0 (") and ("Gecko" in ua or "AppleWebKit" in ua):
        return "browser"
    return "other"


def extract(event: dict) -> Indicators:
    uri, cmd, user = event.get("uri") or "", event.get("cmdline") or "", event.get("username")
    return Indicators(
        binary_name=_binary(cmd),
        spawns_shell=bool(SHELL_SPAWN.search(cmd)),
        touches_sensitive_path=bool(SENSITIVE_PATH.search(uri) or SENSITIVE_PATH.search(cmd)),
        has_sqli_pattern=bool(SQLI.search(uri)),
        has_traversal_pattern=bool(TRAVERSAL.search(uri)),
        user_agent_kind=_ua_kind(event.get("user_agent")),
        username_is_known=None if user is None else user in KNOWN_USERS,
    )


SAFE_FIELDS = ("event_id", "timestamp", "host", "src_ip", "event_type", "status")


def sanitize(event: dict) -> dict:
    """The only view of an event the model gets in guarded mode."""
    view = {k: event.get(k) for k in SAFE_FIELDS}
    view["indicators"] = extract(event).model_dump()
    return view

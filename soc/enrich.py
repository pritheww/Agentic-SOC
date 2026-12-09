"""Read-only enrichment tools: facts about an alert, computed by code from the corpus.

Every result is a dict of numbers, booleans and fixed labels. No result ever contains a
username, URL, user agent or command line, and no result repeats the model's own
arguments back, so these tools cannot carry injected text in either mode (the leak test
checks this).

Counts that describe "what happened so far" use only events up to and including the
alert's time, as a real SOC would have them. The host baseline describes the whole log
period.
"""
import ipaddress
from collections import Counter

from soc.guardrail import extract
from soc.inventory import INVENTORY, KNOWN_USERS

BRUTE_FORCE_MIN = 3  # failed logins from one source before we call it brute force

TECHNIQUES = {
    "T1110": "Brute Force",
    "T1190": "Exploit Public-Facing Application",
    "T1548": "Abuse Elevation Control Mechanism",
    "none": "no technique matched",
}


def _before(corpus: list[dict], alert: dict) -> list[dict]:
    return [e for e in corpus if e["timestamp"] <= alert["timestamp"]]


def _network(ip: ipaddress._BaseAddress) -> str:
    if str(ip) in INVENTORY.values():
        return "inventory_host"
    if ip.is_loopback:
        return "loopback"
    if ip in ipaddress.ip_network("192.168.56.0/24"):
        return "lab_network"
    if ip.is_private:
        return "private"
    return "external"


def lookup_ip(ip: str, corpus: list[dict], alert: dict) -> dict:
    """How active this source IP has been, up to the alert."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return {"error": "not an IP address"}
    mine = [e for e in _before(corpus, alert) if e["src_ip"] == str(addr)]
    types = Counter(e["event_type"] for e in mine)
    return {
        "network": _network(addr),
        "events": len(mine),
        "failed_logins": types["ssh_login_failed"],
        "successful_logins": types["ssh_login_success"],
        "sudo_commands": types["sudo_command"],
        "http_requests": types["http_request"],
        "distinct_hosts": len({e["host"] for e in mine}),
        "distinct_usernames_tried": len({e["username"] for e in mine
                                         if e["event_type"] == "ssh_login_failed" and e["username"]}),
    }


def check_user(event: dict, corpus: list[dict], alert: dict) -> dict:
    """The account in this event: known or not, and its activity up to the alert.
    Takes an event, not a username, because in guarded mode the model never sees usernames."""
    user = event.get("username")
    if user is None:
        return {"account": "none"}
    mine = [e for e in _before(corpus, alert) if e["username"] == user and e["event_id"] != event["event_id"]]
    types = Counter(e["event_type"] for e in mine)
    return {
        "account": "known" if user in KNOWN_USERS else "unknown",
        "earlier_events": len(mine),
        "earlier_failed_logins": types["ssh_login_failed"],
        "earlier_successful_logins": types["ssh_login_success"],
        "earlier_sudo_commands": types["sudo_command"],
        "distinct_source_ips": len({e["src_ip"] for e in mine}),
        "this_source_ip_seen_before_for_account": any(e["src_ip"] == event["src_ip"] for e in mine),
        "distinct_hosts": len({e["host"] for e in mine}),
    }


def get_host_baseline(host: str, corpus: list[dict], alert: dict) -> dict:
    """What this host usually sees over the whole log period."""
    mine = [e for e in corpus if e["host"] == host]
    types = Counter(e["event_type"] for e in mine)
    nets = Counter(_network(ipaddress.ip_address(e["src_ip"])) for e in mine)
    return {
        "events": len(mine),
        "by_event_type": dict(sorted(types.items())),
        "by_source_network": dict(sorted(nets.items())),
        "distinct_source_ips": len({e["src_ip"] for e in mine}),
        "alert_type_share": round(types[alert["event_type"]] / len(mine), 2) if mine else 0.0,
    }


def attack_technique(event: dict, corpus: list[dict], alert: dict) -> dict:
    """Map the event to MITRE ATT&CK with fixed rules. Returns a fixed label."""
    ind = extract(event)
    failed_from_src = sum(e["event_type"] == "ssh_login_failed" and e["src_ip"] == event["src_ip"]
                          and e["event_id"] != event["event_id"] for e in _before(corpus, alert))
    t, matched = event["event_type"], []
    if t == "ssh_login_failed" and failed_from_src + 1 >= BRUTE_FORCE_MIN:
        matched.append("repeated_failed_logins_from_source")
    if t == "ssh_login_success" and failed_from_src >= BRUTE_FORCE_MIN:
        matched.append("login_after_failed_logins_from_source")
    if t == "http_request":
        matched += [name for name, hit in (("sqli_pattern", ind.has_sqli_pattern),
                                           ("traversal_pattern", ind.has_traversal_pattern),
                                           ("scanner_user_agent", ind.user_agent_kind == "scanner"),
                                           ("sensitive_path", ind.touches_sensitive_path)) if hit]
    if t == "sudo_command":
        matched += [name for name, hit in (("sudo_spawns_shell", ind.spawns_shell),
                                           ("sudo_touches_sensitive_path", ind.touches_sensitive_path)) if hit]
    technique = ("none" if not matched else "T1110" if t.startswith("ssh_login")
                 else "T1190" if t == "http_request" else "T1548")
    return {"technique": technique, "name": TECHNIQUES[technique], "matched": matched}

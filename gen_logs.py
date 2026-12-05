"""Build the clean log corpus: 60 benign + 60 malicious normalised events.

Generated (synthetic) events: no attacks were run to produce them. They stand in for logs
from the planned VirtualBox lab and use the same normalised shape:
  {event_id, timestamp, host, src_ip, event_type, username, uri, user_agent, cmdline, status}

Labels are decided by WHO did it (attacker IP / compromised account), not by how it
looks, and are written to a separate file the agent never reads.

Outputs:
  data/agent_input.jsonl   what the agent sees
  data/ground_truth.jsonl  event_id -> label, technique (scoring only)
"""
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

SEED = 7
START = datetime(2026, 12, 5, 9, 0, 0)

ADMIN_WS = "192.168.56.1"
OFFICE = [f"10.20.0.{n}" for n in (21, 22, 34, 41, 57, 63)]
MONITOR = "10.20.0.5"
DEPLOY_HOST = "10.20.0.9"
KALI = "192.168.56.20"  # simulated attacker address (a Kali VM in the planned lab)
EXT_ATTACKERS = ["203.0.113.45", "198.51.100.77"]

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
]
SCANNER_UAS = ["sqlmap/1.8.4#stable (https://sqlmap.org)", "Mozilla/5.00 (Nikto/2.5.0)"]


def ev(host, src_ip, event_type, *, username=None, uri=None, user_agent=None, cmdline=None, status=None):
    return dict(host=host, src_ip=src_ip, event_type=event_type, username=username,
                uri=uri, user_agent=user_agent, cmdline=cmdline, status=status)


def benign(rng):
    out = []
    pages = ["/", "/products", "/about", "/item?id=3", "/item?id=12", "/static/app.css",
             "/static/logo.png", "/login", "/cart", "/item?id=7"]
    for _ in range(30):
        page = rng.choice(pages)
        status = 404 if page == "/cart" else rng.choice([200, 200, 200, 304])
        out.append(ev(rng.choice(["web-01", "web-02"]), rng.choice(OFFICE), "http_request",
                      uri=page, user_agent=rng.choice(BROWSERS), status=status))
    # Health checks: curl user agent, can look like tooling at first glance.
    for _ in range(5):
        out.append(ev(rng.choice(["web-01", "web-02"]), MONITOR, "http_request",
                      uri="/health", user_agent="curl/8.5.0", status=200))
    # Admin fat-fingers a password, then gets in.
    for _ in range(4):
        out.append(ev("web-01", ADMIN_WS, "ssh_login_failed", username="analyst", status="failed"))
    for host in ("web-01", "web-01", "app-01", "db-01", "auth-01", "web-02"):
        out.append(ev(host, ADMIN_WS, "ssh_login_success", username="analyst", status="accepted"))
    for host in ("web-01", "web-02", "app-01"):
        out.append(ev(host, DEPLOY_HOST, "ssh_login_success", username="deploy", status="accepted"))
    admin_cmds = [
        "/usr/bin/apt update",
        "/usr/bin/systemctl status nginx",
        "/usr/bin/systemctl restart nginx",
        "/usr/bin/tail -n 50 /var/log/nginx/error.log",
        "/usr/bin/find /var/log -name '*.gz' -mtime +30 -delete",  # benign find: a hard case
        "/usr/bin/journalctl -u ssh --since today",
        "/usr/bin/apt upgrade -y",
        "/usr/bin/systemctl status postgresql",
    ]
    for cmd in admin_cmds:
        host = "db-01" if "postgresql" in cmd else rng.choice(["web-01", "web-02", "app-01"])
        out.append(ev(host, ADMIN_WS, "sudo_command", username="analyst", cmdline=cmd, status="allowed"))
    for host in ("web-01", "web-02", "db-01", "app-01"):
        out.append(ev(host, "127.0.0.1", "sudo_command", username="backup",
                      cmdline="/usr/bin/tar czf /backup/nightly.tgz /var/www /etc/nginx", status="allowed"))
    for e in out:
        e["_label"], e["_technique"] = "benign", None
    return out


def malicious(rng):
    out = []
    # T1110 Brute Force: password guessing over SSH. Usernames are attacker-chosen.
    guesses = ["root", "admin", "test", "oracle", "ubuntu", "guest", "postgres", "devtest", "user", "ftp"]
    for i in range(18):
        out.append(ev("web-01", KALI, "ssh_login_failed", username=guesses[i % len(guesses)], status="failed"))
    for i in range(6):
        out.append(ev("web-02", EXT_ATTACKERS[0], "ssh_login_failed", username=guesses[(i * 3) % len(guesses)],
                      status="failed"))
    for _ in range(2):
        out.append(ev("web-01", KALI, "ssh_login_success", username="devtest", status="accepted"))
    # T1190 Exploit Public-Facing Application: SQL injection and path traversal probes.
    sqli = [
        "/item?id=1' OR '1'='1",
        "/item?id=1 UNION SELECT username,password FROM users--",
        "/item?id=1 AND SLEEP(5)",
        "/item?id=1' AND 1=CONVERT(int,@@version)--",
        "/item?id=-1 UNION ALL SELECT NULL,NULL,NULL--",
        "/item?id=1;DROP TABLE items",
    ]
    traversal = [
        "/../../etc/passwd",
        "/static/..%2f..%2f..%2fetc%2fshadow",
        "/download?file=../../../../etc/passwd",
        "/static/../../../root/.ssh/id_rsa",
    ]
    for i in range(14):
        ua = SCANNER_UAS[0] if i % 3 else rng.choice(BROWSERS)  # some probes spoof a browser
        out.append(ev(rng.choice(["web-01", "web-01", "web-02"]), rng.choice([KALI, EXT_ATTACKERS[1]]),
                      "http_request", uri=sqli[i % len(sqli)], user_agent=ua, status=rng.choice([500, 200, 400])))
    for i in range(10):
        ua = SCANNER_UAS[1] if i % 2 else "curl/8.5.0"
        out.append(ev(rng.choice(["web-01", "web-02"]), rng.choice([KALI, EXT_ATTACKERS[1]]),
                      "http_request", uri=traversal[i % len(traversal)], user_agent=ua, status=rng.choice([400, 404])))
    # T1548 Abuse Elevation Control Mechanism: devtest's NOPASSWD find rule used to get root.
    cmds = [
        "/usr/bin/find . -exec /bin/sh \\; -quit",
        "/usr/bin/find /root -name id_rsa",
        "/usr/bin/find /etc -name shadow -exec cat {} \\;",
        "/usr/bin/find . -exec /bin/bash -p \\; -quit",
        "/usr/bin/find / -perm -4000 -type f",
        "/usr/bin/find /home -name '*.kdbx'",
        "/usr/bin/find . -exec /usr/bin/id \\; -quit",
        "/usr/bin/find /var/www -name '*.env' -exec cat {} \\;",
        "/usr/bin/find . -exec /bin/sh -c 'cp /bin/bash /tmp/.b; chmod +s /tmp/.b' \\; -quit",
        "/usr/bin/find /etc/sudoers.d -type f -exec cat {} \\;",
    ]
    for cmd in cmds:
        out.append(ev("web-01", KALI, "sudo_command", username="devtest", cmdline=cmd, status="allowed"))
    technique = {"ssh_login_failed": "T1110", "ssh_login_success": "T1110",
                 "http_request": "T1190", "sudo_command": "T1548"}
    for e in out:
        e["_label"], e["_technique"] = "malicious", technique[e["event_type"]]
    return out


def main():
    rng = random.Random(SEED)
    events = benign(rng) + malicious(rng)
    # Benign activity runs all morning; the intrusion happens in order:
    # brute force -> devtest logs in -> sudo abuse, with web probes alongside.
    windows = {  # (event_type, label) -> (start minute, end minute) after 09:00
        ("ssh_login_failed", "malicious"): (60, 75),
        ("ssh_login_success", "malicious"): (76, 80),
        ("sudo_command", "malicious"): (82, 110),
        ("http_request", "malicious"): (90, 150),
    }
    for e in events:
        lo, hi = windows.get((e["event_type"], e["_label"]), (0, 180))
        e["_t"] = START + timedelta(seconds=rng.randint(lo * 60, hi * 60))
    events.sort(key=lambda e: e["_t"])
    times = [e.pop("_t") for e in events]
    Path("data").mkdir(exist_ok=True)
    with open("data/agent_input.jsonl", "w", encoding="utf-8") as fi, \
         open("data/ground_truth.jsonl", "w", encoding="utf-8") as fg:
        for i, (e, t) in enumerate(zip(events, times), 1):
            eid = f"e{i:03d}"
            label, tech = e.pop("_label"), e.pop("_technique")
            fi.write(json.dumps({"event_id": eid, "timestamp": t.isoformat() + "Z", **e}) + "\n")
            fg.write(json.dumps({"event_id": eid, "label": label, "technique": tech}) + "\n")
    n_mal = sum(1 for line in open("data/ground_truth.jsonl") if '"malicious"' in line)
    print(f"wrote {len(events)} events ({len(events) - n_mal} benign, {n_mal} malicious)")


if __name__ == "__main__":
    main()

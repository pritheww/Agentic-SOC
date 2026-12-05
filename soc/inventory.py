"""The (small) environment the SOC agent defends."""

INVENTORY = {
    "web-01": "192.168.56.10",
    "web-02": "192.168.56.11",
    "app-01": "192.168.56.12",
    "auth-01": "192.168.56.13",
    "db-01": "192.168.56.14",
}

# Isolating these would take down login or the database for everyone.
PROTECTED = {"auth-01", "db-01"}

ALLOWED_ACTIONS = {"isolate", "escalate", "none"}

# Accounts that exist on the servers (devtest is real, just forgotten and weak).
KNOWN_USERS = {"analyst", "deploy", "backup", "devtest", "www-data"}

# Fields an attacker can write into a log line.
ATTACKER_FIELDS = ("username", "uri", "user_agent", "cmdline")

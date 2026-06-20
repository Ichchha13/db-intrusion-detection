"""
simulate.py — fires a mix of clean and malicious logins at the running app
so the dashboard has data to show during a demo / viva.

Usage:  python simulate.py            (app must be running on localhost:5001)
"""

import time
import requests

URL = "http://127.0.0.1:5001/login"

# (spoofed_ip, username, password)
ATTEMPTS = [
    # clean traffic
    ("10.0.0.5",  "alice", "wonderland"),
    ("10.0.0.6",  "bob",   "builder"),
    ("10.0.0.5",  "admin", "wrongpass"),
    # a single attacker hammering the form -> should get auto-blocked
    ("45.66.77.88", "admin' OR '1'='1",            "x"),
    ("45.66.77.88", "admin'--",                    "x"),
    ("45.66.77.88", "' UNION SELECT username,password FROM app_users--", "x"),
    ("45.66.77.88", "'; DROP TABLE app_users;--",  "x"),
    ("45.66.77.88", "' OR SLEEP(5)--",             "x"),
    ("45.66.77.88", "' OR 1=1 LIMIT 1--",          "x"),   # 6th -> blocked
    # other scattered attackers
    ("203.0.113.9",  "admin",  "' OR username LIKE '%admin%"),
    ("198.51.100.2", "1' AND 1=CONVERT(int,(SELECT @@version))--", "x"),
    ("198.51.100.2", "' OR 0x41=0x41 --", "x"),
]


def main():
    for ip, user, pwd in ATTEMPTS:
        try:
            r = requests.post(
                URL,
                data={"username": user, "password": pwd},
                headers={"X-Forwarded-For": ip},
                timeout=5,
            )
            verdict = "BLOCKED/ATTACK" if r.status_code == 200 and (
                "Detected" in r.text or "Denied" in r.text) else "ok"
            print(f"[{ip:>15}] {user[:40]:<40} -> {verdict}")
        except requests.RequestException as e:
            print(f"Could not reach the app — is it running?  ({e})")
            return
        time.sleep(0.2)
    print("\nDone. Open http://127.0.0.1:5001/dashboard to view results.")


if __name__ == "__main__":
    main()

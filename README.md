# 🛡️ Database Intrusion Detection System (DB-IDS)

An **SQL-injection logger & analyzer** built for an *Advanced DBMS* course from a
**cybersecurity** angle. Every login attempt is logged into a MySQL database; the
**database itself** — using triggers, a stored function, regex signatures and a
stored procedure — decides whether the input is an attack, records it, and
**auto-blocks** repeat offenders. A Flask dashboard visualises everything through
SQL **views**.

> The detection brain lives in SQL, not in Python. The app is only a thin shell.

---

## ADBMS concepts demonstrated

| Concept | Where |
|---|---|
| Normalisation (3NF) | `attack_types` ⇄ `attack_signatures`, lookup separation |
| Triggers (BEFORE & AFTER INSERT) | `trg_logs_before_ins`, `trg_logs_after_ins` |
| Stored function + cursor + loop | `fn_match_signature`, `fn_is_blocked` |
| Stored procedure | `sp_evaluate_block` (auto-block rule) |
| Views | `vw_attack_summary`, `vw_top_attackers`, `vw_recent_attacks`, `vw_hourly_trend`, `vw_active_blocks`, `vw_kpi` |
| Indexing | indexes on `ip_address`, `created_at`, `is_malicious` |
| Constraints / referential integrity | foreign keys across all tables |
| Configurable rules (no hard-coding) | `config_settings` table |

---

## 1. Set up the database

```bash
mysql -u root -p < sql/01_schema.sql
mysql -u root -p < sql/02_signatures.sql
mysql -u root -p < sql/03_triggers_procedures.sql
mysql -u root -p < sql/04_views.sql
```

(Or paste each file into MySQL Workbench in the same order.)

## 2. Run the app

```bash
cd app
python -m venv venv && source venv/bin/activate     # optional
pip install -r requirements.txt

# point it at your DB (defaults shown)
export DB_USER=root DB_PASSWORD=root DB_NAME=ids_db DB_HOST=127.0.0.1
python app.py
```

Open **http://127.0.0.1:5000/login**

## 3. Populate demo data (optional, great for the viva)

In a second terminal, with the app running:

```bash
python simulate.py
```

Then open **http://127.0.0.1:5000/dashboard**.

---

## Try it manually

| Input (username field) | Result |
|---|---|
| `alice` / `wonderland` | ✅ clean login succeeds |
| `admin' OR '1'='1` | 🛑 Boolean tautology detected, query refused |
| `' UNION SELECT username,password FROM app_users--` | 🛑 UNION attack |
| `'; DROP TABLE app_users;--` | 🛑 stacked + destructive |
| `' OR SLEEP(5)--` | 🛑 time-based blind |

After 5 attacks in 10 minutes, that IP is **auto-blocked** for 30 minutes
(all tunable in `config_settings`).

---

## Safety / ethics note

This is a **defensive** project. The intentionally-vulnerable query string is
**built only to be logged and analysed — it is never executed**. Real
authentication uses a parameterised query, so running this demo cannot actually
be exploited. Use it only on your own machine for coursework.

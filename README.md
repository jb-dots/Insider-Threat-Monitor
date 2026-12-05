# HuliCAP — Insider Threat Monitor

**Student:** John Benedic F. Dutaro
**Subject:** IT23/L — System Administration and Maintenance
**Year:** 2026

---

## What Is HuliCAP?

HuliCAP is a web-based **insider threat monitoring system** built with Python, Streamlit and SQLite. It reads a company's audit log in near real time and flags unusual behavior by people who already have legitimate access. It enables an organisation to:

- Collect audit events every 5 seconds from a live company log, a CSV upload or the Windows Security Event Log
- Learn each user's normal behavior with **median and MAD** baselines (with a role-level fallback for new users)
- Detect unusual activity with five configurable rules and explain each alert in plain language
- Protect employee privacy with **salted pseudonyms**, where revealing a real name requires a written reason
- Enforce role-based access so each user sees only what their role permits
- Maintain a full audit trail of every alert view, review decision and re-identification

The project has two apps. **Dunmore Corp Portal** (`../dunmore_portal`, port 8600) is a fictional company with 24 employees and 32 documents; every view, download and export is written to `company_audit.jsonl`. **HuliCAP** (port 8502) is the monitor that watches that log.

> HuliCAP never blocks accounts on its own. Every alert is a deviation for a human to review, not proof of wrongdoing.

---

## Technology Stack

| Layer | Technology |
|---|---|
| Web framework | Streamlit |
| Database | SQLite (via SQLAlchemy ORM) |
| Detection | Pandas, NumPy (median/MAD baselines, five rules) |
| Rules config | PyYAML (`rules.yaml`, per-organization overrides in the database) |
| Authentication | Custom server-side sessions (bcrypt password hashing, SHA-256 token hashes) |
| Session cookie | streamlit-cookies-controller |
| Log sources | Dunmore portal JSONL (file or URL via `requests`), CSV upload, Windows Event Log (PowerShell `Get-WinEvent`) |
| Testing | unittest, script-based checks, Playwright (UI checks) |

---

## Project Structure

```
Insider-Threat-Monitor/
├── app.py                       ← Streamlit dashboard (sign-in, setup, all pages)
├── hulicap/                     ← Core package
│   ├── db.py                    ← SQLAlchemy models, auth, sessions, RBAC, tenant queries
│   ├── detector.py              ← Baselines (median/MAD) and the five detection rules
│   ├── collector.py             ← Live collector: portal JSONL + Windows Event Log
│   ├── generate_logs.py         ← Synthetic log generator + ground truth
│   ├── evaluate.py              ← Precision/recall on synthetic logs
│   ├── evaluate_live.py         ← Per-scenario results on portal logs
│   ├── create_superadmin.py     ← Creates the platform super-admin from env vars
│   ├── config.py                ← Platform limits (events per upload, staff seats)
│   ├── session_config.py        ← Session lifetime and idle timeout values
│   ├── styles.py                ← UI styling helpers
│   └── logo_assets.py           ← Logo loading
├── tests/                       ← Test scripts (see Test Coverage)
├── tools/
│   ├── screenshots/             ← Playwright screenshot scripts
│   ├── logo/                    ← Logo generation helpers
│   └── verify/                  ← Requirement and setup-flow checks
├── assets/                      ← Logo and images
├── rules.yaml                   ← Default detection thresholds
├── collector_config.yaml        ← Collector settings (org, sources, poll interval)
├── logs.csv, ground_truth.csv   ← Synthetic demo data
├── requirements.txt             ← Python dependencies
└── start.sh                     ← Start script (super-admin + collector + app)
```

---

## Entity Relationship Diagram (ERD)

```
┌──────────────────┐        ┌──────────────────┐        ┌───────────────────┐
│      Plan        │        │   Organization   │        │       User        │
│  (legacy)        │        │──────────────────│        │───────────────────│
│──────────────────│ 1    N │ org_id (PK)      │        │ user_id (PK)      │
│ plan_id (PK)     │────────│ name             │        │ email (UNIQUE)    │
│ name             │        │ industry         │        │ password_hash     │
│ max_events_per_  │        │ plan_id (FK)     │        │ full_name         │
│   upload         │        │ setup_completed  │        │ status            │
│ max_staff        │        │ portal_url       │        │ is_super_admin    │
└──────────────────┘        │ status           │        │ created_at        │
                            │ org_salt         │        └─────────┬─────────┘
                            │ created_at       │                  │ 1
                            └────────┬─────────┘                  │
                                     │ 1                          │ N
                                     │        ┌──────────────────┐│
                                     │ N      │   Membership     ││
                                     ├────────│──────────────────│┘
                                     │        │ user_id (PK,FK)  │
                                     │        │ org_id (PK,FK)   │
                                     │        │ role             │
                                     │        └──────────────────┘
                                     │
          ┌──────────────────────────┼──────────────────────────┐
          │ N                        │ N                        │ N
┌─────────┴────────┐       ┌─────────┴────────┐       ┌─────────┴────────┐
│    LogUpload     │       │      Event       │       │      Alert       │
│──────────────────│ 1   N │──────────────────│       │──────────────────│
│ upload_id (PK)   │───────│ event_id (PK)    │◄ ─ ─ ─│ alert_id (PK)    │
│ org_id (FK)      │       │ org_id (FK)      │ event │ org_id (FK)      │
│ uploaded_by (FK) │       │ upload_id (FK)   │  _ids │ rule_id          │
│ filename         │       │ source           │       │ severity         │
│ row_count        │       │ timestamp        │       │ user_pseudonym   │
│ created_at       │       │ user_id (pseud.) │       │ event_ids        │
└──────────────────┘       │ role             │       │ reason           │
                           │ action           │       │ status           │
                           │ resource         │       │ reviewer         │
                           │ sensitivity      │       │ reviewer_notes   │
                           │ bytes            │       │ created_at       │
                           │ device           │       └──────────────────┘
                           │ source_ip        │
                           │ outcome          │
                           └──────────────────┘

┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐
│     OrgRule      │  │    AuditLog      │  │     Invite       │  │  CollectorState  │
│──────────────────│  │──────────────────│  │──────────────────│  │──────────────────│
│ org_id (PK,FK)   │  │ audit_id (PK)    │  │ invite_id (PK)   │  │ org_id (PK,FK)   │
│ rule_id (PK)     │  │ org_id (FK)      │  │ org_id (FK)      │  │ source (PK)      │
│ thresholds (JSON)│  │ user_id (FK)     │  │ email            │  │ last_record_id   │
└──────────────────┘  │ action           │  │ role             │  │ updated_at       │
                      │ target           │  │ code (UNIQUE)    │  └──────────────────┘
┌──────────────────┐  │ justification    │  │ status           │
│    UsersMap      │  │ created_at       │  │ created_at       │  ┌──────────────────┐
│──────────────────│  └──────────────────┘  └──────────────────┘  │   ResourceMap    │
│ org_id (PK,FK)   │                                              │──────────────────│
│ account_name(PK) │  ┌──────────────────┐  ┌──────────────────┐  │ org_id (PK,FK)   │
│ user_pseudonym   │  │    DbSession     │  │ PlatformAuditLog │  │ resource_pattern │
│ role             │  │  (sessions)      │  │──────────────────│  │   (PK)           │
│ updated_at       │  │──────────────────│  │ id (PK)          │  │ sensitivity      │
└──────────────────┘  │ session_id (PK)  │  │ actor_user_id(FK)│  │ updated_at       │
                      │ user_id (FK)     │  │ action           │  └──────────────────┘
┌──────────────────┐  │ token_hash (UNQ) │  │ target_type      │
│GuidelineAccept.  │  │ created_at       │  │ target_id        │
│──────────────────│  │ last_seen_at     │  │ reason           │
│ id (PK)          │  │ expires_at       │  │ created_at       │
│ user_id (FK)     │  │ revoked          │  └──────────────────┘
│ version          │  └──────────────────┘
│ accepted_at      │
└──────────────────┘
```

### Relationships Summary

| Relationship | Type | Description |
|---|---|---|
| User ↔ Organization | M:N | Via the Membership table, which also stores the role |
| Organization → Event | 1:N | An organization owns many audit events |
| Organization → Alert | 1:N | An organization owns many alerts |
| Organization → LogUpload | 1:N | An organization has many CSV uploads |
| LogUpload → Event | 1:N | An upload produces many events (collector events have no upload) |
| User → LogUpload | 1:N | A user uploads many files |
| Alert → Event | 1:N (logical) | `event_ids` lists the events behind the alert |
| Organization → OrgRule | 1:N | Per-organization rule thresholds |
| Organization → AuditLog | 1:N | Organization audit trail |
| User → AuditLog | 1:N | A user generates many audit records |
| Organization → Invite | 1:N | One-time staff invite codes |
| Organization → CollectorState | 1:N | One checkpoint per log source |
| Organization → UsersMap / ResourceMap | 1:N | Account-to-role and resource-to-sensitivity lookups for the collector |
| User → DbSession | 1:N | A user can have many sessions |
| User → GuidelineAcceptance | 1:N | Accepted community guideline versions |
| User → PlatformAuditLog | 1:N | Super-admin actions on users and organizations |
| Plan → Organization | 1:N | Legacy; limits now come from `config.py` |

---

## Database Tables

| Table | Rows (fresh install) | Purpose |
|---|---|---|
| `users` | 0 | All accounts with bcrypt hash and status (active, suspended, banned) |
| `organizations` | 0 | Monitored organizations with their random pseudonym salt |
| `memberships` | 0 | Links users to an organization with a role |
| `events` | 0 | Normalized audit events (user stored as pseudonym) |
| `alerts` | 0 | Detection results with reason and review status |
| `org_rules` | 0 | Per-organization rule thresholds |
| `audit_log` | 0 | Organization audit trail (views, reviews, re-identifications) |
| `platform_audit_log` | 0 | Super-admin actions |
| `sessions` | 0 | Server-side sessions (SHA-256 token hash only) |
| `invites` | 0 | One-time staff invite codes |
| `log_uploads` | 0 | CSV upload history |
| `collector_state` | 0 | Collector checkpoints per source |
| `users_map` | 0 | Account name → pseudonym and role |
| `resource_map` | 0 | Resource pattern → sensitivity |
| `guideline_acceptances` | 0 | Community guideline acceptance records |
| `plans` | 2 | Legacy Free/Standard plans |

---

## Roles and Permissions

| Role | Alerts | Review / Dismiss | Escalate | Re-identify | Rules | Staff | Upload / Data | Audit Trail | Platform |
|---|---|---|---|---|---|---|---|---|---|
| **Analyst** | ✅ Pseudonyms only | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Reviewer** | ✅ | ✅ | ✅ | ✅ With written reason | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Organization Admin** | ✅ | ✅ | ✅ | ✅ With written reason | ✅ View/Edit | ✅ Invite/Remove | ✅ | ✅ | ❌ |
| **Platform Super-admin** | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ Suspend/ban users and orgs |

Permissions are defined in `ROLE_PERMISSIONS` (`hulicap/db.py`) and checked on the server with `check_permission()`. Roles come from the database, never from user input or the URL.

---

## Core Business Processes

### 1. Registration and Setup Flow

```
User fills registration form (full name, email, password)
        ↓
Validation: name ≥ 2 chars, valid email, password ≥ 8 chars
        ↓
Duplicate email check
        ↓
Account created (status=active, is_super_admin=false, bcrypt hash)
        ↓
Has an invite code? ──yes──► Code + email must match → Membership created with invited role
        ↓ no
3-step setup:
  Step 1  Organization (name, industry) → random org_salt generated
  Step 2  Accept community guidelines
  Step 3  Data: demo data / Connect company portal / Upload logs later
        ↓
setup_completed=true → Dashboard
```

### 2. Login and Session Flow

```
User submits email + password
        ↓
Look up user by email
        ↓
bcrypt check
        ↓ (fail)
"Invalid email or password." (same message for unknown email)
        ↓ (pass)
Status suspended or banned? → "Your account has been suspended."
        ↓
Create session: random token (token_urlsafe 32), store SHA-256 hash only
Set cookie hulicap_session, expires in 8 hours
        ↓
Load organization context from Membership (org suspended/closed → blocked)
        ↓
Every page load: touch session (last_seen_at)
  Idle 10 min → warning
  Idle 15 min → session revoked, session_timeout written to audit trail
```

### 3. Live Collection Flow

```
Employee acts in the Dunmore portal → line appended to company_audit.jsonl
        ↓
Collector wakes up (every 5 s)
        ↓
Read lines after the saved checkpoint (partial last line skipped)
        ↓
Normalize fields (timestamp, action, resource, bytes, device, outcome)
        ↓
Pseudonymize: SHA-256(org_salt + "_" + user_id)[:8] → USER-XXXXXXXX
        ↓
Save events, update collector_state checkpoint
        ↓
Run detection on the source's events → save only alerts not already stored
```

### 4. Detection Rules

Every rule compares the user against **their own** baseline. Users with fewer than 5 active days use their role's baseline instead.

```
scaled_MAD = 1.4826 × median(|x − median(x)|)
```

| Rule | Alert when |
|---|---|
| **bulk_access** | Reads in a 60-minute window ≥ max(50, median + 3.5 × scaled_MAD) |
| **atypical_download** | Single download/export bytes ≥ max(50 MB, median + 4.0 × scaled_MAD) |
| **off_hours** | Activity outside the user's usual hours (hours seen on ≥ 20% of active days; falls back to 08:00–18:00), or on a weekend |
| **policy_violation** | Device starts with `BYOD` or `UNMANAGED`, resource outside the role's allowed prefixes, or ≥ 5 consecutive failures |
| **new_sensitive_resource** | First-ever access to a `high` or `critical` resource |

Example reasons: *"Read 400 records in 1 hour. This user's median is 4 per hour."*, *"Export of 600.0 MB. This user's median single transfer is 0.8 MB."*

Thresholds can be changed per organization on the **Rules** page.

### 5. Alert Review Flow

```
New alert appears in the Alert Queue (status=new)
        ↓
Analyst opens Alert Detail → VIEW_ALERT written to audit trail
        ↓
Reads reason, baseline and activity timeline
        ↓
Marks reviewed or dismissed (with notes)
  — or —
Reviewer/Admin escalates
        ↓
Status, reviewer and notes saved; action written to audit trail
```

### 6. Re-identification Flow

```
Reviewer/Admin opens "Request Re-Identification"
        ↓
check_permission(role, "request_reidentification") → analyst blocked
        ↓
Written justification required (empty → rejected)
        ↓
RE_IDENTIFY_USER written to audit trail with the justification
        ↓
Real employee ID and name shown for this alert only
```

---

## Features

### Authentication and Security
- Custom server-side session authentication
- bcrypt password hashing
- Same error for wrong email and wrong password (anti-enumeration)
- Suspended and banned accounts blocked at sign-in
- Session token stored as SHA-256 hash; 8-hour lifetime
- Idle warning at 10 minutes, automatic sign-out at 15 minutes
- Organization context always loaded from the database (no org ID from URL or input)
- Super-admin cannot be created from the app, only with `create_superadmin.py`
- Parameterised SQLAlchemy queries (SQL injection prevention)

### Privacy
- User IDs replaced with salted SHA-256 pseudonyms before storage
- Each organization has its own random salt
- Re-identification needs the right role and a written justification
- Metadata only: no file contents are ever collected

### Live Collection
- Polls the portal log every 5 seconds (local file or URL)
- Line-number checkpoints per source, so nothing is read twice
- Optional Windows Security Event Log source (Event IDs 4624, 4625, 4663)
- About 1.5 seconds from a log entry to a saved alert, plus up to 5 seconds of polling wait

### Detection
- Five rules with median/MAD baselines and role fallback
- Plain-language reason with the actual numbers on every alert
- Per-organization thresholds on the Rules page

### Alert Queue and Alert Detail
- Filter by status and rule
- Activity timeline around each alert
- Review, dismiss, escalate and notes

### Live Events
- Shows recently collected events as they arrive

### Upload Logs
- CSV upload (up to 100,000 events) for organizations without a live source

### Staff Management (Admin)
- Invite analysts and reviewers with one-time codes (up to 20 staff)
- Remove staff and cancel pending invites

### Audit Trail
- Records alert views, status changes, re-identifications, rule edits and session timeouts
- Visible to organization admins

### Platform Super-admin Console
- List organizations and users
- Suspend or ban users and organizations with a reason
- Platform audit trail; no access to any organization's alerts or events

---

## Test Coverage

The `tests/` folder has **9 test scripts**. Results from the latest run (each on a fresh temporary database):

| Test script | What it checks | Result |
|---|---|---|
| `test_collector.py` | 5 unit tests: system account filtering, 4624/4625/4663 parsing, dedup, checkpoint persistence | ✅ Pass (5/5) |
| `test_step3.py` | 8 checks: registration, duplicate email, short password, wrong password, valid login, session, suspended and banned accounts | ✅ Pass (8/8) |
| `test_step7_rbac.py` | Server-side permission blocks (analyst cannot escalate, reviewer cannot edit rules, cross-org blocked) | ✅ Pass |
| `test_step4.py` | Setup flow | ❌ Outdated: imports removed plan function `get_available_plans` |
| `test_step6_upload.py` | CSV upload limits | ❌ Outdated: imports removed `get_org_plan_limits` |
| `test_step8_staff.py` | Staff invites and limits | ❌ Outdated: imports removed `get_org_plan_limits` |
| `test_step9_superadmin.py` | Super-admin console | ❌ Outdated: expects a `plan` field |
| `test_step5_isolation.py` | Organization isolation and suspended orgs | ❌ Fails one check (expects suspended-org message, gets `NO_ORG`) |
| `test_step10_security_checklist.py` | Security checklist | ❌ Alert isolation passes, then a later check fails |

**Total: 3/9 scripts passing.** The failures are left over from removing subscription plans and need the tests updated, not the app.

---

## Running the Tests

```powershell
# Use a throwaway database so monitor.db is never touched
$env:DATABASE_URL = "sqlite:///C:/temp/hulicap_test.db"

# Collector unit tests
.\venv\Scripts\python.exe tests\test_collector.py

# Authentication checks
.\venv\Scripts\python.exe tests\test_step3.py

# Role-based access checks
.\venv\Scripts\python.exe tests\test_step7_rbac.py

# Detection accuracy
.\venv\Scripts\python.exe -m hulicap.evaluate        # synthetic logs
.\venv\Scripts\python.exe -m hulicap.evaluate_live   # per portal scenario
```

---

## Configuration

### collector_config.yaml
```yaml
org_id: "org_xxxxxxxx"            # your organization ID (or COLLECTOR_ORG_ID env var)
poll_interval_seconds: 5
enable_company_portal: true
company_portal_log_path: "../dunmore_portal/static/company_audit.jsonl"
company_portal_url: ""            # or COMPANY_PORTAL_URL for a remote portal
enable_windows_event_log: false   # needs Administrator PowerShell
```

### .streamlit/secrets.toml (not committed)
```toml
salt = "change-me"
```

### Environment variables

| Variable | Purpose | Default |
|---|---|---|
| `DATABASE_URL` | Database location | `sqlite:///monitor.db` |
| `SUPERADMIN_EMAIL`, `SUPERADMIN_PASSWORD` | Used by `create_superadmin.py` | none |
| `IDLE_WARN_SECONDS` | Idle warning | 600 |
| `IDLE_LOGOUT_SECONDS` | Idle sign-out | 900 |
| `SESSION_LIFETIME_HOURS` | Session lifetime | 8 |
| `COLLECTOR_ORG_ID`, `COMPANY_PORTAL_URL` | Collector overrides | from config file |

### Windows Security Event Log (optional)

Run in an **Administrator PowerShell**:

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"File System" /success:enable /failure:enable

New-Item -ItemType Directory -Path "C:\HuliCAP_TestData" -Force | Out-Null
$acl = Get-Acl "C:\HuliCAP_TestData"
$rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
    "Everyone", "ReadData,Delete", "ContainerInherit,ObjectInherit", "None", "Success,Failure"
)
$acl.AddAuditRule($rule)
Set-Acl -Path "C:\HuliCAP_TestData" -AclObject $acl
```

Then set `enable_windows_event_log: true` and run `python -m hulicap.collector --once` for a dry run.

---

## Demo Accounts

| Email | Role | Purpose |
|---|---|---|
| demo_analyst@hulicap.test | Organization Admin | Alert Queue demo (Acme Cyber Defense) |
| setup_user@hulicap.test | New user | Setup and guidelines flow |
| superadmin@hulicap.com | Platform Super-admin | Platform console |
| admin_a_95b43d@alpha.com | Organization Admin | Isolation test (Alpha Corp) |
| admin_b_95b43d@beta.com | Organization Admin | Isolation test (Beta Corp) |
| charlie@enterprise.com | Suspended | Blocked sign-in test |

> These accounts exist only in the local `monitor.db`, which is not in the repository. Passwords are in `ACCOUNTS.md`. On a fresh install, register a new account instead.

---

## Running the App

**Requirements:** Windows, Python 3.12+, Git

```powershell
# 1. Set up the environment
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt

# 2. Start HuliCAP (terminal 1)
streamlit run app.py --server.port 8502

# 3. Start the company portal (terminal 2, in ..\dunmore_portal)
streamlit run app.py --server.port 8600

# 4. Start the collector (terminal 3, back in this folder)
python -m hulicap.collector
```

Open **http://localhost:8502**, register, and choose **Connect company portal** in setup step 3. Put your organization ID in `collector_config.yaml`.

### Demo walkthrough

1. In the portal (`:8600`), run **Backfill 14 days** so every employee has a baseline.
2. Click a scenario such as **Bulk read at night**.
3. Within seconds the collector stores the events and HuliCAP raises the alerts.
4. Open **Alert Queue**, then **Alert Detail** for the reason and timeline.
5. As a reviewer, request **re-identification** with a reason and check the **Audit Trail**.
6. Run **Legitimate month-end export** and dismiss it with a note (the planned false positive).

---

## Limitations

- Company, employees and attacks are simulated, so results show the rules work on known cases, not on real traffic
- Near real time (5-second polling), not streaming
- Each cycle re-scores the stored events of a source and saves only new alerts
- Re-identification names come from the portal's employee list; a real deployment would use the organization's HR directory
- Future work: authenticated ingest API, SIEM integration, machine-learning detection

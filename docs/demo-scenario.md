# Demo scenario

Everything in this scenario is fictitious. Hostnames are lab names, every
external address is from the documentation ranges of RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and every event is sent with
`synthetic: true`. No traffic is generated against any system: the agent only
reads the two committed files and posts them to the local API.

Run it with `python scripts/run_demo.py` as described in the README. The
in-process test `backend/tests/test_fixture_scenario_postgres.py` and the
stack test `test_demo_scenario_runs_from_logs_to_a_closed_incident` assert the
same results.

## Story on `lab-linux-01` (`agent/fixtures/linux-auth-bruteforce.log`)

| Time (UTC, 2026-03-01) | Log line (shortened) | Normalized event | Effect |
| --- | --- | --- | --- |
| 07:58:02 | Accepted publickey for alice from 198.51.100.20 | `auth.login_success` | none |
| 07:58:40 | sudo alice … COMMAND=/usr/bin/apt … | `auth.sudo` (only `/usr/bin/apt` kept) | none |
| 07:59:01 | CRON session opened | skipped (not security relevant) | none |
| 08:00:01 | Invalid user admin from 203.0.113.50 | `auth.invalid_user` | not counted |
| 08:00:03 – 08:01:26 | 6 × Failed password (admin, root, demo) from 203.0.113.50 | `auth.login_failed` | 5th failure raises **CS-001**, 6th extends it (6 events, risk 80) |
| 08:01:41 | Accepted password for demo from 203.0.113.50 | `auth.login_success` | **CS-002** critical, 7 events (6 failures + success), risk 100 |
| 08:02:15 | sudo demo … useradd; useradd new user svc-backup | `auth.sudo`, `account.created` | **CS-004** for svc-backup |
| 08:02:31 | usermod add 'svc-backup' to group 'sudo' (+ shadow line) | `account.privileged_group_added` (shadow line skipped) | **CS-003** for svc-backup |
| 08:05:12 – 08:05:20 | alice fails once, then logs in from 198.51.100.20 | failure + success | none: 1 failure is below the threshold |

## Story on `lab-win-01` (`agent/fixtures/windows-security.jsonl`)

| Time (UTC) | Event ID | Normalized event | Effect |
| --- | --- | --- | --- |
| 09:00:05 | 4624 type 2 alice | `auth.login_success` | none |
| 09:00:30 | 4624 type 5 SYSTEM (service) | skipped | none |
| 09:10:01 – 09:10:44 | 6 × 4625 administrator from 203.0.113.77 | `auth.login_failed` | **CS-001** (6 events, risk 80) |
| 09:20:00 | 4720 helpdesk2 | `account.created` | **CS-004** |
| 09:20:12 | 4732 Administrators (S-1-5-32-544) | `account.privileged_group_added` | **CS-003** keyed by the member SID |
| 09:21:00 | 4732 Remote Desktop Users | `account.group_member_added` | none |
| 09:22:00 | 4688 process creation | skipped (unsupported ID) | none |

## Incident handling done by the script

1. Logs in as the analyst from `CYBERSENTINEL_DEMO_USER`.
2. Opens "Demo: SSH password guessing and persistence on lab-linux-01" from
   the four `lab-linux-01` alerts. Severity is the highest alert severity
   (critical); open alerts become `acknowledged`.
3. Adds a note, moves the incident to `investigating`, then `contained`
   (with a note) and `closed` (with the required resolution note). Closing
   resolves the four alerts.

The three `lab-win-01` alerts are left open on purpose, so the dashboard
shows a queue to triage by hand.

## Expected totals

- 25 events stored (15 Linux, 10 Windows); a second run stores 0.
- 7 alerts: Linux CS-001 (6), CS-002 (7), CS-003 (1), CS-004 (1);
  Windows CS-001 (6), CS-003 (1), CS-004 (1).
- 1 closed incident with 4 resolved alerts and 9 timeline entries.

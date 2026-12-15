# Detection rules

Rules live in `backend/src/cybersentinel_backend/detection.py` and run inside
the ingestion transaction for every event that was **not stored before**. A
replayed event (same hostname and `event_id`) or a conflicting resend (409)
never reaches the rules, so it cannot raise or grow an alert.

## Common behavior

- **Event time drives every window.** `occurred_at`, not arrival time, is
  compared, so events that arrive late or out of order are evaluated by when
  they happened.
- **One active alert per group.** A group is rule + device + group key. An
  alert in `open` or `acknowledged` whose last evidence lies within the merge
  horizon receives the new evidence (event count, first/last seen, risk score
  are recomputed). A `resolved` or `false_positive` alert is never reopened by
  detection; a new attack creates a new alert.
- **Concurrency.** Ingestion for one device is serialized by the device-row
  upsert, and each rule also takes a PostgreSQL advisory lock on its group,
  so parallel requests cannot create duplicate alerts (tested with 12
  concurrent requests).
- **Evidence.** `alert_events` links each alert to the exact events; the link
  is idempotent.
- **Risk score.** Severity base (low 25, medium 50, high 70, critical 90) plus
  2 per additional evidence event, capped at 100.
- **Synthetic flag.** An alert is marked synthetic only when all its evidence
  is synthetic.

## Rules

| Rule | Trigger | Group key | ATT&CK | Severity |
| --- | --- | --- | --- | --- |
| CS-001 Password guessing against one host | `auth.login_failed` with `source_ip`; some window of `CYBERSENTINEL_BRUTE_FORCE_WINDOW_SECONDS` (300) contains ≥ `CYBERSENTINEL_BRUTE_FORCE_THRESHOLD` (5) failures including this one | source IP | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | high |
| CS-002 Successful login after repeated failures | `auth.login_success` with `source_ip`, preceded within the window by ≥ threshold failures from that IP on that device. A late failure also re-checks successes up to one window after it. | source IP + user | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | critical |
| CS-003 Account added to a privileged group | `account.privileged_group_added` | user | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Account Manipulation: Additional Local or Domain Groups | high |
| CS-004 New local account created | `account.created` | user | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local Account | medium |

Window edges are inclusive: five failures exactly 300 s apart from first to
last trigger CS-001, 301 s do not. CS-003 and CS-004 merge evidence for the
same account within one day.

## Which events feed the rules

The collectors decide what is privileged:

- Linux: groups `sudo`, `wheel`, `admin`, `root`, `adm`, `docker`, `lxd`
  (`usermod -aG`, `gpasswd -a`). `Invalid user` lines are stored as
  `auth.invalid_user` and are not counted, because sshd also writes a
  `Failed password for invalid user` line for the same attempt.
- Windows: Event IDs 4728/4732/4756 for Administrators, Domain/Enterprise/
  Schema Admins, Account/Backup/Server Operators, or the well-known SIDs
  S-1-5-32-544/548/549/551. Logons (4624) count only for types 2, 3, 7, 10, 11.

## Known limits

- No allow-list: a legitimate admin adding a user to `sudo` raises CS-003,
  which an analyst then marks `false_positive`.
- CS-001 groups by source IP, so a distributed attack from many addresses
  (password spraying) is not detected.
- Rules evaluate only stored events; there is no IOC enrichment or
  geolocation.

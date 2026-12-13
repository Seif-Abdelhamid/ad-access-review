# AD access review: aarlab.test

Snapshot 2026-12-13 03:06 UTC: 13 users, 2 computers, 49 groups.

**2 findings**: 0 high, 2 medium, 0 low.

| Severity | Rule | Object | Detail | CIS | NIST 800-53 | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- |
| Medium | AAR-006 User account with an SPN is Kerberoastable | svc_sql | 1 SPN(s) on a user account, e.g. MSSQLSvc/sql01.aarlab.test:1433 | CIS v8 5.5 | IA-5 | T1558.003 |
| Medium | AAR-006 User account with an SPN is Kerberoastable | svc_web | 1 SPN(s) on a user account, e.g. HTTP/web01.aarlab.test | CIS v8 5.5 | IA-5 | T1558.003 |

## Control coverage

| Rule | Check | CIS | NIST 800-53 | Result |
| --- | --- | --- | --- | --- |
| AAR-001 | Enabled user account is dormant | CIS v8 5.3 | AC-2(3) | Pass |
| AAR-002 | Enabled user account has never been used | CIS v8 5.3 | AC-2(3) | Pass |
| AAR-003 | Password set to never expire | CIS WS2022 Benchmark: maximum password age | IA-5(1) | Pass |
| AAR-004 | Account allowed to have an empty password (PASSWD_NOTREQD) | CIS v8 5.2 | IA-5 | Pass |
| AAR-005 | Password stored with reversible encryption | CIS WS2022 Benchmark: reversible encryption | IA-5(1) | Pass |
| AAR-006 | User account with an SPN is Kerberoastable | CIS v8 5.5 | IA-5 | Fail (2) |
| AAR-007 | Kerberos pre-authentication disabled (AS-REP roastable) | CIS v8 5.2 | IA-2 | Pass |
| AAR-008 | Privilege granted through a non-privileged nested group | CIS v8 5.4, 6.8 | AC-6(5) | Pass |
| AAR-009 | Privileged account can be delegated | CIS v8 5.4 | AC-6(5) | Pass |
| AAR-010 | Orphaned adminCount=1 outside privileged groups | CIS v8 6.2 | AC-6 | Pass |
| AAR-011 | Unconstrained Kerberos delegation outside domain controllers | CIS v8 4.1 | AC-6 | Pass |
| AAR-012 | Domain password or lockout policy below benchmark | CIS WS2022 Benchmark 1.1, 1.2 | IA-5(1), AC-7 | Pass |
| AAR-013 | krbtgt password not rotated | CIS v8 5.2 | IA-5 | Pass |
| AAR-014 | Enabled computer account is dormant | CIS v8 1.1 | CM-8 | Pass |
| AAR-015 | Description field appears to contain a password | CIS v8 3.3 | IA-5 | Pass |
| AAR-016 | Disabled account still in a privileged group | CIS v8 6.2 | AC-2 | Pass |
| AAR-017 | Built-in Guest account enabled | CIS WS2022 Benchmark: Guest account status | AC-2 | Pass |

# AD access review: aarlab.test

Snapshot 2026-12-13 03:01 UTC: 13 users, 2 computers, 49 groups.

**15 findings**: 7 high, 4 medium, 4 low.

| Severity | Rule | Object | Detail | CIS | NIST 800-53 | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- |
| High | AAR-004 Account allowed to have an empty password (PASSWD_NOTREQD) | frank.nopwd | PASSWD_NOTREQD is set | CIS v8 5.2 | IA-5 | T1078.002 |
| High | AAR-005 Password stored with reversible encryption | gina.revenc | Reversible encryption enabled | CIS WS2022 Benchmark: reversible encryption | IA-5(1) | T1003 |
| High | AAR-006 User account with an SPN is Kerberoastable | svc_sql | 1 SPN(s) on a user account, e.g. MSSQLSvc/sql01.aarlab.test:1433 (privileged) | CIS v8 5.5 | IA-5 | T1558.003 |
| High | AAR-007 Kerberos pre-authentication disabled (AS-REP roastable) | eve.asrep | Pre-authentication not required | CIS v8 5.2 | IA-2 | T1558.004 |
| High | AAR-011 Unconstrained Kerberos delegation outside domain controllers | APP01 | Computer trusted for unconstrained delegation | CIS v8 4.1 | AC-6 | T1558 |
| High | AAR-012 Domain password or lockout policy below benchmark | aarlab.test | minimum length 7 (< 14); account lockout disabled (threshold 0) | CIS WS2022 Benchmark 1.1, 1.2 | IA-5(1), AC-7 | T1110 |
| High | AAR-015 Description field appears to contain a password | helpdesk1 | Description matches a password pattern (value withheld) | CIS v8 3.3 | IA-5 | T1552 |
| Medium | AAR-003 Password set to never expire | svc_sql | Password never expires (privileged) | CIS WS2022 Benchmark: maximum password age | IA-5(1) |  |
| Medium | AAR-006 User account with an SPN is Kerberoastable | svc_web | 1 SPN(s) on a user account, e.g. HTTP/web01.aarlab.test | CIS v8 5.5 | IA-5 | T1558.003 |
| Medium | AAR-008 Privilege granted through a non-privileged nested group | svc_sql | Administrators via Domain Admins > SQL Admins | CIS v8 5.4, 6.8 | AC-6(5) | T1078.002 |
| Medium | AAR-008 Privilege granted through a non-privileged nested group | svc_sql | Domain Admins via SQL Admins | CIS v8 5.4, 6.8 | AC-6(5) | T1078.002 |
| Low | AAR-009 Privileged account can be delegated | labadmin | Privileged and not marked "sensitive and cannot be delegated" | CIS v8 5.4 | AC-6(5) | T1558 |
| Low | AAR-009 Privileged account can be delegated | svc_sql | Privileged and not marked "sensitive and cannot be delegated" | CIS v8 5.4 | AC-6(5) | T1558 |
| Low | AAR-010 Orphaned adminCount=1 outside privileged groups | old.admin | adminCount=1 but no privileged membership; ACL inheritance likely still blocked | CIS v8 6.2 | AC-6 |  |
| Low | AAR-016 Disabled account still in a privileged group | ex.admin | Disabled but still a member of a privileged group | CIS v8 6.2 | AC-2 |  |

## Control coverage

| Rule | Check | CIS | NIST 800-53 | Result |
| --- | --- | --- | --- | --- |
| AAR-001 | Enabled user account is dormant | CIS v8 5.3 | AC-2(3) | Pass |
| AAR-002 | Enabled user account has never been used | CIS v8 5.3 | AC-2(3) | Pass |
| AAR-003 | Password set to never expire | CIS WS2022 Benchmark: maximum password age | IA-5(1) | Fail (1) |
| AAR-004 | Account allowed to have an empty password (PASSWD_NOTREQD) | CIS v8 5.2 | IA-5 | Fail (1) |
| AAR-005 | Password stored with reversible encryption | CIS WS2022 Benchmark: reversible encryption | IA-5(1) | Fail (1) |
| AAR-006 | User account with an SPN is Kerberoastable | CIS v8 5.5 | IA-5 | Fail (2) |
| AAR-007 | Kerberos pre-authentication disabled (AS-REP roastable) | CIS v8 5.2 | IA-2 | Fail (1) |
| AAR-008 | Privilege granted through a non-privileged nested group | CIS v8 5.4, 6.8 | AC-6(5) | Fail (2) |
| AAR-009 | Privileged account can be delegated | CIS v8 5.4 | AC-6(5) | Fail (2) |
| AAR-010 | Orphaned adminCount=1 outside privileged groups | CIS v8 6.2 | AC-6 | Fail (1) |
| AAR-011 | Unconstrained Kerberos delegation outside domain controllers | CIS v8 4.1 | AC-6 | Fail (1) |
| AAR-012 | Domain password or lockout policy below benchmark | CIS WS2022 Benchmark 1.1, 1.2 | IA-5(1), AC-7 | Fail (1) |
| AAR-013 | krbtgt password not rotated | CIS v8 5.2 | IA-5 | Pass |
| AAR-014 | Enabled computer account is dormant | CIS v8 1.1 | CM-8 | Pass |
| AAR-015 | Description field appears to contain a password | CIS v8 3.3 | IA-5 | Fail (1) |
| AAR-016 | Disabled account still in a privileged group | CIS v8 6.2 | AC-2 | Fail (1) |
| AAR-017 | Built-in Guest account enabled | CIS WS2022 Benchmark: Guest account status | AC-2 | Pass |

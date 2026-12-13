# ad-access-review

A PowerShell 7 module that reviews Active Directory accounts and privileged access, maps every finding to
**CIS Controls v8**, the **CIS Windows Server 2022 Benchmark**, **NIST SP 800-53 Rev. 5** and **MITRE ATT&CK**,
and runs a recurring **access review campaign**: export privileged memberships, let owners mark Keep or
Remove, then verify on the next run that every approved removal actually happened.

## The problem

Small and mid-size IT teams are asked, usually by an auditor, to show that dormant accounts are disabled,
that admin rights are reviewed on a schedule, and that removals approved in a review were carried out.
In practice the review is a spreadsheet exported once a year, and nobody checks the directory afterwards.
Meanwhile the misconfigurations attackers actually use (Kerberoastable service accounts in Domain Admins,
accounts without Kerberos pre-authentication, unconstrained delegation, passwords left in description
fields) sit next to the accounts being reviewed.

**Intended users:** IT administrators and security analysts responsible for AD, and the GRC staff who need
evidence for CIS 5.3 / 6.1 / 6.2 / 6.8 and NIST AC-2 / AC-6(7).

**How it changes the workflow:** one command produces the findings, a control-coverage matrix for the
compliance file, and a review template. The completed template is fed back into the next run, which reports
removals that were approved but not done, memberships nobody reviewed, and access granted since the review.

## What it checks

| Rule    | Check                                                                                                | CIS                       | NIST 800-53   | ATT&CK    |
| ------- | ---------------------------------------------------------------------------------------------------- | ------------------------- | ------------- | --------- |
| AAR-001 | Enabled user dormant (default 45 days, the CIS 5.3 value)                                            | v8 5.3                    | AC-2(3)       | T1078.002 |
| AAR-002 | Enabled user never used after a grace period                                                         | v8 5.3                    | AC-2(3)       | T1078.002 |
| AAR-003 | Password never expires (higher severity if privileged)                                               | WS2022 Benchmark          | IA-5(1)       |           |
| AAR-004 | PASSWD_NOTREQD set                                                                                   | v8 5.2                    | IA-5          | T1078.002 |
| AAR-005 | Reversible password encryption                                                                       | WS2022 Benchmark          | IA-5(1)       | T1003     |
| AAR-006 | User account with an SPN (Kerberoastable)                                                            | v8 5.5                    | IA-5          | T1558.003 |
| AAR-007 | Kerberos pre-authentication disabled (AS-REP roastable)                                              | v8 5.2                    | IA-2          | T1558.004 |
| AAR-008 | Privilege reached through a non-privileged nested group                                              | v8 5.4, 6.8               | AC-6(5)       | T1078.002 |
| AAR-009 | Privileged account not marked "sensitive and cannot be delegated"                                    | v8 5.4                    | AC-6(5)       | T1558     |
| AAR-010 | Orphaned adminCount=1                                                                                | v8 6.2                    | AC-6          |           |
| AAR-011 | Unconstrained delegation outside domain controllers                                                  | v8 4.1                    | AC-6          | T1558     |
| AAR-012 | Password/lockout policy below the benchmark (length 14, lockout 1-5, history 24, max age 1-365 days) | WS2022 Benchmark 1.1, 1.2 | IA-5(1), AC-7 | T1110     |
| AAR-013 | krbtgt password older than 180 days                                                                  | v8 5.2                    | IA-5          | T1558.001 |
| AAR-014 | Enabled computer account dormant                                                                     | v8 1.1                    | CM-8          |           |
| AAR-015 | Description field looks like it holds a password (value never copied)                                | v8 3.3                    | IA-5          | T1552     |
| AAR-016 | Disabled account still in a privileged group                                                         | v8 6.2                    | AC-2          |           |
| AAR-017 | Built-in Guest enabled                                                                               | WS2022 Benchmark          | AC-2          | T1078.001 |
| AAR-R01 | Removal approved in the review but membership still present                                          | v8 6.2                    | AC-2, AC-6(7) |           |
| AAR-R02 | Privileged membership not reviewed                                                                   | v8 6.8                    | AC-6(7)       |           |
| AAR-R03 | Privileged membership granted since the last review                                                  | v8 6.1                    | AC-2          |           |
| AAR-R04 | Membership kept without a justification                                                              | v8 6.8                    | AC-6(7)       |           |

Every threshold is a parameter of `Get-AdFinding`. The CIS and NIST references say which control a finding
is evidence for; they are not a substitute for the full benchmark.

## Architecture

```
Get-AdInventory  (Windows, domain-joined; LDAP via System.DirectoryServices, no RSAT module needed)
      |  snapshot: users, computers, groups, password policy  ->  inventory.json
      v
Get-PrivilegedMembership  (pure)  privileged groups found by SID/RID, nested + primary-group members, cycle-safe
Get-AdFinding             (pure)  rule catalog above
Test-AccessReview         (pure)  completed review CSV vs current membership
      v
report.md (findings + control-coverage matrix), findings.json/.csv, access-review.csv (next campaign)
```

Collection and analysis are separate on purpose: a snapshot taken on a domain-joined host can be reviewed
on any machine (including macOS/Linux), and every rule is tested against a fixture domain.

Security design:

- **Read-only.** The module only reads the directory; it never changes AD.
- **No secrets in output.** Descriptions that match a password pattern are redacted when the snapshot is
  collected, and AAR-015 findings never include the text.
- **Language-independent.** Privileged groups are matched by well-known SID/RID (Domain Admins = domain SID-512,
  Administrators = S-1-5-32-544, ...), so a renamed or localized group is still found.
- **Default nesting is not noise.** Domain Admins inside Administrators is expected; AAR-008 only fires when
  the path passes through a group that is not itself privileged.

## Setup and usage

Requires PowerShell 7.2+. Live collection needs Windows on a domain-joined host (or `-Server`) and a domain
user account; no admin rights or RSAT are needed to read these attributes.

```powershell
Import-Module ./AdAccessReview/AdAccessReview.psd1

# 1. Run the review (collects live, writes ./out)
Invoke-AdAccessReview -OutDir out

# 2. Owners fill Decision (Keep/Remove), Reviewer and Justification in out/access-review.csv

# 3. Next run: verify the decisions against the directory
Invoke-AdAccessReview -OutDir out-next -ReviewPath out/access-review.csv

# Review a saved snapshot anywhere, with your own thresholds
$inv = Get-Content out/inventory.json -Raw | ConvertFrom-Json
Get-AdFinding -Inventory $inv -StaleDays 90 -MinPasswordLength 12
```

## Demo: a live run on a real domain controller

[`lab/`](lab/) builds a throwaway **Windows Server 2022** domain controller in Azure with Terraform. It has
**no public IP and no inbound rules**; every step runs through Azure Run Command:

1. `Install-Dc.ps1` creates a new forest (`aarlab.test`); `Seed-Lab.ps1` adds one misconfiguration per rule
   that can be reproduced on a brand-new domain, plus clean accounts that must not be flagged.
2. `Run-Audit.ps1.tmpl` installs PowerShell 7 on the DC, copies the module and runs it.
3. A reviewer marks the 6 memberships that come from the disabled admin and the nested `SQL Admins` group as Remove.
4. `Remediate-Lab.ps1` applies the fixes; the audit runs again with the completed review.
5. `terraform destroy`.

Results from that run (2026-12-13; the full reports are in [`results/`](results/)):

|                                              | Findings | High | Medium | Low |
| -------------------------------------------- | -------- | ---- | ------ | --- |
| Before remediation                           | **15**   | 7    | 4      | 4   |
| After remediation, with the completed review | **2**    | 0    | 2      | 0   |

- All 15 seeded misconfigurations were found; the clean accounts (`alice`, `da.protected`) produced no findings.
- Checked against the "before" snapshot, the completed review flagged all **6** approved removals as not yet
  done (AAR-R01); after remediation there were none.
- The 2 findings left are the two Kerberoastable service accounts (`svc_sql`, now unprivileged, and `svc_web`),
  kept as documented risk until they can move to group managed service accounts.

Dormancy, never-used and stale-computer rules cannot be reproduced on a domain created minutes earlier
(`lastLogonTimestamp` cannot be backdated), so they are covered by the fixture tests only. The redaction of
password-like descriptions in snapshots was added after this run and is covered by tests.

## Tests

40 Pester tests run against a synthetic fixture domain (`tests/fixtures/inventory.json`) on Ubuntu and
Windows in GitHub Actions, together with PSScriptAnalyzer:

```powershell
Invoke-Pester ./tests
```

## Limitations

- `lastLogonTimestamp` replicates with a delay of up to about 14 days by default, so dormancy is approximate
  near the threshold. For exact values, query `lastLogon` on every DC.
- Group `member` values above 1,500 entries need ranged retrieval, which the collector does not do yet.
- Foreign security principals (members from trusted domains) are listed by DN but not resolved.
- Fine-grained password policies (PSOs) and Group Policy settings are not evaluated; only the domain policy is.
- This is not an attack-path tool. BloodHound, PingCastle and Purple Knight cover much more of the AD attack
  surface; this module focuses on the recurring access-review step and the compliance evidence around it.

## Extending it

Add a row to `$script:Catalog` with its control mappings, add the check in `Get-AdFinding`, and add a
fixture account plus a test. The coverage matrix picks up new rules automatically.

## License

MIT

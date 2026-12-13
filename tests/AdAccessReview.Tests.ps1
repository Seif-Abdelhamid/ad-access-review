BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'AdAccessReview' 'AdAccessReview.psd1') -Force
    $script:Inv = Get-Content (Join-Path $PSScriptRoot 'fixtures' 'inventory.json') -Raw | ConvertFrom-Json
    $script:Now = [datetime]::new(2026, 12, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $script:F = @(Get-AdFinding -Inventory $script:Inv -Now $script:Now)
    function Hit([string]$Id, [string]$Object) { @($script:F | Where-Object { $_.Id -eq $Id -and $_.Object -eq $Object }) }
}

Describe 'Decoding' {
    It 'decodes userAccountControl flags' {
        $f = ConvertFrom-UserAccountControl 4194816
        $f.DontRequirePreauth | Should -BeTrue
        $f.Disabled | Should -BeFalse
        (ConvertFrom-UserAccountControl 532480).DomainController | Should -BeTrue
    }
    It 'treats 0 and never as no timestamp' {
        ConvertFrom-FileTime 0 | Should -BeNullOrEmpty
        ConvertFrom-FileTime ([long]::MaxValue) | Should -BeNullOrEmpty
        ConvertFrom-FileTime $null | Should -BeNullOrEmpty
    }
    It 'converts a FILETIME to UTC' {
        (ConvertFrom-FileTime 134000000000000000).Year | Should -Be 2025
    }
}

Describe 'Privileged membership' {
    BeforeAll { $script:M = @(Get-PrivilegedMembership -Inventory $script:Inv) }
    It 'finds nested members and records the path' {
        $m = $script:M | Where-Object { $_.Group -eq 'Domain Admins' -and $_.Member -eq 'svc_sql' }
        $m.Via | Should -Be 'SQL Admins'
        $m.ViaNonPrivileged | Should -BeTrue
    }
    It 'survives a nesting cycle' {
        @($script:M | Where-Object { $_.Group -eq 'Domain Admins' -and $_.Member -eq 'DBA Leads' }).Count | Should -Be 1
    }
    It 'includes members by primary group' {
        @($script:M | Where-Object { $_.Group -eq 'Domain Admins' -and $_.Member -eq 'prim.da' }).Count | Should -Be 1
    }
    It 'does not count default nesting of privileged groups as hidden privilege' {
        ($script:M | Where-Object { $_.Group -eq 'Administrators' -and $_.Member -eq 'da.protected' }).ViaNonPrivileged | Should -BeFalse
    }
    It 'identifies built-in groups by SID' {
        $script:M.Group | Should -Contain 'Administrators'
    }
}

Describe 'Account rules' {
    It 'flags dormant accounts past the threshold'     { (Hit 'AAR-001' 'bob.stale').Count | Should -Be 1 }
    It 'leaves active accounts alone'                  { @($script:F | Where-Object Object -eq 'alice').Count | Should -Be 0 }
    It 'flags never-used accounts after the grace period' { (Hit 'AAR-002' 'dave.never').Count | Should -Be 1 }
    It 'gives new accounts a grace period'             { @($script:F | Where-Object Object -eq 'carol.new').Count | Should -Be 0 }
    It 'flags never-expiring passwords, higher if privileged' { (Hit 'AAR-003' 'svc_sql').Severity | Should -Be 'Medium' }
    It 'flags PASSWD_NOTREQD'                          { (Hit 'AAR-004' 'frank.nopwd').Severity | Should -Be 'High' }
    It 'flags reversible encryption'                   { (Hit 'AAR-005' 'gina.revenc').Count | Should -Be 1 }
    It 'rates a privileged Kerberoastable account high' { (Hit 'AAR-006' 'svc_sql').Severity | Should -Be 'High' }
    It 'rates an unprivileged Kerberoastable account medium' { (Hit 'AAR-006' 'svc_web').Severity | Should -Be 'Medium' }
    It 'flags AS-REP roastable accounts'               { (Hit 'AAR-007' 'eve.asrep').Count | Should -Be 1 }
    It 'flags privilege through non-privileged nesting' { (Hit 'AAR-008' 'svc_sql').Count | Should -BeGreaterThan 0 }
    It 'flags delegable privileged accounts'           { (Hit 'AAR-009' 'Administrator').Count | Should -Be 1 }
    It 'accepts sensitive privileged accounts'         { @($script:F | Where-Object Object -eq 'da.protected').Count | Should -Be 0 }
    It 'flags orphaned adminCount'                     { (Hit 'AAR-010' 'old.admin').Count | Should -Be 1 }
    It 'flags a password in the description without copying it' {
        $h = Hit 'AAR-015' 'helpdesk1'
        $h.Count | Should -Be 1
        ($h | ConvertTo-Json) | Should -Not -Match 'Winter2026'
    }
    It 'redacts password-like descriptions before they reach a snapshot' {
        Protect-Description 'Temp password: Winter2026!' | Should -Not -Match 'Winter2026'
        Protect-Description 'Web app pool' | Should -Be 'Web app pool'
        $r = $script:Inv | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        ($r.Users | Where-Object SamAccountName -eq 'helpdesk1').Description = Protect-Description 'pwd=abc'
        @(Get-AdFinding -Inventory $r -Now $script:Now | Where-Object { $_.Id -eq 'AAR-015' -and $_.Object -eq 'helpdesk1' }).Count | Should -Be 1
    }
    It 'does not flag descriptions that only mention passwords' { (Hit 'AAR-015' 'svc_web').Count | Should -Be 0 }
    It 'flags disabled accounts left in privileged groups' { (Hit 'AAR-016' 'ex.admin').Count | Should -Be 1 }
    It 'ignores a disabled Guest and krbtgt for account rules' {
        @($script:F | Where-Object { $_.Object -in 'Guest' -and $_.Id -ne 'AAR-017' }).Count | Should -Be 0
        (Hit 'AAR-017' 'Guest').Count | Should -Be 0
    }
}

Describe 'Computer and domain rules' {
    It 'flags unconstrained delegation on a member server' { (Hit 'AAR-011' 'APP01').Count | Should -Be 1 }
    It 'allows unconstrained delegation on domain controllers' { (Hit 'AAR-011' 'DC01').Count | Should -Be 0 }
    It 'flags dormant computers'                         { (Hit 'AAR-014' 'OLDPC').Count | Should -Be 1 }
    It 'flags the default-style password policy as high' {
        $h = Hit 'AAR-012' 'lab.example'
        $h.Severity | Should -Be 'High'
        $h.Detail | Should -Match 'lockout disabled'
        $h.Detail | Should -Match 'minimum length 7'
    }
    It 'passes a benchmark policy' {
        $good = $script:Inv | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $good.Domain.Policy = [pscustomobject]@{ MinPwdLength = 14; PwdHistoryLength = 24; MaxPwdAgeDays = 365; LockoutThreshold = 5 }
        @(Get-AdFinding -Inventory $good -Now $script:Now | Where-Object Id -eq 'AAR-012').Count | Should -Be 0
    }
    It 'flags an old krbtgt password'                    { (Hit 'AAR-013' 'krbtgt').Count | Should -Be 1 }
    It 'maps every finding to CIS and NIST controls' {
        $script:F | ForEach-Object { $_.Cis | Should -Not -BeNullOrEmpty; $_.Nist | Should -Not -BeNullOrEmpty }
    }
    It 'flags an enabled Guest account' {
        $g = $script:Inv | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        ($g.Users | Where-Object SamAccountName -eq 'Guest').Uac = 512
        @(Get-AdFinding -Inventory $g -Now $script:Now | Where-Object Id -eq 'AAR-017').Count | Should -Be 1
    }
}

Describe 'Access review campaign' {
    BeforeAll {
        $script:Csv = Join-Path $TestDrive 'review.csv'
        $script:Rows = @(Export-AccessReview -Inventory $script:Inv -Path $script:Csv)
    }
    It 'exports one row per privileged membership with blank decisions' {
        $script:Rows.Count | Should -BeGreaterThan 5
        @(Import-Csv $script:Csv | Where-Object Decision).Count | Should -Be 0
    }
    It 'reports unreviewed, unremoved, unjustified and new memberships' {
        $rev = @(Import-Csv $script:Csv)
        foreach ($r in $rev) { $r.Decision = 'Keep'; $r.Reviewer = 'it-lead'; $r.Justification = 'on-call admin' }
        ($rev | Where-Object { $_.Group -eq 'Domain Admins' -and $_.Member -eq 'ex.admin' }).Decision = 'Remove'
        ($rev | Where-Object { $_.Group -eq 'Domain Admins' -and $_.Member -eq 'da.protected' }).Justification = ''
        ($rev | Where-Object { $_.Group -eq 'Enterprise Admins' -and $_.Member -eq 'Administrator' }).Decision = ''
        $rev = @($rev | Where-Object { -not ($_.Group -eq 'Domain Admins' -and $_.Member -eq 'prim.da') })
        $r = @(Test-AccessReview -Inventory $script:Inv -Review $rev)
        ($r | Where-Object Id -eq 'AAR-R01').Object | Should -Be 'ex.admin in Domain Admins'
        ($r | Where-Object Id -eq 'AAR-R02').Object | Should -Be 'Administrator in Enterprise Admins'
        ($r | Where-Object Id -eq 'AAR-R03').Object | Should -Be 'prim.da in Domain Admins'
        ($r | Where-Object Id -eq 'AAR-R04').Object | Should -Be 'da.protected in Domain Admins'
        $r.Count | Should -Be 4
    }
    It 'closes a removal once the membership is gone' {
        $rev = @(Import-Csv $script:Csv)
        foreach ($r in $rev) { $r.Decision = 'Keep'; $r.Justification = 'ok' }
        ($rev | Where-Object { $_.Group -eq 'Domain Admins' -and $_.Member -eq 'ex.admin' }).Decision = 'Remove'
        $after = $script:Inv | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $da = $after.Groups | Where-Object Name -eq 'Domain Admins'
        $da.Members = @($da.Members | Where-Object { $_ -notlike 'CN=ex.admin,*' })
        @(Test-AccessReview -Inventory $after -Review $rev).Count | Should -Be 0
    }
}

Describe 'Reports' {
    It 'writes all outputs from a saved snapshot' {
        $out = Join-Path $TestDrive 'out'
        $r = Invoke-AdAccessReview -OutDir $out -InventoryPath (Join-Path $PSScriptRoot 'fixtures' 'inventory.json') -Now $script:Now
        $r.Findings.Count | Should -Be $script:F.Count
        foreach ($n in 'inventory.json', 'findings.json', 'findings.csv', 'report.md', 'access-review.csv') { Join-Path $out $n | Should -Exist }
        $md = Get-Content (Join-Path $out 'report.md') -Raw
        $md | Should -Match 'Control coverage'
        $md | Should -Match '\| AAR-017 .* \| Pass \|'
        $md | Should -Match '\| AAR-012 .* \| Fail \(1\) \|'
    }
    It 'refuses live collection off Windows' -Skip:$IsWindows {
        { Get-AdInventory } | Should -Throw '*Windows*'
    }
}

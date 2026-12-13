#Requires -Version 7.2
<#
AdAccessReview: Active Directory account hygiene and privileged-access review.

Design: Get-AdInventory reads the directory over LDAP and returns a plain snapshot (users, computers, groups,
domain password policy). Everything after that is pure: Get-PrivilegedMembership expands privileged groups,
Get-AdFinding applies the rule catalog, Test-AccessReview checks reviewer decisions. A snapshot can be taken
on a domain-joined host and reviewed anywhere, and every rule is unit-tested against fixtures.
#>
Set-StrictMode -Version Latest

# ---------------------------------------------------------------- constants

$script:UacBits = [ordered]@{
    Disabled                 = 0x2
    PasswordNotRequired      = 0x20
    ReversibleEncryption     = 0x80
    DomainController         = 0x2000
    PasswordNeverExpires     = 0x10000
    TrustedForDelegation     = 0x80000
    NotDelegated             = 0x100000
    DontRequirePreauth       = 0x400000
    TrustedToAuthForDelegation = 0x1000000
}

# Privileged groups by RID (domain-relative) or well-known SID, so the tool works on non-English domains.
$script:PrivilegedDomainRids = @{ 512 = 'Domain Admins'; 518 = 'Schema Admins'; 519 = 'Enterprise Admins'; 520 = 'Group Policy Creator Owners'; 526 = 'Key Admins'; 527 = 'Enterprise Key Admins' }
$script:PrivilegedBuiltinSids = @{ 'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-548' = 'Account Operators'; 'S-1-5-32-549' = 'Server Operators'; 'S-1-5-32-550' = 'Print Operators'; 'S-1-5-32-551' = 'Backup Operators' }
$script:PrivilegedByName = @('DnsAdmins')

# Rule catalog: one row per check, with the controls it evidences. Used for findings and the coverage matrix.
$script:Catalog = @(
    @{ Id = 'AAR-001'; Title = 'Enabled user account is dormant';                   Cis = 'CIS v8 5.3';                  Nist = 'AC-2(3)';      Attack = 'T1078.002' }
    @{ Id = 'AAR-002'; Title = 'Enabled user account has never been used';           Cis = 'CIS v8 5.3';                  Nist = 'AC-2(3)';      Attack = 'T1078.002' }
    @{ Id = 'AAR-003'; Title = 'Password set to never expire';                       Cis = 'CIS WS2022 Benchmark: maximum password age';  Nist = 'IA-5(1)';      Attack = '' }
    @{ Id = 'AAR-004'; Title = 'Account allowed to have an empty password (PASSWD_NOTREQD)'; Cis = 'CIS v8 5.2';          Nist = 'IA-5';         Attack = 'T1078.002' }
    @{ Id = 'AAR-005'; Title = 'Password stored with reversible encryption';         Cis = 'CIS WS2022 Benchmark: reversible encryption';  Nist = 'IA-5(1)';      Attack = 'T1003' }
    @{ Id = 'AAR-006'; Title = 'User account with an SPN is Kerberoastable';         Cis = 'CIS v8 5.5';                  Nist = 'IA-5';         Attack = 'T1558.003' }
    @{ Id = 'AAR-007'; Title = 'Kerberos pre-authentication disabled (AS-REP roastable)'; Cis = 'CIS v8 5.2';            Nist = 'IA-2';         Attack = 'T1558.004' }
    @{ Id = 'AAR-008'; Title = 'Privilege granted through a non-privileged nested group'; Cis = 'CIS v8 5.4, 6.8';       Nist = 'AC-6(5)';      Attack = 'T1078.002' }
    @{ Id = 'AAR-009'; Title = 'Privileged account can be delegated';                Cis = 'CIS v8 5.4';                  Nist = 'AC-6(5)';      Attack = 'T1558' }
    @{ Id = 'AAR-010'; Title = 'Orphaned adminCount=1 outside privileged groups';    Cis = 'CIS v8 6.2';                  Nist = 'AC-6';         Attack = '' }
    @{ Id = 'AAR-011'; Title = 'Unconstrained Kerberos delegation outside domain controllers'; Cis = 'CIS v8 4.1';        Nist = 'AC-6';         Attack = 'T1558' }
    @{ Id = 'AAR-012'; Title = 'Domain password or lockout policy below benchmark';  Cis = 'CIS WS2022 Benchmark 1.1, 1.2'; Nist = 'IA-5(1), AC-7'; Attack = 'T1110' }
    @{ Id = 'AAR-013'; Title = 'krbtgt password not rotated';                        Cis = 'CIS v8 5.2';                  Nist = 'IA-5';         Attack = 'T1558.001' }
    @{ Id = 'AAR-014'; Title = 'Enabled computer account is dormant';                Cis = 'CIS v8 1.1';                  Nist = 'CM-8';         Attack = '' }
    @{ Id = 'AAR-015'; Title = 'Description field appears to contain a password';    Cis = 'CIS v8 3.3';                  Nist = 'IA-5';         Attack = 'T1552' }
    @{ Id = 'AAR-016'; Title = 'Disabled account still in a privileged group';       Cis = 'CIS v8 6.2';                  Nist = 'AC-2';         Attack = '' }
    @{ Id = 'AAR-017'; Title = 'Built-in Guest account enabled';                     Cis = 'CIS WS2022 Benchmark: Guest account status';  Nist = 'AC-2';         Attack = 'T1078.001' }
    @{ Id = 'AAR-R01'; Title = 'Removal approved in access review but membership remains'; Cis = 'CIS v8 6.2';           Nist = 'AC-2, AC-6(7)'; Attack = '' }
    @{ Id = 'AAR-R02'; Title = 'Privileged membership not reviewed';                 Cis = 'CIS v8 6.8';                  Nist = 'AC-6(7)';      Attack = '' }
    @{ Id = 'AAR-R03'; Title = 'Privileged membership added since the last review';  Cis = 'CIS v8 6.1';                  Nist = 'AC-2';         Attack = '' }
    @{ Id = 'AAR-R04'; Title = 'Membership kept without a justification';            Cis = 'CIS v8 6.8';                  Nist = 'AC-6(7)';      Attack = '' }
)

# ---------------------------------------------------------------- pure helpers

function ConvertFrom-UserAccountControl {
    <# Decodes a userAccountControl integer into named booleans. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][long]$Value)
    $o = [ordered]@{}
    foreach ($k in $script:UacBits.Keys) { $o[$k] = [bool]($Value -band $script:UacBits[$k]) }
    [pscustomobject]$o
}

function ConvertFrom-FileTime {
    <# Converts an AD FILETIME (lastLogonTimestamp, pwdLastSet) to a UTC DateTime; 0 and 'never' become $null. #>
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    $v = [long]$Value
    if ($v -le 0 -or $v -eq [long]::MaxValue) { return $null }
    [datetime]::FromFileTimeUtc($v)
}

function ConvertTo-UtcDate {
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or ($Value -is [string] -and -not $Value)) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    ([datetimeoffset]::Parse([string]$Value, [cultureinfo]::InvariantCulture)).UtcDateTime
}

$script:PasswordPattern = '(?i)\b(pass(word)?|pwd|pw|passwd)\b\s*(:|=|is\b)'
$script:Redacted = '[redacted: matches a password pattern]'

function Protect-Description {
    <# Replaces a description that looks like it holds a password, so snapshots never store the secret. #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ($Text -and $Text -match $script:PasswordPattern) { return $script:Redacted }
    $Text
}

function Get-RuleCatalog {
    <# Returns the rule catalog with its control mappings. #>
    [CmdletBinding()]
    param()
    $script:Catalog | ForEach-Object { [pscustomobject]$_ }
}

function New-Finding {
    param([string]$Id, [string]$Severity, [string]$Object, [string]$Detail, [string]$Remediation)
    $c = $script:Catalog | Where-Object { $_.Id -eq $Id }
    [pscustomobject]@{
        Id = $Id; Severity = $Severity; Object = $Object; Title = $c.Title; Detail = $Detail
        Cis = $c.Cis; Nist = $c.Nist; Attack = $c.Attack; Remediation = $Remediation
    }
}

function Get-PrivilegedMembership {
    <#
    Expands every privileged group (direct, nested and primary-group members) from a snapshot.
    Via is '' for a direct member, otherwise the chain of nested groups, e.g. 'SQL Admins > DBA Leads'.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Inventory)

    $byDn = @{}
    foreach ($u in @($Inventory.Users)) { $byDn[$u.Dn.ToLowerInvariant()] = @{ Kind = 'user'; Obj = $u; Name = $u.SamAccountName } }
    foreach ($c in @($Inventory.Computers)) { $byDn[$c.Dn.ToLowerInvariant()] = @{ Kind = 'computer'; Obj = $c; Name = $c.Name } }
    foreach ($g in @($Inventory.Groups)) { $byDn[$g.Dn.ToLowerInvariant()] = @{ Kind = 'group'; Obj = $g; Name = $g.Name } }

    $domainSid = $Inventory.Domain.Sid
    $privileged = foreach ($g in @($Inventory.Groups)) {
        $rid = $null
        if ($g.Sid -and $domainSid -and $g.Sid.StartsWith("$domainSid-")) { $rid = [int]($g.Sid.Substring($domainSid.Length + 1)) }
        if (($null -ne $rid -and $script:PrivilegedDomainRids.ContainsKey($rid)) -or
            ($g.Sid -and $script:PrivilegedBuiltinSids.ContainsKey($g.Sid)) -or
            ($g.Name -in $script:PrivilegedByName)) {
            [pscustomobject]@{ Group = $g; Rid = $rid }
        }
    }
    $privDns = @{}
    foreach ($p in $privileged) { $privDns[$p.Group.Dn.ToLowerInvariant()] = $true }

    foreach ($p in $privileged) {
        $seen = @{}
        $visited = @{ ($p.Group.Dn.ToLowerInvariant()) = $true }
        $queue = [System.Collections.Generic.Queue[object]]::new()
        foreach ($m in @($p.Group.Members)) { $queue.Enqueue(@{ Dn = $m; Via = @() }) }
        if ($null -ne $p.Rid) {
            foreach ($u in @($Inventory.Users)) {
                if ($u.PSObject.Properties['PrimaryGroupId'] -and [int]$u.PrimaryGroupId -eq $p.Rid) { $queue.Enqueue(@{ Dn = $u.Dn; Via = @() }) }
            }
        }
        while ($queue.Count) {
            $item = $queue.Dequeue()
            $key = ([string]$item.Dn).ToLowerInvariant()
            $hit = $byDn[$key]
            $kind = if ($hit) { $hit.Kind } else { 'foreign' }
            if (-not $seen.ContainsKey($key)) {
                $seen[$key] = $true
                $enabled = $null
                if ($kind -in 'user', 'computer') { $enabled = -not (ConvertFrom-UserAccountControl $hit.Obj.Uac).Disabled }
                [pscustomobject]@{
                    Group    = $p.Group.Name
                    Member   = if ($hit) { $hit.Name } else { $item.Dn }
                    MemberDn = $item.Dn
                    Kind     = $kind
                    Via      = (($item.Via | ForEach-Object { $_.Name }) -join ' > ')
                    ViaNonPrivileged = [bool]($item.Via | Where-Object { -not $privDns.ContainsKey($_.Dn) })
                    Enabled  = $enabled
                }
            }
            if ($kind -eq 'group' -and -not $visited.ContainsKey($key)) {
                $visited[$key] = $true
                foreach ($m in @($hit.Obj.Members)) {
                    $queue.Enqueue(@{ Dn = $m; Via = @($item.Via) + @(@{ Name = $hit.Name; Dn = $key }) })
                }
            }
        }
    }
}

# ---------------------------------------------------------------- rules (pure)

function Get-AdFinding {
    <# Applies the rule catalog to a snapshot. No directory access. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Inventory,
        [datetime]$Now = [datetime]::UtcNow,
        [int]$StaleDays = 45,
        [int]$NeverUsedGraceDays = 30,
        [int]$KrbtgtMaxAgeDays = 180,
        [int]$MinPasswordLength = 14,
        [int]$MaxLockoutThreshold = 5,
        [int]$MinPasswordHistory = 24,
        [int]$MaxPasswordAgeDays = 365
    )
    $Now = $Now.ToUniversalTime()
    $membership = @(Get-PrivilegedMembership -Inventory $Inventory)
    $privUsers = @{}
    foreach ($m in $membership | Where-Object Kind -eq 'user') { $privUsers[$m.MemberDn.ToLowerInvariant()] = $true }
    $domainSid = $Inventory.Domain.Sid

    foreach ($u in @($Inventory.Users)) {
        $f = ConvertFrom-UserAccountControl $u.Uac
        $name = $u.SamAccountName
        $isPriv = $privUsers.ContainsKey($u.Dn.ToLowerInvariant())
        $isKrbtgt = $name -eq 'krbtgt'
        $isGuest = $u.Sid -and $domainSid -and $u.Sid -eq "$domainSid-501"
        $last = ConvertTo-UtcDate $u.LastLogon
        $created = ConvertTo-UtcDate $u.WhenCreated
        $tag = if ($isPriv) { ' (privileged)' } else { '' }

        if ($isGuest -and -not $f.Disabled) {
            New-Finding 'AAR-017' 'Medium' $name 'Guest is enabled' 'Disable the Guest account.'
        }
        if ($f.Disabled) {
            if ($isPriv) { New-Finding 'AAR-016' 'Low' $name 'Disabled but still a member of a privileged group' 'Remove the disabled account from privileged groups.' }
            continue
        }
        if ($isKrbtgt -or $isGuest) { continue }

        if ($last) {
            $idle = [int]($Now - $last).TotalDays
            if ($idle -gt $StaleDays) {
                New-Finding 'AAR-001' ($isPriv ? 'High' : 'Medium') $name "Last logon $idle days ago (threshold $StaleDays)$tag" 'Confirm with the owner, then disable; delete after the retention period.'
            }
        } elseif ($created -and ($Now - $created).TotalDays -gt $NeverUsedGraceDays) {
            New-Finding 'AAR-002' ($isPriv ? 'High' : 'Medium') $name "Created $([int]($Now - $created).TotalDays) days ago and never logged on$tag" 'Confirm the account is needed; disable it if not.'
        }
        if ($f.PasswordNeverExpires) {
            New-Finding 'AAR-003' ($isPriv ? 'Medium' : 'Low') $name "Password never expires$tag" 'Clear the flag, or move service accounts to a group managed service account (gMSA).'
        }
        if ($f.PasswordNotRequired) {
            New-Finding 'AAR-004' 'High' $name "PASSWD_NOTREQD is set$tag" 'Clear PASSWD_NOTREQD and set a strong password.'
        }
        if ($f.ReversibleEncryption) {
            New-Finding 'AAR-005' 'High' $name "Reversible encryption enabled$tag" 'Clear the flag and reset the password so no reversible copy remains.'
        }
        $spns = @($u.Spns | Where-Object { $_ })
        if ($spns.Count) {
            New-Finding 'AAR-006' ($isPriv ? 'High' : 'Medium') $name "$($spns.Count) SPN(s) on a user account, e.g. $($spns[0])$tag" 'Use a gMSA, or a 25+ character random password with AES-only Kerberos; remove privileged rights.'
        }
        if ($f.DontRequirePreauth) {
            New-Finding 'AAR-007' 'High' $name "Pre-authentication not required$tag" 'Re-enable Kerberos pre-authentication.'
        }
        if ($isPriv -and -not $f.NotDelegated) {
            New-Finding 'AAR-009' 'Low' $name 'Privileged and not marked "sensitive and cannot be delegated"' 'Set NOT_DELEGATED or add the account to Protected Users.'
        }
        if (-not $isPriv -and $u.PSObject.Properties['AdminCount'] -and [int]$u.AdminCount -eq 1) {
            New-Finding 'AAR-010' 'Low' $name 'adminCount=1 but no privileged membership; ACL inheritance likely still blocked' 'Clear adminCount and re-enable inheritance on the object.'
        }
        if ($f.TrustedForDelegation) {
            New-Finding 'AAR-011' 'High' $name 'User trusted for unconstrained delegation' 'Remove unconstrained delegation; use constrained or resource-based delegation.'
        }
        if ($u.PSObject.Properties['Description'] -and $u.Description -and ($u.Description -eq $script:Redacted -or $u.Description -match $script:PasswordPattern)) {
            # The description itself is never copied into the finding: it may hold a live secret.
            New-Finding 'AAR-015' 'High' $name 'Description matches a password pattern (value withheld)' 'Remove the text, rotate the password, and check who could read the attribute.'
        }
    }

    foreach ($c in @($Inventory.Computers)) {
        $f = ConvertFrom-UserAccountControl $c.Uac
        if ($f.Disabled) { continue }
        if ($f.TrustedForDelegation -and -not $f.DomainController) {
            New-Finding 'AAR-011' 'High' $c.Name 'Computer trusted for unconstrained delegation' 'Remove unconstrained delegation; use constrained or resource-based delegation.'
        }
        $last = ConvertTo-UtcDate $c.LastLogon
        if ($last -and ($Now - $last).TotalDays -gt $StaleDays) {
            New-Finding 'AAR-014' 'Low' $c.Name "Last logon $([int]($Now - $last).TotalDays) days ago" 'Confirm the asset is retired, then disable and remove it.'
        }
    }

    foreach ($m in $membership) {
        if ($m.ViaNonPrivileged -and $m.Kind -ne 'group') {
            New-Finding 'AAR-008' 'Medium' $m.Member "$($m.Group) via $($m.Via)" 'Grant privilege by direct, reviewed membership; remove the nesting.'
        }
    }

    $p = $Inventory.Domain.Policy
    $problems = @()
    if ([int]$p.MinPwdLength -lt $MinPasswordLength) { $problems += "minimum length $($p.MinPwdLength) (< $MinPasswordLength)" }
    if ([int]$p.LockoutThreshold -eq 0) { $problems += 'account lockout disabled (threshold 0)' }
    elseif ([int]$p.LockoutThreshold -gt $MaxLockoutThreshold) { $problems += "lockout threshold $($p.LockoutThreshold) (> $MaxLockoutThreshold)" }
    if ([int]$p.PwdHistoryLength -lt $MinPasswordHistory) { $problems += "history $($p.PwdHistoryLength) (< $MinPasswordHistory)" }
    if ([int]$p.MaxPwdAgeDays -eq 0 -or [int]$p.MaxPwdAgeDays -gt $MaxPasswordAgeDays) { $problems += "maximum age $($p.MaxPwdAgeDays) days (0 or > $MaxPasswordAgeDays)" }
    if ($problems) {
        $sev = if ([int]$p.MinPwdLength -lt 8 -or [int]$p.LockoutThreshold -eq 0) { 'High' } else { 'Medium' }
        New-Finding 'AAR-012' $sev $Inventory.Domain.Name ($problems -join '; ') 'Update the Default Domain Policy (or a fine-grained password policy) to the benchmark values.'
    }

    $k = ConvertTo-UtcDate $Inventory.Domain.KrbtgtPwdLastSet
    if ($k -and ($Now - $k).TotalDays -gt $KrbtgtMaxAgeDays) {
        New-Finding 'AAR-013' 'Medium' 'krbtgt' "Password last set $([int]($Now - $k).TotalDays) days ago (threshold $KrbtgtMaxAgeDays)" 'Rotate krbtgt twice, allowing replication between the resets.'
    }
}

# ---------------------------------------------------------------- access review campaign

function Export-AccessReview {
    <# Writes a reviewer template: one row per privileged membership, with blank Decision/Reviewer/Justification. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Inventory, [Parameter(Mandatory)][string]$Path)
    $rows = Get-PrivilegedMembership -Inventory $Inventory | ForEach-Object {
        [pscustomobject]@{
            Group = $_.Group; Member = $_.Member; Kind = $_.Kind; Via = $_.Via; Enabled = $_.Enabled
            MemberDn = $_.MemberDn; Decision = ''; Reviewer = ''; Justification = ''
        }
    }
    $rows | Export-Csv -Path $Path -Encoding utf8
    $rows
}

function Test-AccessReview {
    <# Compares a completed review (Decision = Keep or Remove) with current membership. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Inventory, [Parameter(Mandatory)][object[]]$Review)
    $current = @{}
    foreach ($m in Get-PrivilegedMembership -Inventory $Inventory) { $current["$($m.Group)|$($m.MemberDn)".ToLowerInvariant()] = $m }
    $reviewed = @{}
    foreach ($r in $Review) {
        $key = "$($r.Group)|$($r.MemberDn)".ToLowerInvariant()
        $reviewed[$key] = $true
        $obj = "$($r.Member) in $($r.Group)"
        $decision = ([string]$r.Decision).Trim()
        if (-not $current.ContainsKey($key)) { continue }
        if ($decision -eq 'Remove') {
            New-Finding 'AAR-R01' 'High' $obj "Reviewer $($r.Reviewer) approved removal; membership still present" 'Remove the membership and record the change ticket.'
        } elseif ($decision -eq 'Keep') {
            if (-not ([string]$r.Justification).Trim()) { New-Finding 'AAR-R04' 'Low' $obj "Kept by $($r.Reviewer) with no justification" 'Record why the access is needed.' }
        } else {
            New-Finding 'AAR-R02' 'Medium' $obj 'No reviewer decision' 'Have the owner mark Keep or Remove.'
        }
    }
    foreach ($key in $current.Keys) {
        if (-not $reviewed.ContainsKey($key)) {
            $m = $current[$key]
            New-Finding 'AAR-R03' 'Medium' "$($m.Member) in $($m.Group)" 'Not in the last review; granted since' 'Confirm it went through the access request process.'
        }
    }
}

# ---------------------------------------------------------------- collector (Windows, domain-joined)

function Get-AdInventory {
    <# Reads users, computers, groups and the domain password policy over LDAP. Requires no RSAT module. #>
    [CmdletBinding()]
    param([string]$Server)
    if (-not $IsWindows) { throw 'Get-AdInventory needs Windows (System.DirectoryServices); review a saved snapshot with -InventoryPath instead.' }
    Add-Type -AssemblyName System.DirectoryServices
    $prefix = if ($Server) { "LDAP://$Server/" } else { 'LDAP://' }
    $root = [System.DirectoryServices.DirectoryEntry]::new("${prefix}RootDSE")
    $baseDn = [string]$root.Properties['defaultNamingContext'][0]
    $base = [System.DirectoryServices.DirectoryEntry]::new("$prefix$baseDn")

    function Find([string]$Filter, [string[]]$Props) {
        $s = [System.DirectoryServices.DirectorySearcher]::new($base, $Filter, $Props)
        $s.PageSize = 1000
        $s.FindAll()
    }
    function One($r, [string]$p) { if ($r.Properties.Contains($p)) { $r.Properties[$p][0] } else { $null } }
    function Sid($r) { $b = One $r 'objectsid'; if ($b) { [System.Security.Principal.SecurityIdentifier]::new([byte[]]$b, 0).Value } }
    function Iso($d) { if ($d) { ([datetime]$d).ToUniversalTime().ToString('o') } }

    $dom = (Find '(objectClass=domainDNS)' @('objectsid', 'minpwdlength', 'pwdhistorylength', 'maxpwdage', 'lockoutthreshold'))[0]
    $maxAge = [long](One $dom 'maxpwdage')
    $policy = [pscustomobject]@{
        MinPwdLength     = [int](One $dom 'minpwdlength')
        PwdHistoryLength = [int](One $dom 'pwdhistorylength')
        MaxPwdAgeDays    = if ($maxAge -eq [long]::MinValue -or $maxAge -eq 0) { 0 } else { [int]([math]::Abs($maxAge) / 864000000000) }
        LockoutThreshold = [int](One $dom 'lockoutthreshold')
    }
    $userProps = @('samaccountname', 'distinguishedname', 'useraccountcontrol', 'lastlogontimestamp', 'pwdlastset', 'whencreated', 'serviceprincipalname', 'admincount', 'description', 'objectsid', 'primarygroupid')
    $users = foreach ($r in Find '(&(objectCategory=person)(objectClass=user))' $userProps) {
        [pscustomobject]@{
            SamAccountName = [string](One $r 'samaccountname'); Dn = [string](One $r 'distinguishedname'); Sid = Sid $r
            Uac = [long](One $r 'useraccountcontrol'); PrimaryGroupId = [int](One $r 'primarygroupid')
            LastLogon = Iso (ConvertFrom-FileTime (One $r 'lastlogontimestamp')); PwdLastSet = Iso (ConvertFrom-FileTime (One $r 'pwdlastset'))
            WhenCreated = Iso (One $r 'whencreated'); Spns = @($r.Properties['serviceprincipalname'] | ForEach-Object { [string]$_ })
            AdminCount = [int](One $r 'admincount'); Description = Protect-Description ([string](One $r 'description'))
        }
    }
    $computers = foreach ($r in Find '(objectCategory=computer)' @('name', 'distinguishedname', 'useraccountcontrol', 'lastlogontimestamp', 'operatingsystem', 'whencreated')) {
        [pscustomobject]@{
            Name = [string](One $r 'name'); Dn = [string](One $r 'distinguishedname'); Uac = [long](One $r 'useraccountcontrol')
            OperatingSystem = [string](One $r 'operatingsystem'); LastLogon = Iso (ConvertFrom-FileTime (One $r 'lastlogontimestamp'))
            WhenCreated = Iso (One $r 'whencreated')
        }
    }
    $groups = foreach ($r in Find '(objectCategory=group)' @('samaccountname', 'distinguishedname', 'objectsid', 'member')) {
        [pscustomobject]@{
            Name = [string](One $r 'samaccountname'); Dn = [string](One $r 'distinguishedname'); Sid = Sid $r
            Members = @($r.Properties['member'] | ForEach-Object { [string]$_ })
        }
    }
    $domainSid = Sid $dom
    $krbtgt = $users | Where-Object { $_.Sid -eq "$domainSid-502" } | Select-Object -First 1
    [pscustomobject]@{
        Domain    = [pscustomobject]@{
            Name = ($baseDn -replace '^DC=', '' -replace ',DC=', '.'); Dn = $baseDn; Sid = $domainSid
            CollectedAt = [datetime]::UtcNow.ToString('o'); Policy = $policy
            KrbtgtPwdLastSet = if ($krbtgt) { $krbtgt.PwdLastSet } else { $null }
        }
        Users     = @($users)
        Computers = @($computers)
        Groups    = @($groups)
    }
}

# ---------------------------------------------------------------- reports

function ConvertTo-AdMarkdown {
    <# Markdown report: summary, findings ordered by severity, and a control-coverage matrix. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Inventory, [AllowEmptyCollection()][object[]]$Finding = @())
    $order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
    $sorted = @($Finding | Sort-Object { $order[$_.Severity] }, Id, Object)
    $count = { param($s) @($Finding | Where-Object Severity -eq $s).Count }
    $out = [System.Collections.Generic.List[string]]::new()
    $out.Add("# AD access review: $($Inventory.Domain.Name)")
    $out.Add('')
    $out.Add("Snapshot $((ConvertTo-UtcDate $Inventory.Domain.CollectedAt).ToString('yyyy-MM-dd HH:mm')) UTC: $(@($Inventory.Users).Count) users, $(@($Inventory.Computers).Count) computers, $(@($Inventory.Groups).Count) groups.")
    $out.Add('')
    $out.Add("**$($Finding.Count) findings**: $(& $count 'High') high, $(& $count 'Medium') medium, $(& $count 'Low') low.")
    $out.Add('')
    $out.Add('| Severity | Rule | Object | Detail | CIS | NIST 800-53 | ATT&CK |')
    $out.Add('| --- | --- | --- | --- | --- | --- | --- |')
    foreach ($f in $sorted) { $out.Add("| $($f.Severity) | $($f.Id) $($f.Title) | $($f.Object) | $($f.Detail -replace '\|', '/') | $($f.Cis) | $($f.Nist) | $($f.Attack) |") }
    $out.Add('')
    $out.Add('## Control coverage')
    $out.Add('')
    $out.Add('| Rule | Check | CIS | NIST 800-53 | Result |')
    $out.Add('| --- | --- | --- | --- | --- |')
    foreach ($c in Get-RuleCatalog | Where-Object { $_.Id -notlike 'AAR-R*' }) {
        $n = @($Finding | Where-Object Id -eq $c.Id).Count
        $res = if ($n) { "Fail ($n)" } else { 'Pass' }
        $out.Add("| $($c.Id) | $($c.Title) | $($c.Cis) | $($c.Nist) | $res |")
    }
    $out -join "`n"
}

function Invoke-AdAccessReview {
    <# Collects (or loads) a snapshot, runs the rules and an optional completed review, and writes reports. #>
    [CmdletBinding()]
    param(
        [string]$OutDir = 'out',
        [string]$InventoryPath,
        [string]$ReviewPath,
        [datetime]$Now = [datetime]::UtcNow
    )
    $inv = if ($InventoryPath) { Get-Content $InventoryPath -Raw | ConvertFrom-Json } else { Get-AdInventory }
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $findings = @(Get-AdFinding -Inventory $inv -Now $Now)
    if ($ReviewPath) { $findings += @(Test-AccessReview -Inventory $inv -Review @(Import-Csv $ReviewPath)) }
    $inv | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $OutDir 'inventory.json') -Encoding utf8
    ConvertTo-Json -InputObject $findings -Depth 5 | Set-Content (Join-Path $OutDir 'findings.json') -Encoding utf8
    $findings | Export-Csv (Join-Path $OutDir 'findings.csv') -Encoding utf8
    ConvertTo-AdMarkdown -Inventory $inv -Finding $findings | Set-Content (Join-Path $OutDir 'report.md') -Encoding utf8
    Export-AccessReview -Inventory $inv -Path (Join-Path $OutDir 'access-review.csv') | Out-Null
    [pscustomobject]@{ Inventory = $inv; Findings = $findings }
}

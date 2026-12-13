# Seeds the throwaway domain with common misconfigurations (one per rule that can be reproduced on a new domain).
# Account passwords are random and never leave the VM.
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
function Pw { $b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); ConvertTo-SecureString ('Aa1!' + [Convert]::ToBase64String($b)) -AsPlainText -Force }
$dn = (Get-ADDomain).DistinguishedName
New-ADOrganizationalUnit Corp -Path $dn -ProtectedFromAccidentalDeletion $false
New-ADOrganizationalUnit Service -Path "OU=Corp,$dn" -ProtectedFromAccidentalDeletion $false
$ou = "OU=Corp,$dn"; $svc = "OU=Service,OU=Corp,$dn"
function U($n, $path = $ou) { New-ADUser $n -Path $path -AccountPassword (Pw) -Enabled $true -PassThru }

U alice | Out-Null
U svc_sql $svc | Set-ADUser -ServicePrincipalNames @{ Add = 'MSSQLSvc/sql01.aarlab.test:1433' } -PasswordNeverExpires $true
U svc_web $svc | Set-ADUser -ServicePrincipalNames @{ Add = 'HTTP/web01.aarlab.test' } -Description 'Web app pool; password rotation handled by IT'
U eve.asrep | Set-ADAccountControl -DoesNotRequirePreAuth $true
U frank.nopwd | Set-ADAccountControl -PasswordNotRequired $true
U gina.revenc | Set-ADUser -AllowReversiblePasswordEncryption $true
U old.admin | Set-ADUser -Replace @{ adminCount = 1 }
U helpdesk1 | Set-ADUser -Description 'Temp password: Welcome-Lab-2026'
U ex.admin | Out-Null
U da.protected | Set-ADAccountControl -AccountNotDelegated $true

New-ADGroup 'SQL Admins' -GroupScope Global -Path $ou
Add-ADGroupMember 'SQL Admins' svc_sql
Add-ADGroupMember 'Domain Admins' 'SQL Admins', ex.admin, da.protected
Disable-ADAccount ex.admin
New-ADComputer APP01 -Path "CN=Computers,$dn" -TrustedForDelegation $true
'seeded'

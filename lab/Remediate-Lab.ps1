# Applies the fixes the access review and findings call for; svc_web stays as an accepted, documented risk.
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
Remove-ADGroupMember 'Domain Admins' 'SQL Admins', ex.admin -Confirm:$false
Set-ADAccountControl frank.nopwd -PasswordNotRequired $false
Set-ADAccountControl eve.asrep -DoesNotRequirePreAuth $false
Set-ADUser gina.revenc -AllowReversiblePasswordEncryption $false
Set-ADUser helpdesk1 -Clear description
Set-ADUser old.admin -Clear adminCount
Set-ADComputer APP01 -TrustedForDelegation $false
Set-ADUser svc_sql -PasswordNeverExpires $false
Get-ADUser -Filter "SamAccountName -eq 'labadmin'" | Set-ADAccountControl -AccountNotDelegated $true
Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DNSRoot -MinPasswordLength 14 -LockoutThreshold 5 `
    -LockoutDuration '00:15:00' -LockoutObservationWindow '00:15:00' -MaxPasswordAge '365.00:00:00'
'remediated'

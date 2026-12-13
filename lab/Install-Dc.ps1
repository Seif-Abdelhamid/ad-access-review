# Runs on the VM through Azure Run Command (Windows PowerShell 5.1): installs AD DS and creates a new forest.
# The DSRM password is random and never leaves the VM; the lab is destroyed after the run.
$ErrorActionPreference = 'Stop'
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Out-Null
$bytes = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$dsrm = ConvertTo-SecureString ('Aa1!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
Import-Module ADDSDeployment
Install-ADDSForest -DomainName 'aarlab.test' -DomainNetbiosName 'AARLAB' -SafeModeAdministratorPassword $dsrm `
    -InstallDns -NoRebootOnCompletion -Force -WarningAction SilentlyContinue | Out-Null
'promoted; reboot required'

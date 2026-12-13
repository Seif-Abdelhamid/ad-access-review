@{
    RootModule        = 'AdAccessReview.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = '8c2f7a51-3d64-4b0e-9f1a-6e2d4c8b7a13'
    Author            = 'Seif Abdelhamid'
    Description       = 'Active Directory account hygiene and privileged-access review mapped to CIS Controls v8 and NIST SP 800-53.'
    PowerShellVersion = '7.2'
    FunctionsToExport = @('ConvertFrom-UserAccountControl', 'ConvertFrom-FileTime', 'Protect-Description', 'Get-RuleCatalog', 'Get-PrivilegedMembership',
        'Get-AdFinding', 'Export-AccessReview', 'Test-AccessReview', 'Get-AdInventory', 'ConvertTo-AdMarkdown', 'Invoke-AdAccessReview')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}

function Test-CeSafeAttachmentsForCollaboration {
    <#
    .SYNOPSIS
    Checks that Safe Attachments for SharePoint, OneDrive and Microsoft Teams is on.

    .DESCRIPTION
    Reads the tenant's ATP policy for Office 365 with Get-MtExo and passes when EnableATPForSPOTeamsODB is
    on. This feature is part of Microsoft Defender for Office 365 Plan 1. Maester's built-in
    CIS.M365.2.1.5 also requires Safe Documents, which needs Microsoft 365 E5 or the Defender Suite, so a
    Plan 1 tenant can never pass it; this check reads only the Plan 1 setting.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6011',
        Title              = 'Safe Attachments scans files in SharePoint, OneDrive and Microsoft Teams',
        Product            = 'defender',
        RelatedProduct     = ('sharepoint', 'teams'),
        Feature            = 'safe-attachments',
        Area               = 'email-protection',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1080', 'T1204.002'),
        Control            = 'ncsc-cyber-essentials:A8.2',
        Service            = 'ExchangeOnline',
        License            = 'ATP_ENTERPRISE',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $policies = @(Get-MtExo -Request AtpPolicyForO365)
    if ($policies.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Exchange Online returned no ATP policy for Office 365, so the Safe Attachments setting for SharePoint, OneDrive and Teams cannot be read. Check the tenant has Microsoft Defender for Office 365 and that Get-AtpPolicyForO365 returns the Default policy.'
        return
    }

    $table = "| Policy | EnableATPForSPOTeamsODB |`n| --- | --- |`n" +
        (($policies | ForEach-Object { "| $(Get-MtSafeMarkdown -Text ([string]$_.Identity)) | $($_.EnableATPForSPOTeamsODB) |" }) -join "`n")
    $off = @($policies | Where-Object { $_.EnableATPForSPOTeamsODB -ne $true })
    if ($off.Count -eq 0) {
        Add-MtTestResultDetail -Result "Well done. Safe Attachments for SharePoint, OneDrive and Microsoft Teams is on.`n`n$table"
        return $true
    }
    Add-MtTestResultDetail -Result "Safe Attachments for SharePoint, OneDrive and Microsoft Teams is off, so malicious files shared there are not detected and blocked.`n`n$table"
    return $false
}

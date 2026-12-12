function Test-CeSharePointInfectedFileDownload {
    <#
    .SYNOPSIS
    Checks that SharePoint Online blocks the download of files that Safe Attachments found to be malicious.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.7.3.1.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6014',
        Title              = 'Files found to be infected cannot be downloaded from SharePoint, OneDrive or Teams',
        Product            = 'sharepoint',
        RelatedProduct     = 'defender',
        Feature            = 'access-control',
        Area               = 'email-protection',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1080', 'T1204.002'),
        Control            = 'ncsc-cyber-essentials:A8.2',
        Service            = 'SharePointOnline',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.7.3.1'
}

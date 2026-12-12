function Test-CeAdminConsentWorkflow {
    <#
    .SYNOPSIS
    Checks that the admin consent workflow is on.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.5.1.5.2:
    users who need an application ask an administrator to approve it.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3002',
        Title              = 'The admin consent workflow is on',
        Product            = 'entra',
        Feature            = 'app-consent',
        Area               = 'applications',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1528'),
        Control            = 'ncsc-cyber-essentials:A5.1',
        Service            = 'Graph',
        Tag                = 'CE'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.5.1.5.2'
}

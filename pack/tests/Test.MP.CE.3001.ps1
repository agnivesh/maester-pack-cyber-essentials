function Test-CeUserAppConsentBlocked {
    <#
    .SYNOPSIS
    Checks that users cannot consent to applications.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.5.1.5.1:
    users cannot grant applications access to organisational data on their own behalf.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3001',
        Title              = 'Users cannot consent to applications',
        Product            = 'entra',
        Feature            = 'app-consent',
        Area               = 'applications',
        ResourceType       = 'Tenant',
        Severity           = 'High',
        UserImpact         = 'Medium',
        ImplementationCost = 'Low',
        Mitre              = ('T1528', 'T1566.002'),
        Control            = 'ncsc-cyber-essentials:A5.1',
        Service            = 'Graph',
        Tag                = 'CE'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.5.1.5.1'
}

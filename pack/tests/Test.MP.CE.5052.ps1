function Test-CeCloudOnlyAdministrator {
    <#
    .SYNOPSIS
    Checks that every account holding an administrator role is cloud-only.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.1.1.1: no member of an administrator role, or Global Reader, is
    synchronised from on-premises Active Directory, so administrator accounts are separate identities.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5052',
        Title              = 'Administrator accounts are cloud-only accounts',
        Product            = 'microsoft-365',
        RelatedProduct     = 'entra',
        Feature            = 'administrative-accounts',
        Area               = 'privileged-access',
        ResourceType       = 'User',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.002', 'T1078.004', 'T1556.007'),
        Control            = 'ncsc-cyber-essentials:A7.6',
        Service            = 'Graph',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.1.1.1'
}

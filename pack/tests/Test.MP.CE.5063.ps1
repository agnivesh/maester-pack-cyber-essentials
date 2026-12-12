function Test-CePrivilegedRoleActivation {
    <#
    .SYNOPSIS
    Checks that privileged roles are activated through Privileged Identity Management, not held permanently.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.5.3.1: every active privileged role assignment to a user or group
    was activated through PIM, apart from at most two listed emergency access accounts.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5063',
        Title              = 'Privileged roles are activated when needed, not assigned permanently',
        Product            = 'entra',
        Feature            = 'privileged-identity-management',
        Area               = 'privileged-access',
        ResourceType       = 'DirectoryRole',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004', 'T1098.003'),
        Control            = 'ncsc-cyber-essentials:A7.9',
        Service            = 'Graph',
        License            = ('AAD_PREMIUM_P2', 'Entra_Identity_Governance'),
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.5.3.1'
}

function Test-CeEntraJoinRegisteringUserLocalAdmin {
    <#
    .SYNOPSIS
    Checks that the user who joins a device to Entra ID is not made its local administrator.

    .DESCRIPTION
    Runs Maester's built-in test MT.1091, which reads the device registration policy setting for the
    registering user on Entra join.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5053',
        Title              = 'The user who joins a device to Entra ID is not made its local administrator',
        Product            = 'entra',
        Feature            = 'devices',
        Area               = 'privileged-access',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Medium',
        ImplementationCost = 'Low',
        Mitre              = ('T1078.004'),
        Control            = 'ncsc-cyber-essentials:A7.4',
        Service            = 'Graph',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'MT.1091'
}

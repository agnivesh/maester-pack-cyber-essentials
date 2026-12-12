function Test-CeEntraJoinGlobalAdministratorLocalAdmin {
    <#
    .SYNOPSIS
    Checks that Global Administrators are not made local administrators of devices joined to Entra ID.

    .DESCRIPTION
    Runs Maester's built-in test MT.1090, which reads the device registration policy setting that adds the
    Global Administrator role to the local Administrators group on Entra join.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5056',
        Title              = 'Global Administrators are not made local administrators when a device joins Entra ID',
        Product            = 'entra',
        Feature            = 'devices',
        Area               = 'privileged-access',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1078.004'),
        Control            = 'ncsc-cyber-essentials:A7.4',
        Service            = 'Graph',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'MT.1090'
}

function Test-CeGuestDirectoryAccessRestricted {
    <#
    .SYNOPSIS
    Checks that guest access to directory objects is restricted.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.5.1.6.2:
    guests have limited access, or none, to the properties and memberships of other directory objects.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3005',
        Title              = 'Guest access to directory objects is restricted',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'external-access',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1087.004', 'T1069.003'),
        Control            = 'ncsc-cyber-essentials:A5.2',
        Service            = 'Graph',
        Tag                = 'CE'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.5.1.6.2'
}

function Test-CeGuestInvitationLimited {
    <#
    .SYNOPSIS
    Checks that guest invitations are limited to administrators and users in guest-inviting roles.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.5.1.6.3:
    guest accounts are created only by people whose role allows it.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3004',
        Title              = 'Guest invitations are limited to administrators and users in guest-inviting roles',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'external-access',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Medium',
        ImplementationCost = 'Low',
        Mitre              = ('T1136.003'),
        Control            = 'ncsc-cyber-essentials:A5.2',
        Service            = 'Graph',
        Tag                = 'CE'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.5.1.6.3'
}

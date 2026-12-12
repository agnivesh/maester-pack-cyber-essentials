function Test-CeAdministratorWithoutMailbox {
    <#
    .SYNOPSIS
    Checks that no user with a mailbox holds a permanent, tenant-critical administrator role.

    .DESCRIPTION
    Runs Maester's built-in test MT.1028: users licensed for Exchange Online must not hold a permanent
    control-plane role assignment, so administrator accounts are kept apart from everyday email accounts.
    MT.1028 does not read eligible assignments or other administrator roles, so its pass is reported as
    Investigate.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5051',
        Title              = 'No user with a mailbox holds a permanent privileged administrator role',
        Product            = 'entra',
        Feature            = 'roles',
        Area               = 'privileged-access',
        ResourceType       = 'User',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004', 'T1566'),
        Control            = ('ncsc-cyber-essentials:A7.6', 'ncsc-cyber-essentials:A7.7'),
        Service            = 'Graph',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $reason = 'MT.1028 only reads permanent assignments of control-plane roles held by users with a mailbox. It does not read eligible assignments, assignments through groups, or roles such as Exchange Administrator and Intune Administrator. Confirm that no administrator account, in any role, has a mailbox or is used for email and browsing.'
    return Invoke-CeBuiltInCheck -TestId 'MT.1028' -PassedMeansInvestigate $reason
}

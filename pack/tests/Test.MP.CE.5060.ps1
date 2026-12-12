function Test-CeSmartLockoutThreshold {
    <#
    .SYNOPSIS
    Checks that Entra ID smart lockout locks an account after 10 or fewer failed sign-ins.

    .DESCRIPTION
    Runs Maester's built-in test EIDSCA.PR06, whose fixed limit of 10 failed attempts is the Cyber Essentials
    limit.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5060',
        Title              = 'Accounts lock after 10 or fewer failed sign-in attempts',
        Product            = 'entra',
        Feature            = 'password-protection',
        Area               = 'authentication',
        ResourceType       = 'Tenant',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1110'),
        Control            = 'ncsc-cyber-essentials:A7.10',
        Service            = 'Graph',
        License            = 'AAD_PREMIUM',
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'EIDSCA.PR06'
}

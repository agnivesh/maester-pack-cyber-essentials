function Test-CeSmartLockoutThreshold {
    <#
    .SYNOPSIS
    Checks that Entra ID smart lockout locks an account after 10 or fewer failed sign-ins.

    .DESCRIPTION
    Runs Maester's built-in test EIDSCA.PR06, whose fixed limit of 10 failed attempts is the Cyber Essentials
    limit.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5055',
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

    $failReason = 'Cyber Essentials A7.10 allows MFA (MP.CE.5001), throttling, or lockout after 10 or fewer failed attempts. If MFA is enforced for all users, a smart lockout threshold above 10 is not a Cyber Essentials failure on its own.'
    return Invoke-CeBuiltInCheck -TestId 'EIDSCA.PR06' -FailedMeansInvestigate $failReason
}

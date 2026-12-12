function Test-CeMfaRegistration {
    <#
    .SYNOPSIS
    Checks that every member user is registered for a method that can satisfy MFA.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.5.2.3.4, which reads the authentication methods registration
    report and lists member users that are not MFA capable.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5003',
        Title              = 'Every member user is registered for MFA',
        Product            = 'entra',
        Feature            = 'authentication-methods',
        Area               = 'authentication',
        ResourceType       = 'User',
        Severity           = 'Critical',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004', 'T1110.003'),
        Control            = 'ncsc-cyber-essentials:A7.17',
        Service            = 'Graph',
        License            = 'AAD_PREMIUM',
        Tag                = ('CE', 'CE+', 'AutoFail')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.5.2.3.4'
}

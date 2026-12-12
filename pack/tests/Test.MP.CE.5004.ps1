function Test-CeLegacyAuthenticationBlock {
    <#
    .SYNOPSIS
    Checks that legacy authentication, which cannot use MFA, is blocked.

    .DESCRIPTION
    Reads whether Security Defaults are on and whether the tenant has Entra ID P1, through
    Invoke-CeMfaEnforcementCheck. In a tenant with P1 that does not use Security Defaults it runs the CIS
    test for a Conditional Access policy that blocks legacy authentication for all users
    (CIS.M365.5.2.2.3). Security Defaults block legacy authentication too, so a tenant that uses them
    passes.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5004',
        Title              = 'Legacy authentication, which cannot use MFA, is blocked',
        Product            = 'entra',
        Feature            = 'conditional-access',
        Area               = 'authentication',
        ResourceType       = 'Tenant',
        Severity           = 'Critical',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004', 'T1110.003'),
        Control            = 'ncsc-cyber-essentials:A7.17',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:Policy.Read.All', 'Graph:Scope:Directory.Read.All'),
        Tag                = ('CE', 'CE+', 'AutoFail')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.3'
}

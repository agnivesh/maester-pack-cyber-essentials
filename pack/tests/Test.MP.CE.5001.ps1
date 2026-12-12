function Test-CeMfaForAllUser {
    <#
    .SYNOPSIS
    Checks that MFA is enforced for every user, through Security Defaults or Conditional Access.

    .DESCRIPTION
    Reads whether Security Defaults are on and whether the tenant has Entra ID P1, through
    Invoke-CeMfaEnforcementCheck. In a tenant with P1 that does not use Security Defaults it runs the CIS
    test for a Conditional Access policy that requires MFA for all users and all cloud apps
    (CIS.M365.5.2.2.2). No licence is required: a tenant without Entra ID P1 is checked through Security
    Defaults.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5001',
        Title              = 'MFA is enforced for every user',
        Product            = 'entra',
        Feature            = 'conditional-access',
        Area               = 'authentication',
        ResourceType       = 'Tenant',
        Severity           = 'Critical',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004', 'T1110'),
        Control            = 'ncsc-cyber-essentials:A7.17',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:Policy.Read.All', 'Graph:Scope:Directory.Read.All'),
        Tag                = ('CE', 'CE+', 'AutoFail')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Emergency-access (break-glass) accounts and groups that the MFA policy may exclude.
        [MaesterParameter(Setting = 'EmergencyAccessAccounts')]
        [object[]] $EmergencyAccessAccounts = @()
    )

    return Invoke-CeMfaEnforcementCheck -EmergencyAccessAccounts $EmergencyAccessAccounts -ConditionalAccessTestId 'CIS.M365.5.2.2.2'
}

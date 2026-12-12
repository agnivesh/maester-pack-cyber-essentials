function Test-CeMfaForGuest {
    <#
    .SYNOPSIS
    Checks that MFA is enforced for guests, through Security Defaults or Conditional Access.

    .DESCRIPTION
    Reads whether Security Defaults are on and whether the tenant has Entra ID P1, through
    Invoke-CeMfaEnforcementCheck. In a tenant with P1 that does not use Security Defaults it passes when a
    Conditional Access policy requires MFA for all users and all cloud apps (CIS.M365.5.2.2.2), which
    includes guests. Otherwise it runs Maester's test for a guest policy (MT.1016); that test accepts MFA
    OR'd with another grant and does not read exclusions, so its pass is Investigate. Security Defaults
    treat B2B guests like members, so a tenant that uses them passes.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5007',
        Title              = 'MFA is enforced for guests',
        Product            = 'entra',
        Feature            = 'conditional-access',
        Area               = 'authentication',
        ResourceType       = 'Tenant',
        Severity           = 'Critical',
        UserImpact         = 'Medium',
        ImplementationCost = 'Low',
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

    return Invoke-CeMfaEnforcementCheck -EmergencyAccessAccounts $EmergencyAccessAccounts -ConditionalAccessTestId 'MT.1016'
}

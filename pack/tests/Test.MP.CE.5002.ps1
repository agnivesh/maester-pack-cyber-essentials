function Test-CeMfaForAdministrator {
    <#
    .SYNOPSIS
    Checks that MFA is enforced for every administrator, through Security Defaults or Conditional Access.

    .DESCRIPTION
    Reads whether Security Defaults are on and whether the tenant has Entra ID P1, through
    Invoke-CeMfaEnforcementCheck. In a tenant with P1 that does not use Security Defaults it runs the CIS
    tests for a Conditional Access policy that requires MFA for all users (CIS.M365.5.2.2.2) or for the
    administrator roles (CIS.M365.5.2.2.1). No licence is required: a tenant without Entra ID P1 is checked
    through Security Defaults.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5002',
        Title              = 'MFA is enforced for every administrator',
        Product            = 'entra',
        Feature            = 'conditional-access',
        Area               = 'privileged-access',
        ResourceType       = 'Tenant',
        Severity           = 'Critical',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1078.004', 'T1110.003'),
        Control            = 'ncsc-cyber-essentials:A7.16',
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

    return Invoke-CeMfaEnforcementCheck -EmergencyAccessAccounts $EmergencyAccessAccounts -ConditionalAccessTestId 'CIS.M365.5.2.2.1'
}

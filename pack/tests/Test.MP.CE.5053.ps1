function Test-CeAdministratorLicence {
    <#
    .SYNOPSIS
    Checks that administrator accounts hold no licence with email or office applications.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.1.1.4: active administrator accounts are unlicensed or hold only
    Entra ID P1 or P2, so they cannot be used for email and everyday work.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5053',
        Title              = 'Administrator accounts have no licence for email or office applications',
        Product            = 'microsoft-365',
        RelatedProduct     = 'entra',
        Feature            = 'administrative-accounts',
        Area               = 'privileged-access',
        ResourceType       = 'User',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
        Mitre              = ('T1566'),
        Control            = 'ncsc-cyber-essentials:A7.7',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:RoleManagement.Read.Directory | Graph:Scope:RoleManagement.Read.All', 'Graph:Scope:Directory.Read.All'),
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.1.1.4'
}

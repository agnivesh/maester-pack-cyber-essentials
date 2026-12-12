function Test-CeCustomBannedPasswordList {
    <#
    .SYNOPSIS
    Checks that Entra ID enforces a custom list of banned passwords.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.5.2.3.2: the custom banned password list is enforced and holds at
    least one word.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5061',
        Title              = 'A custom banned password list is enforced',
        Product            = 'entra',
        Feature            = 'password-protection',
        Area               = 'authentication',
        ResourceType       = 'Tenant',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1110.003'),
        Control            = 'ncsc-cyber-essentials:A7.11',
        Service            = 'Graph',
        License            = 'AAD_PREMIUM',
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.5.2.3.2'
}

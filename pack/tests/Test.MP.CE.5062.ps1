function Test-CePasswordExpiry {
    <#
    .SYNOPSIS
    Checks that passwords do not expire.

    .DESCRIPTION
    Runs Maester's built-in test CISA.MS.AAD.6.1: every verified, managed domain has its password expiry set
    to never.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5062',
        Title              = 'Passwords are not forced to expire',
        Product            = 'entra',
        RelatedProduct     = 'microsoft-365',
        Feature            = 'password-protection',
        Area               = 'authentication',
        ResourceType       = 'Domain',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('None'),
        Control            = 'ncsc-cyber-essentials:A7.12',
        Service            = 'Graph',
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CISA.MS.AAD.6.1'
}

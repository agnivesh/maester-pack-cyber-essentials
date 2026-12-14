function Test-CeMalwareQuarantineAdminOnly {
    <#
    .SYNOPSIS
    Checks that every enabled anti-malware policy quarantines malware with the admin-only quarantine policy.

    .DESCRIPTION
    Runs Maester's built-in test CISA.MS.EXO.10.2.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6009',
        Title              = 'Email found to contain malware is quarantined where only administrators can release it',
        Product            = 'exchange',
        RelatedProduct     = 'defender',
        Feature            = 'anti-malware',
        Area               = 'email-protection',
        ResourceType       = 'Policy',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1204.002', 'T1566.001'),
        Control            = 'ncsc-cyber-essentials:A8.1',
        Service            = ('ExchangeOnline', 'Graph'),
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CISA.MS.EXO.10.2'
}

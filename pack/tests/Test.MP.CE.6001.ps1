function Test-CeDefenderRealTimeProtection {
    <#
    .SYNOPSIS
    Checks that assigned Intune Defender Antivirus policies turn on real-time protection.

    .DESCRIPTION
    Runs Maester's built-in test MT.1153.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6001',
        Title              = 'Microsoft Defender real-time protection is on for Windows devices',
        Product            = 'defender',
        RelatedProduct     = 'intune',
        Feature            = 'endpoint-antivirus',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1204.002'),
        Control            = 'ncsc-cyber-essentials:A8.1',
        Service            = 'Graph',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'MT.1153'
}

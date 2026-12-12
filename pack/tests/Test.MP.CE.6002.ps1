function Test-CeDefenderCloudProtection {
    <#
    .SYNOPSIS
    Checks that assigned Intune Defender Antivirus policies turn on cloud-delivered protection.

    .DESCRIPTION
    Runs Maester's built-in test MT.1150.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6002',
        Title              = 'Microsoft Defender cloud-delivered protection is on for Windows devices',
        Product            = 'defender',
        RelatedProduct     = 'intune',
        Feature            = 'endpoint-antivirus',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1204.002'),
        Control            = 'ncsc-cyber-essentials:A8.2',
        Service            = 'Graph',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'MT.1150'
}

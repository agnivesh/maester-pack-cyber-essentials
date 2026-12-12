function Test-CeDefenderSignatureUpdateInterval {
    <#
    .SYNOPSIS
    Checks that assigned Intune Defender Antivirus policies check for signature updates every 1 to 4 hours.

    .DESCRIPTION
    Runs Maester's built-in test MT.1163.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6003',
        Title              = 'Microsoft Defender checks for new signatures every 1 to 4 hours on Windows devices',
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

    return Invoke-CeBuiltInCheck -TestId 'MT.1163'
}

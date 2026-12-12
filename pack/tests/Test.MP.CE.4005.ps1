function Test-CeWindowsFeatureUpdateSupportedBuild {
    <#
    .SYNOPSIS
    Checks that no Intune Windows feature update policy targets a Windows build past its end of support.

    .DESCRIPTION
    Runs Maester's built-in test MT.1102, which reads the end-of-support date Intune records for each
    feature update policy. The built-in test skips when the tenant has no feature update policy.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.4005',
        Title              = 'Windows feature update policies keep devices on a supported Windows version',
        Product            = 'intune',
        Feature            = 'device-configuration',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'High',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = 'None',
        Control            = 'ncsc-cyber-essentials:A6.1',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'MT.1102'
}

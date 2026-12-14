function Test-CeUnassignedDeviceCompliance {
    <#
    .SYNOPSIS
    Checks that Intune marks a device without a compliance policy as not compliant.

    .DESCRIPTION
    Runs Maester's built-in test MT.1054. A device that no compliance policy targets would otherwise count as
    compliant, and pass a Conditional Access policy that requires a compliant device without meeting any
    Cyber Essentials control.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.1002',
        Title              = 'Devices without a compliance policy are marked not compliant',
        Product            = 'intune',
        Feature            = 'device-compliance',
        Area               = 'devices',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004'),
        Control            = ('ncsc-cyber-essentials:A2.6'),
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $failReason = 'Cyber Essentials does not mandate this Intune setting directly, but if you rely on Conditional Access device compliance to control scope, confirm that every managed device is targeted by a compliance policy.'
    return Invoke-CeBuiltInCheck -TestId 'MT.1054' -FailedMeansInvestigate $failReason
}

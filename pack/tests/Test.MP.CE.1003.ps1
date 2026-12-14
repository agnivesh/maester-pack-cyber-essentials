function Test-CeCompliantDeviceRequirement {
    <#
    .SYNOPSIS
    Checks that a Conditional Access policy requires a compliant device.

    .DESCRIPTION
    Runs Maester's built-in test MT.1001. Requiring a compliant device keeps devices that Intune does not
    manage, including home workers' personal devices, away from organisational data, so every device that
    reaches the data is one the organisation can see and configure. MT.1001 does not read the policy's
    users, apps or grant operator, so its pass is reported as Investigate.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.1003',
        Title              = 'A Conditional Access policy requires a compliant device',
        Product            = 'entra',
        Feature            = 'conditional-access',
        Area               = 'access-control',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004'),
        Control            = ('ncsc-cyber-essentials:A2.4.1', 'ncsc-cyber-essentials:A2.6'),
        Service            = 'Graph',
        License            = 'AAD_PREMIUM',
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $passReason = 'MT.1001 passes on any enabled policy that includes the compliant-device grant, even when it is one of several grants the user can choose, or the policy targets one user or one app. Confirm a policy requires a compliant device for all users and all resources, with no exclusions other than emergency-access accounts.'
    $failReason = 'Cyber Essentials allows BYOD and other scoping approaches (such as Intune app protection / MAM or documented device controls). Confirm how unmanaged devices are kept out of scope or brought into compliance.'
    return Invoke-CeBuiltInCheck -TestId 'MT.1001' -PassedMeansInvestigate $passReason -FailedMeansInvestigate $failReason
}

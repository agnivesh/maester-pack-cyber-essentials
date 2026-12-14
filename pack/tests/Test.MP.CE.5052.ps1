function Test-CeStaleAdministrator {
    <#
    .SYNOPSIS
    Checks that no unused account holds a privileged role.

    .DESCRIPTION
    Runs Maester's built-in test MT.1029, which reads the Privileged Identity Management alert for privileged
    role holders who have not signed in recently. MT.1029 passes when the alert is not active, including
    when it is turned off, and is not a review of who holds administrator access, so its pass is reported
    as Investigate.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5052',
        Title              = 'No unused account holds a privileged role',
        Product            = 'entra',
        Feature            = 'privileged-identity-management',
        Area               = 'privileged-access',
        ResourceType       = 'User',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1078.004'),
        Control            = 'ncsc-cyber-essentials:A7.9',
        Service            = 'Graph',
        License            = 'AAD_PREMIUM_P2',
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $passReason = 'MT.1029 passes when the Privileged Identity Management alert for stale privileged accounts is not active, which is also the case when the alert is turned off, and it does not review who should hold administrator access. Confirm the alert is enabled under PIM alert settings, and record the latest review of administrator role holders.'
    $failReason = 'An active PIM stale-account alert flags potentially unused privileged accounts for review; confirm whether each flagged account still needs its administrative role or remove the assignment.'
    return Invoke-CeBuiltInCheck -TestId 'MT.1029' -PassedMeansInvestigate $passReason -FailedMeansInvestigate $failReason
}

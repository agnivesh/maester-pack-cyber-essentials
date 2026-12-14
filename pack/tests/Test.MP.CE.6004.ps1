function Test-CeAppControlEnforced {
    <#
    .SYNOPSIS
    Checks that an Intune App Control for Business policy is in enforce mode with an active control.

    .DESCRIPTION
    Runs Maester's built-in test MT.1179.

    Skips, without running the built-in test, when Intune manages no Windows device.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6004',
        Title              = 'An App Control for Business policy enforces application allow listing on Windows',
        Product            = 'intune',
        Feature            = 'endpoint-security',
        Area               = 'devices',
        ResourceType       = 'Tenant',
        Severity           = 'Low',
        UserImpact         = 'High',
        ImplementationCost = 'High',
        Mitre              = ('T1204.002'),
        Control            = ('ncsc-cyber-essentials:A8.4', 'ncsc-cyber-essentials:A8.5'),
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $devices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows')
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Windows device, so an App Control for Business policy is not needed. If Windows devices access your data without Intune, record how they run only approved applications or how malware protection covers them.'
        return
    }

    $failReason = 'Cyber Essentials requires either anti-malware or application allow listing (A8.1). If endpoint anti-malware (such as MP.CE.6001) already protects your Windows devices, allow listing is not required.'
    return Invoke-CeBuiltInCheck -TestId 'MT.1179' -FailedMeansInvestigate $failReason
}

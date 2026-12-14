function Test-CeMacGatekeeperRestriction {
    <#
    .SYNOPSIS
    Checks that an assigned Intune macOS policy keeps Gatekeeper from allowing apps from anywhere.

    .DESCRIPTION
    Runs Maester's built-in test MT.1215.

    Skips, without running the built-in test, when Intune manages no macOS device.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6005',
        Title              = 'An assigned Intune policy limits macOS apps to the App Store and identified developers',
        Product            = 'intune',
        Feature            = 'device-compliance',
        Area               = 'devices',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1553.001', 'T1204.002'),
        Control            = 'ncsc-cyber-essentials:A8.4',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $devices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'macOS')
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no macOS device, so a Gatekeeper policy is not needed. If Macs access your data without Intune, record how Gatekeeper is set on them.'
        return
    }

    $passReason = 'MT.1215 passes when any single assigned macOS policy restricts Gatekeeper; confirm the policy is assigned to every Mac in scope.'
    $failReason = 'Cyber Essentials A8.4 applies where application allow listing is used to meet A8.1. If endpoint anti-malware protects your macOS devices instead, record that as evidence.'
    return Invoke-CeBuiltInCheck -TestId 'MT.1215' -PassedMeansInvestigate $passReason -FailedMeansInvestigate $failReason
}

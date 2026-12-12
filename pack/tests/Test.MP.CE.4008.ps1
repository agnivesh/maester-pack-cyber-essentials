function Test-CeIosMinimumOsVersion {
    <#
    .SYNOPSIS
    Checks that an assigned Intune iOS/iPadOS compliance policy requires a supported iOS version.

    .DESCRIPTION
    Runs Maester's built-in test MT.1230 with a minimum version of iOS 26 in place of its default, which
    accepts any version that is set. In December 2026 Apple ships security updates for iOS 27 and 26 on
    every model they run on; iOS 18 only for models that cannot upgrade.

    Skips, without running the built-in test, when Intune manages no iOS or iPadOS device.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.4008',
        Title              = 'An assigned iOS compliance policy requires a supported iOS version',
        Product            = 'intune',
        Feature            = 'device-compliance',
        Area               = 'devices',
        ResourceType       = 'Tenant',
        Severity           = 'High',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1203', 'T1068'),
        Control            = 'ncsc-cyber-essentials:A6.1',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = 'Graph:Scope:DeviceManagementManagedDevices.Read.All',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The lowest iOS version a compliance policy may accept: the oldest Apple patches on every model.
        [ValidatePattern('^\d+(\.\d+){0,3}$')]
        [string] $MinimumOsVersion = '26.0'
    )

    $devices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'iOS')
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no iOS or iPadOS device, so an iOS compliance policy is not needed. If iPhones or iPads access your data without Intune, record how they are kept on an iOS version that Apple still updates.'
        return
    }

    return Invoke-CeBuiltInCheck -TestId 'MT.1230' -Parameter @{ MinimumOsVersion = $MinimumOsVersion }
}

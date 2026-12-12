function Test-CeAndroidSecurityPatchLevel {
    <#
    .SYNOPSIS
    Checks that an assigned Intune Android compliance policy requires a recent security patch level.

    .DESCRIPTION
    Runs Maester's built-in test MT.1234 with a limit of 90 days in place of its default of 365. Google
    publishes a security bulletin every month and manufacturers ship it some weeks later, so a policy
    whose required patch level is moved forward each month stays within 90 days. A device whose
    manufacturer no longer ships bulletins falls behind the date, which is evidence of unsupported
    software, not of the 14-day update limit.

    MT.1234 fails a tenant that has no Android compliance policy at all, so this check first reads the
    Intune devices and skips when Intune manages no Android device.

    MT.1234 reads Android device administrator compliance policies only. A tenant with only Android
    Enterprise policies is skipped.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.4009',
        Title              = 'An assigned Android compliance policy requires a security patch level from the last 90 days',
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
        # The oldest security patch level, in days before today, that a compliance policy may require.
        [ValidateRange(30, 365)]
        [int] $MaximumPatchLevelAgeDays = 90
    )

    $android = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Android')
    if ($android.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Android device, so an Android compliance policy is not needed. If Android devices access your data without Intune, enrol them or record how their security updates are kept current.'
        return
    }

    return Invoke-CeBuiltInCheck -TestId 'MT.1234' -Parameter @{ MaximumPatchLevelAgeDays = $MaximumPatchLevelAgeDays }
}

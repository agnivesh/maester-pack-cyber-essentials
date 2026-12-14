function Test-CeAndroidPassword {
    <#
    .SYNOPSIS
    Checks that an assigned Android compliance policy requires a password of at least six characters.

    .DESCRIPTION
    Runs Maester's built-in test MT.1233 with the Cyber Essentials minimum of six characters.
    The built-in test also requires a password and the screen to lock after inactivity, on the same
    assigned device administrator policy.

    Skips, without running the built-in test, when Intune manages no Android device.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3004',
        Title              = 'An assigned Android compliance policy requires a strong password of at least six characters',
        Product            = 'intune',
        Feature            = 'device-compliance',
        Area               = 'devices',
        ResourceType       = 'Tenant',
        Severity           = 'High',
        UserImpact         = 'Medium',
        ImplementationCost = 'Low',
        Mitre              = ('T1110', 'T1111'),
        Control            = ('ncsc-cyber-essentials:A5.9', 'ncsc-cyber-essentials:A5.10'),
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = 'Graph:Scope:DeviceManagementManagedDevices.Read.All',
        Tag                = 'CE'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The shortest password the policy may require. Cyber Essentials asks for at least six characters.
        [ValidateRange(6, 16)]
        [int] $MinimumPasswordLength = 6
    )

    $devices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Android')
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Android device, so an Android compliance policy is not needed. If Android devices access your data without Intune, record how a password of at least six characters is enforced on them.'
        return
    }

    return Invoke-CeBuiltInCheck -TestId 'MT.1233' -Parameter @{ MinimumPasswordLength = $MinimumPasswordLength }
}

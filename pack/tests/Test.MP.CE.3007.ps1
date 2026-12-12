function Test-CeIosPasscode {
    <#
    .SYNOPSIS
    Checks that an assigned iOS compliance policy requires a passcode of at least six characters.

    .DESCRIPTION
    Runs Maester's built-in test MT.1229 with the Cyber Essentials minimum of six characters.
    The built-in test also requires simple passcodes to be blocked and the screen to lock after
    inactivity, on the same assigned policy.

    Skips, without running the built-in test, when Intune manages no iOS or iPadOS device.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3007',
        Title              = 'An assigned iOS compliance policy requires a strong passcode of at least six characters',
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
        # The shortest passcode the policy may require. Cyber Essentials asks for at least six characters.
        [ValidateRange(6, 16)]
        [int] $MinimumPasscodeLength = 6
    )

    $devices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'iOS')
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no iOS or iPadOS device, so an iOS compliance policy is not needed. If iPhones or iPads access your data without Intune, record how a passcode of at least six characters is enforced on them.'
        return
    }

    return Invoke-CeBuiltInCheck -TestId 'MT.1229' -Parameter @{ MinimumPasscodeLength = $MinimumPasscodeLength }
}

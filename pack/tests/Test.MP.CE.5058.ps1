function Test-CeWindowsLapsPolicy {
    <#
    .SYNOPSIS
    Checks that an Intune Windows LAPS policy manages the local administrator password.

    .DESCRIPTION
    Runs Maester's built-in test MT.1177: a Windows LAPS policy backs the local administrator password up to
    Entra ID, with four-class complexity, at least 14 characters and a reset after use.

    Skips, without running the built-in test, when Intune manages no Windows device.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5058',
        Title              = 'Windows LAPS manages the local administrator password',
        Product            = 'intune',
        Feature            = 'endpoint-security',
        Area               = 'privileged-access',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.003', 'T1021'),
        Control            = 'ncsc-cyber-essentials:A7.4',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = 'Graph:Scope:DeviceManagementManagedDevices.Read.All',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $devices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows')
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Windows device, so a Windows LAPS policy is not needed. If Windows devices access your data without Intune, record how their local administrator passwords are managed.'
        return
    }

    return Invoke-CeBuiltInCheck -TestId 'MT.1177'
}

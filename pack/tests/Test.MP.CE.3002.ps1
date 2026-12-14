function Test-CeWindowsCompliancePassword {
    <#
    .SYNOPSIS
    Checks that an assigned Windows compliance policy requires a password or PIN of at least six characters
    and locks the device after inactivity.

    .DESCRIPTION
    Reads the Intune compliance policies (beta deviceManagement/deviceCompliancePolicies, with assignments)
    and evaluates the windows10CompliancePolicy ones. One policy must hold all three settings, because a
    device is evaluated against each policy as a whole:

    - passwordRequired is true;
    - passwordMinimumLength is at least MinimumPasswordLength;
    - passwordMinutesOfInactivityBeforeLock is set, and no more than MaximumInactivityMinutes. A missing or
      zero value means the setting is not configured and does not pass.

    A pass needs a policy that meets all three and is assigned to All devices or All users. A policy that
    meets them but is assigned only to groups gives Investigate, naming the groups. Skips, without reading
    the policies, when Intune manages no Windows device. With Windows devices but no Windows compliance
    policy at all the result is Investigate.

    The inactivity lock goes beyond the Cyber Essentials minimum, which asks only for a password or PIN.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3002',
        Title              = 'An assigned Windows compliance policy requires a password of at least six characters and a screen lock',
        Product            = 'intune',
        Feature            = 'device-compliance',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'High',
        UserImpact         = 'Medium',
        ImplementationCost = 'Low',
        Mitre              = ('T1110', 'T1111'),
        Control            = ('ncsc-cyber-essentials:A5.9', 'ncsc-cyber-essentials:A5.10'),
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = 'CE'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The shortest password or PIN the policy may require. Cyber Essentials asks for at least six characters.
        [ValidateRange(6, 16)]
        [int] $MinimumPasswordLength = 6,

        # The longest inactivity, in minutes, the policy may allow before the device locks.
        [ValidateRange(1, 60)]
        [int] $MaximumInactivityMinutes = 15
    )

    $windowsDevices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows')
    if ($windowsDevices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Windows device, so a Windows compliance policy is not needed. If Windows devices access your data without Intune, record how they require a password or PIN of at least six characters.'
        return
    }

    try {
        $policies = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/deviceCompliancePolicies' -ApiVersion beta `
                -QueryParameters @{ expand = 'assignments' } -ErrorAction Stop)
    } catch {
        if (Test-CeGraphAccessDenied -ErrorRecord $_) {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized
            return
        }
        throw
    }

    $windows = @($policies | Where-Object { $_.id -and $_.'@odata.type' -eq '#microsoft.graph.windows10CompliancePolicy' })
    if ($windows.Count -eq 0) {
        $result = 'No Windows compliance policy was found in Intune. If Windows devices are in scope, create a Windows 10 and later ' +
            "compliance policy that requires a password of at least $MinimumPasswordLength characters and locks the device after " +
            "$MaximumInactivityMinutes minutes or less, and assign it."
        Add-MtTestResultDetail -Result $result -Investigate
        return $false
    }

    $rows = @($windows | ForEach-Object {
            ConvertTo-CeWindowsPasswordRow -Policy $_ -MinimumPasswordLength $MinimumPasswordLength -MaximumInactivityMinutes $MaximumInactivityMinutes
        })
    Resolve-CeAssignmentScope -Scope $rows.Assignment

    $table = Format-CeWindowsPasswordTable -Row $rows

    $requirement = "requires a password of at least $MinimumPasswordLength characters and locks the device after $MaximumInactivityMinutes minutes or less"
    $reach = Get-CeWidestReach -Scope @($rows | Where-Object Meets | ForEach-Object { $_.Assignment })
    if ($reach -eq 'All') {
        Add-MtTestResultDetail -Result "Well done. A Windows compliance policy assigned to all devices or users $requirement.`n`n$table"
        return $true
    }
    if ($reach -eq 'Limited') {
        Add-MtTestResultDetail -Investigate -Result "A Windows compliance policy $requirement, but it is assigned only to groups. Confirm the groups listed below cover every Windows device.`n`n$table"
        return $false
    }

    $summary = if (@($rows | Where-Object Meets).Count -gt 0) {
        'A Windows compliance policy meets the requirement but is not assigned, so no device is evaluated against it.'
    } else {
        "None of the $($rows.Count) Windows compliance policies $requirement."
    }
    Add-MtTestResultDetail -Result "$summary`n`n$table"
    return $false
}

function ConvertTo-CeWindowsPasswordRow {
    <#
    .SYNOPSIS
    Evaluates one Windows compliance policy against the password and inactivity lock requirement.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Policy,
        [Parameter(Mandatory)] [int] $MinimumPasswordLength,
        [Parameter(Mandatory)] [int] $MaximumInactivityMinutes
    )

    $length = $Policy.passwordMinimumLength
    $lock = $Policy.passwordMinutesOfInactivityBeforeLock
    $lockSet = $null -ne $lock -and [int] $lock -gt 0
    $lengthMet = $null -ne $length -and [int] $length -ge $MinimumPasswordLength
    [pscustomobject]@{
        Name       = [string] $Policy.displayName
        Required   = $Policy.passwordRequired -eq $true
        Length     = if ($length) { $length } else { 'Not configured' }
        Lock       = if ($lockSet) { "$lock min" } else { 'Not configured' }
        Assignment = Get-CeAssignmentScope -Assignment $Policy.assignments
        Meets      = $Policy.passwordRequired -eq $true -and $lengthMet -and $lockSet -and [int] $lock -le $MaximumInactivityMinutes
    }
}

function Format-CeWindowsPasswordTable {
    <#
    .SYNOPSIS
    Shows the Windows compliance policies evaluated for the password requirement as a Markdown table.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object[]] $Row
    )

    $table = "| Policy | Password required | Minimum length | Locks after | Assignment | Meets the requirement |`n| --- | --- | --- | --- | --- | --- |`n"
    foreach ($item in $Row) {
        $required = if ($item.Required) { 'Yes' } else { 'No' }
        $meets = if ($item.Meets) { 'Yes' } else { 'No' }
        $table += "| $(Get-MtSafeMarkdown -Text $item.Name) | $required | $($item.Length) | $($item.Lock) | $($item.Assignment.Text) | $meets |`n"
    }
    return $table
}

function Test-CeWindowsUpdateDeadline {
    <#
    .SYNOPSIS
    Checks that an Intune Windows update ring assigned to all devices or users forces quality updates
    within 14 days of release.

    .DESCRIPTION
    Reads the Windows update rings (beta deviceManagement/deviceConfigurations of type
    windowsUpdateForBusinessConfiguration, with their assignments). A ring meets the check when quality
    updates are not paused and the deferral period, the deadline and the grace period add up to no more than
    MaximumInstallDelayDays. A ring with no deadline, or with no deferral or grace period value, cannot show
    when updates are forced, so it does not meet the check.

    A ring that meets the check and is assigned to All devices or All users passes. One assigned only to
    groups gives Investigate, naming the groups. Skips when Intune manages no Windows device. When Windows
    devices exist but there is no update ring, the result is Investigate: Windows Autopatch, a settings
    catalog Windows Update policy or another tool may update them, and this check does not read those.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.4001',
        Title              = 'Windows quality updates are forced within 14 days of release',
        Product            = 'intune',
        Feature            = 'device-configuration',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'Critical',
        UserImpact         = 'Medium',
        ImplementationCost = 'Low',
        Mitre              = ('T1203', 'T1068'),
        Control            = ('ncsc-cyber-essentials:A6.4', 'ncsc-cyber-essentials:A6.4.1'),
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE', 'CE+', 'AutoFail')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The most days from release to forced installation: deferral, deadline and grace period together.
        [ValidateRange(1, 14)]
        [int] $MaximumInstallDelayDays = 14
    )

    $windows = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows').Count
    if ($windows -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Windows device, so no Windows update ring applies. Record how Windows updates are installed on devices outside Intune.'
        return
    }

    $rings = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/deviceConfigurations' -ApiVersion beta `
            -Filter "isof('microsoft.graph.windowsUpdateForBusinessConfiguration')" -QueryParameters @{ '$expand' = 'assignments' } -ErrorAction Stop |
            Where-Object { $_.id })
    if ($rings.Count -eq 0) {
        $result = "Intune manages $windows Windows devices but has no Windows update ring. Windows Autopatch, a settings catalog Windows Update policy " +
            'or another tool may install updates, and this check does not read those. Confirm that quality updates are forced within ' +
            "$MaximumInstallDelayDays days of release, or create an update ring with a deadline under **Devices** > **Windows** > **Update rings for Windows 10 and later**."
        Add-MtTestResultDetail -Investigate -Result $result
        return $false
    }

    $rows = @($rings | ForEach-Object { ConvertTo-CeUpdateRingRow -Ring $_ -MaximumInstallDelayDays $MaximumInstallDelayDays })
    Resolve-CeAssignmentScope -Scope $rows.Assignment
    $table = "| Update ring | Assignment | Paused | Deferral | Deadline | Grace period | Days to install | Meets the limit |`n| --- | --- | --- | --- | --- | --- | --- | --- |`n" +
        (($rows | ForEach-Object {
                "| $(Get-MtSafeMarkdown -Text $_.Name) | $($_.Assignment.Text) | $($_.Paused) | $($_.Deferral) | $($_.Deadline) | $($_.Grace) | $($_.TotalDays) | $($_.Verdict) |"
            }) -join "`n")

    $reach = Get-CeWidestReach -Scope @($rows | Where-Object Meets | ForEach-Object { $_.Assignment })
    if ($reach -eq 'All') {
        Add-MtTestResultDetail -Result "Well done. An update ring assigned to all devices or users forces quality updates within $MaximumInstallDelayDays days of release.`n`n$table"
        return $true
    }
    if ($reach -eq 'Limited') {
        Add-MtTestResultDetail -Investigate -Result "An update ring forces quality updates within $MaximumInstallDelayDays days of release, but it is assigned only to groups. Confirm the groups listed below cover all $windows Windows devices.`n`n$table"
        return $false
    }
    Add-MtTestResultDetail -Result "No assigned update ring forces quality updates within $MaximumInstallDelayDays days of release. Set a deadline for quality updates so that deferral, deadline and grace period add up to $MaximumInstallDelayDays days or fewer, and do not pause quality updates.`n`n$table"
    return $false
}

function ConvertTo-CeUpdateRingRow {
    <#
    .SYNOPSIS
    Evaluates one Windows update ring against the install limit, and says why it falls short.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Ring,
        [Parameter(Mandatory)] [int] $MaximumInstallDelayDays
    )

    $days = @($Ring.qualityUpdatesDeferralPeriodInDays, $Ring.deadlineForQualityUpdatesInDays, $Ring.deadlineGracePeriodInDays)
    $complete = @($days | Where-Object { $null -ne $_ }).Count -eq 3
    $total = if ($complete) { ($days | Measure-Object -Sum).Sum } else { $null }
    $paused = $Ring.qualityUpdatesPaused -eq $true

    $verdict = 'Yes'
    if ($paused) { $verdict = 'No: quality updates are paused' }
    elseif ($null -eq $Ring.deadlineForQualityUpdatesInDays) { $verdict = "No: without a deadline nothing forces updates within $MaximumInstallDelayDays days" }
    elseif (-not $complete) { $verdict = 'No: the deferral or grace period is not set' }
    elseif ($total -gt $MaximumInstallDelayDays) { $verdict = "No: more than $MaximumInstallDelayDays days" }

    [pscustomobject]@{
        Name       = [string] $Ring.displayName
        Assignment = Get-CeAssignmentScope -Assignment $Ring.assignments
        Paused     = if ($paused) { 'Yes' } else { 'No' }
        Deferral   = Get-CeDayText -Value $Ring.qualityUpdatesDeferralPeriodInDays
        Deadline   = Get-CeDayText -Value $Ring.deadlineForQualityUpdatesInDays
        Grace      = Get-CeDayText -Value $Ring.deadlineGracePeriodInDays
        TotalDays  = if ($complete) { $total } else { 'Unknown' }
        Meets      = $verdict -eq 'Yes'
        Verdict    = $verdict
    }
}

function Get-CeDayText {
    <#
    .SYNOPSIS
    Shows a number of days from an update ring, or Not set.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object] $Value
    )

    if ($null -eq $Value) { return 'Not set' }
    return "$Value days"
}

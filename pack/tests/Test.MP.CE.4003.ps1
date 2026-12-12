function Test-CeApplicationVulnerabilityOverdue {
    <#
    .SYNOPSIS
    Checks that no device has a high-risk or critical application vulnerability with an update older
    than 14 days.

    .DESCRIPTION
    Reads Microsoft Defender Vulnerability Management through advanced hunting, with
    Get-CeOverdueVulnerability. Skips when no device reports to Defender Vulnerability Management, so
    missing data is never reported as a pass.

    A clean Defender result passes only when Defender sees enough of the estate: the devices reporting to
    Defender are compared with the Windows, macOS, iOS and Android devices that checked in to Intune in
    the last 30 days, the window of the Defender inventory. Below MinimumCoveragePercent, or when Intune
    manages no such device, the result is Investigate. Overdue devices fail the check at any coverage.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.4003',
        Title              = 'No device has a high-risk application vulnerability left unpatched beyond 14 days',
        Product            = 'defender',
        Feature            = 'exposure-management',
        Area               = 'devices',
        ResourceType       = 'Device',
        Severity           = 'Critical',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1203', 'T1068'),
        Control            = 'ncsc-cyber-essentials:A6.5',
        Service            = 'Graph',
        License            = ('WINDEFATP', 'TVM_PREMIUM_1'),
        Permission         = ('Graph:Scope:ThreatHunting.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE', 'CE+', 'AutoFail')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days a vulnerability may be public before it counts as overdue. Cyber Essentials allows 14.
        [ValidateRange(1, 14)]
        [int] $MaximumAgeDays = 14,

        # The lowest CVSS score Cyber Essentials treats as high-risk.
        [ValidateRange(0, 10)]
        [int] $MinimumCvssScore = 7,

        # The share of active Intune devices that must report to Defender for a clean result to pass.
        [ValidateRange(1, 100)]
        [int] $MinimumCoveragePercent = 90,

        # The most devices to list in the result.
        [ValidateRange(1, 500)]
        [int] $MaximumDevicesShown = 50
    )

    $scan = Get-CeOverdueVulnerability -Scope Application -MaximumAgeDays $MaximumAgeDays -MinimumCvssScore $MinimumCvssScore
    if ($scan.AssessedDeviceCount -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No device reports to Microsoft Defender Vulnerability Management, so application patching cannot be read. Onboard devices to Defender for Endpoint, or record patch evidence from your update tool.'
        return
    }

    $since = (Get-Date).ToUniversalTime().AddDays(-30)
    $managed = @(Get-CeManagedDevice | Where-Object {
            $_.Platform -in 'Windows', 'macOS', 'iOS', 'Android' -and $_.LastSyncDateTime -and [datetime]$_.LastSyncDateTime -ge $since
        }).Count
    $assessed = $scan.AssessedDeviceCount
    $percent = if ($managed -gt 0) { "$([math]::Floor(100 * $assessed / $managed))%" } else { 'Unknown' }
    $coverage = "| Active Intune devices (Windows, macOS, iOS, Android) | Devices reporting to Defender | Coverage | Required |`n| --- | --- | --- | --- |`n| $managed | $assessed | $percent | $MinimumCoveragePercent% |"

    $devices = @($scan.Devices)
    if ($devices.Count -gt 0) {
        $rows = foreach ($device in ($devices | Select-Object -First $MaximumDevicesShown)) {
            $oldest = ([datetime]$device.OldestPublished).ToString('yyyy-MM-dd')
            $examples = (@($device.Examples) -join ', ')
            $software = Get-MtSafeMarkdown -Text (@($device.Software) -join ', ')
            "| $(Get-MtSafeMarkdown -Text $device.DeviceName) | $software | $($device.Vulnerabilities) | $oldest | $examples |"
        }
        $more = if ($devices.Count -gt $MaximumDevicesShown) { "`n`nShowing $MaximumDevicesShown of $($devices.Count) devices." } else { '' }
        $result = "$($devices.Count) of $assessed devices have a high-risk or critical application vulnerability with an update older than $MaximumAgeDays days.`n`n" +
            "| Device | Software | Vulnerabilities | Oldest published | Examples |`n| --- | --- | --- | --- | --- |`n" + ($rows -join "`n") + $more +
            "`n`nDefender coverage of the Intune estate:`n`n$coverage"
        Add-MtTestResultDetail -Result $result
        return $false
    }

    if ($managed -eq 0) {
        Add-MtTestResultDetail -Investigate -Result "None of the $assessed devices in Defender Vulnerability Management has an overdue high-risk application vulnerability, but Intune manages no Windows, macOS, iOS or Android device that checked in within 30 days, so it cannot show that Defender sees every device. Compare the Defender device inventory with your asset register.`n`n$coverage"
        return $false
    }
    if (($assessed * 100) -lt ($managed * $MinimumCoveragePercent)) {
        Add-MtTestResultDetail -Investigate -Result "None of the $assessed devices in Defender Vulnerability Management has an overdue high-risk application vulnerability, but they are only $percent of the $managed active Intune devices, below the required $MinimumCoveragePercent%. Onboard the remaining devices to Defender for Endpoint, or record their patch evidence from your update tool.`n`n$coverage"
        return $false
    }

    Add-MtTestResultDetail -Result "Well done. None of the $assessed devices in Defender Vulnerability Management has a high-risk or critical application vulnerability with an update older than $MaximumAgeDays days.`n`n$coverage"
    return $true
}

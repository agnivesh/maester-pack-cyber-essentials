#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.4003.ps1')

    $inventoryQuery = 'DeviceTvmSoftwareInventory | summarize AssessedDevices = dcount(DeviceId)'

    function New-ManagedDevice {
        param([int] $Count, [string] $OperatingSystem = 'Windows', [int] $DaysSinceSync = 1)
        foreach ($i in 1..$Count) {
            [pscustomobject]@{
                id               = [guid]::NewGuid().Guid
                deviceName       = "$OperatingSystem-$i"
                operatingSystem  = $OperatingSystem
                lastSyncDateTime = (Get-Date).ToUniversalTime().AddDays(-$DaysSinceSync).ToString('o')
            }
        }
    }

    function Set-DefenderMock {
        param([int] $Assessed, [object[]] $Overdue = @())
        $script:DefenderAssessed = $Assessed
        $script:DefenderOverdue = $Overdue
    }
}

Describe 'MP.CE.4003 application vulnerabilities overdue' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        $script:ManagedDevices = @(New-ManagedDevice -Count 12)
        Set-DefenderMock -Assessed 0
        Mock Invoke-MtGraphRequest { $script:ManagedDevices }
        Mock Invoke-MtGraphSecurityQuery { [pscustomobject]@{ AssessedDevices = $script:DefenderAssessed } } -ParameterFilter { $Query -eq $inventoryQuery }
        Mock Invoke-MtGraphSecurityQuery { $script:DefenderOverdue } -ParameterFilter { $Query -ne $inventoryQuery }
    }

    It 'skips, and gives no verdict, when no device reports to Defender' {
        Mock Invoke-MtGraphSecurityQuery { @() } -ParameterFilter { $Query -eq $inventoryQuery }

        Test-CeApplicationVulnerabilityOverdue | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtGraphSecurityQuery -Times 1
        Should -Invoke Invoke-MtGraphRequest -Times 0
    }

    It 'passes when devices report, coverage is met and none is overdue' {
        Set-DefenderMock -Assessed 12

        Test-CeApplicationVulnerabilityOverdue | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '12 devices' -and $Result -match '\| 12 \| 12 \| 100% \| 90% \|' -and -not $Investigate }
    }

    It 'investigates, and does not pass, when few Intune devices report to Defender' {
        $script:ManagedDevices = @(New-ManagedDevice -Count 50)
        Set-DefenderMock -Assessed 3

        Test-CeApplicationVulnerabilityOverdue | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match '\| 50 \| 3 \| 6% \| 90% \|' }
    }

    It 'investigates when Intune manages no device it can compare with' {
        $script:ManagedDevices = @()
        Set-DefenderMock -Assessed 5

        Test-CeApplicationVulnerabilityOverdue | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'Intune manages no' -and $Result -match '\| 0 \| 5 \| Unknown \|' }
    }

    It 'counts only Intune devices that checked in within 30 days on a platform Defender covers' {
        $script:ManagedDevices = @(
            New-ManagedDevice -Count 9
            New-ManagedDevice -Count 1 -OperatingSystem 'iPadOS'
            New-ManagedDevice -Count 5 -DaysSinceSync 45
            New-ManagedDevice -Count 5 -OperatingSystem 'Linux'
        )
        Set-DefenderMock -Assessed 9

        Test-CeApplicationVulnerabilityOverdue | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '\| 10 \| 9 \| 90% \|' }
    }

    It 'applies MinimumCoveragePercent' {
        $script:ManagedDevices = @(New-ManagedDevice -Count 10)
        Set-DefenderMock -Assessed 8

        Test-CeApplicationVulnerabilityOverdue | Should -BeFalse
        Test-CeApplicationVulnerabilityOverdue -MinimumCoveragePercent 80 | Should -BeTrue
    }

    It 'rejects a coverage percentage of <Value>' -ForEach @(@{ Value = 0 }, @{ Value = 101 }) {
        { Test-CeApplicationVulnerabilityOverdue -MinimumCoveragePercent $Value } | Should -Throw -ErrorId 'ParameterArgumentValidationError,Test-CeApplicationVulnerabilityOverdue'
    }

    It 'fails and lists the overdue devices, with the coverage, even when coverage is low' {
        $script:ManagedDevices = @(New-ManagedDevice -Count 50)
        Set-DefenderMock -Assessed 12 -Overdue @(
            [pscustomobject]@{ DeviceName = 'pc-01'; OSPlatform = 'Windows11'; Vulnerabilities = 3; OldestPublished = '2026-10-14T00:00:00Z'; Examples = @('CVE-2026-1111'); Software = @('google chrome 120.0') }
        )

        Test-CeApplicationVulnerabilityOverdue | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            -not $Investigate -and $Result -match '1 of 12 devices' -and $Result -match 'pc-01' -and $Result -match 'CVE-2026-1111' -and $Result -match 'google chrome 120\.0' -and $Result -match 'application vulnerability' -and $Result -match '\| 50 \| 12 \| 24% \|'
        }
    }

    It 'limits the device table and says how many were left out' {
        Set-DefenderMock -Assessed 12 -Overdue @(1..3 | ForEach-Object { [pscustomobject]@{ DeviceName = "pc-$_"; OSPlatform = 'Windows11'; Vulnerabilities = 1; OldestPublished = '2026-10-14'; Examples = @() } })

        Test-CeApplicationVulnerabilityOverdue -MaximumDevicesShown 2 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Showing 2 of 3 devices' -and $Result -notmatch 'pc-3' }
    }

    It 'asks Defender only for application rows older than the limit' {
        Set-DefenderMock -Assessed 1

        Test-CeApplicationVulnerabilityOverdue -MaximumAgeDays 10 | Out-Null
        Should -Invoke Invoke-MtGraphSecurityQuery -Times 1 -ParameterFilter {
            $Query -match 'ago\(10d\)' -and $Query -match '== false' -and $Query -match 'CvssScore >= 7'
        }
    }

    It 'passes the CVSS threshold to Defender' {
        Set-DefenderMock -Assessed 1

        Test-CeApplicationVulnerabilityOverdue -MinimumCvssScore 9 | Out-Null
        Should -Invoke Invoke-MtGraphSecurityQuery -Times 1 -ParameterFilter { $Query -match 'CvssScore >= 9' }
    }

    It 'lets a failed <Name> request end the test as an error' -ForEach @(
        @{ Name = 'Defender'; Defender = $true }
        @{ Name = 'Intune'; Defender = $false }
    ) {
        if ($Defender) {
            Mock Invoke-MtGraphSecurityQuery { throw 'Forbidden' } -ParameterFilter { $Query -eq $inventoryQuery }
        } else {
            Set-DefenderMock -Assessed 4
            Mock Invoke-MtGraphRequest { throw 'Forbidden' }
        }

        { Test-CeApplicationVulnerabilityOverdue } | Should -Throw '*Forbidden*'
    }
}

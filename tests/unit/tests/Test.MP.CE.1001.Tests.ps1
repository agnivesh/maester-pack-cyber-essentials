#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.1001.ps1')

    function New-Device {
        param([string] $Name, [int] $DaysAgo, [string] $OS = 'Windows', [string] $Version = '10.0.26100.1')
        $sync = if ($DaysAgo -lt 0) { '0001-01-01T00:00:00Z' } else { [datetime]::UtcNow.AddDays(-$DaysAgo).ToString('o') }
        [pscustomobject]@{ id = "id-$Name"; deviceName = $Name; operatingSystem = $OS; osVersion = $Version; lastSyncDateTime = $sync; userPrincipalName = "$Name@contoso.com" }
    }
}

Describe 'MP.CE.1001 managed device check-in' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'skips, and gives no verdict, when Intune manages no device' {
        Mock Invoke-MtGraphRequest { @() }

        Test-CeManagedDeviceCheckIn | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'skips when Graph returns only empty rows' {
        Mock Invoke-MtGraphRequest { , $null }

        Test-CeManagedDeviceCheckIn | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'passes when every device checked in recently, and lists devices by operating system and version' {
        Mock Invoke-MtGraphRequest {
            New-Device -Name 'pc-01' -DaysAgo 1
            New-Device -Name 'pc-02' -DaysAgo 29
            New-Device -Name 'mac-01' -DaysAgo 2 -OS 'macOS' -Version '15.5'
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' -and $Select -contains 'lastSyncDateTime' }

        Test-CeManagedDeviceCheckIn | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Result -match 'All 3 Intune-managed devices' -and $Result -match '\| Windows \| 10\.0\.26100\.1 \| 2 \| 0 \|' -and $Result -match '\| macOS \| 15\.5 \| 1 \| 0 \|'
        }
    }

    It 'marks Investigate and lists devices that have not checked in within 30 days' {
        Mock Invoke-MtGraphRequest {
            New-Device -Name 'pc-01' -DaysAgo 1
            New-Device -Name 'pc-old' -DaysAgo 31
        }

        Test-CeManagedDeviceCheckIn | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match '^1 of 2 Intune-managed devices' -and $Result -match 'pc-old' -and $Result -notmatch '\| pc-01 \|' -and $Result -match '\| Windows \| 10\.0\.26100\.1 \| 2 \| 1 \|'
        }
    }

    It 'treats a device that never checked in as stale' {
        Mock Invoke-MtGraphRequest { New-Device -Name 'pc-never' -DaysAgo -1 }

        Test-CeManagedDeviceCheckIn | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match '\| pc-never \| Windows \| [^|]+ \| Never \|' }
    }

    It 'applies StaleDays' {
        Mock Invoke-MtGraphRequest { New-Device -Name 'pc-01' -DaysAgo 10 }

        Test-CeManagedDeviceCheckIn -StaleDays 7 | Should -BeFalse
        Test-CeManagedDeviceCheckIn -StaleDays 14 | Should -BeTrue
    }

    It 'limits both tables to MaximumRowsShown and says how many were left out' {
        Mock Invoke-MtGraphRequest { 1..3 | ForEach-Object { New-Device -Name "pc-$_" -DaysAgo (40 + $_) -Version "10.0.$_" } }

        Test-CeManagedDeviceCheckIn -MaximumRowsShown 2 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Result -match 'Showing 2 of 3 devices' -and $Result -match 'Showing 2 of 3 operating system versions' -and $Result -notmatch '\| pc-1 \|'
        }
    }

    It 'lets a failed request end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeManagedDeviceCheckIn } | Should -Throw '*Forbidden*'
    }
}

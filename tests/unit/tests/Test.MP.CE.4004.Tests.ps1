#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.4004.ps1')

    function New-Device {
        param([string] $Name, [string] $OperatingSystem, [string] $OsVersion)
        [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = $Name; operatingSystem = $OperatingSystem; osVersion = $OsVersion }
    }
}

Describe 'MP.CE.4004 supported operating systems' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'skips, and gives no verdict, when Intune manages no devices' {
        Mock Invoke-MtGraphRequest { @() }

        Test-CeSupportedOperatingSystem | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'skips when Graph returns only rows without an ID' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ error = 'x' } }

        Test-CeSupportedOperatingSystem | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'passes when every device runs a supported version' {
        Mock Invoke-MtGraphRequest {
            New-Device -Name 'pc-01' -OperatingSystem 'Windows' -OsVersion '10.0.26200.7462'
            New-Device -Name 'pc-02' -OperatingSystem 'Windows' -OsVersion '10.0.28000.1'
            New-Device -Name 'mac-01' -OperatingSystem 'macOS' -OsVersion '15.8.3 (24H241)'
            New-Device -Name 'ipad-01' -OperatingSystem 'iPadOS' -OsVersion '27.2.1'
            New-Device -Name 'phone-01' -OperatingSystem 'Android' -OsVersion '14'
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        Test-CeSupportedOperatingSystem | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'All 5 Intune-managed devices' -and -not $Investigate }
    }

    It 'fails on <Name>' -ForEach @(
        @{ Name = 'Windows 11 23H2'; OperatingSystem = 'Windows'; OsVersion = '10.0.22631.4602' }
        @{ Name = 'Windows 10 21H2 outside LTSC'; OperatingSystem = 'Windows'; OsVersion = '10.0.19043.2364' }
        @{ Name = 'macOS 14'; OperatingSystem = 'macOS'; OsVersion = '14.8.9 (23J400)' }
        @{ Name = 'iOS 17'; OperatingSystem = 'iOS'; OsVersion = '17.7.2' }
        @{ Name = 'Android 13'; OperatingSystem = 'Android'; OsVersion = '13' }
    ) {
        Mock Invoke-MtGraphRequest {
            New-Device -Name 'good-01' -OperatingSystem 'Windows' -OsVersion '10.0.26200.1'
            New-Device -Name 'old-01' -OperatingSystem $OperatingSystem -OsVersion $OsVersion
        }

        Test-CeSupportedOperatingSystem | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Result -match '^1 of 2 Intune-managed devices' -and $Result -match 'old-01' -and $Result -match '\| Unsupported \|' -and -not $Investigate
        }
    }

    It 'marks <Name> Investigate, not failed' -ForEach @(
        @{ Name = 'Windows 10 22H2'; OperatingSystem = 'Windows'; OsVersion = '10.0.19045.6456'; Reason = '22H2 is supported only with Extended' }
        @{ Name = 'Windows 11 24H2'; OperatingSystem = 'Windows'; OsVersion = '10.0.26100.7462'; Reason = 'Enterprise, Education' }
        @{ Name = 'Windows Server 2022'; OperatingSystem = 'Windows'; OsVersion = '10.0.20348.1'; Reason = 'Enterprise, Education' }
        @{ Name = 'iOS 18'; OperatingSystem = 'iOS'; OsVersion = '18.7.12'; Reason = 'confirm the model' }
        @{ Name = 'an unreadable version'; OperatingSystem = 'macOS'; OsVersion = 'unknown'; Reason = 'cannot be read' }
        @{ Name = 'an operating system with no rule'; OperatingSystem = 'Linux'; OsVersion = '24.04'; Reason = 'no lifecycle rule' }
    ) {
        Mock Invoke-MtGraphRequest {
            New-Device -Name 'good-01' -OperatingSystem 'Windows' -OsVersion '10.0.26200.1'
            New-Device -Name 'check-01' -OperatingSystem $OperatingSystem -OsVersion $OsVersion
        }

        Test-CeSupportedOperatingSystem | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match '^1 of 2' -and $Result -match 'check-01' -and $Result -match $Reason
        }
    }

    It 'fails, not Investigate, when unsupported and Investigate devices are both present' {
        Mock Invoke-MtGraphRequest {
            New-Device -Name 'w10' -OperatingSystem 'Windows' -OsVersion '10.0.19045.1'
            New-Device -Name 'w11' -OperatingSystem 'Windows' -OsVersion '10.0.22621.1'
        }

        Test-CeSupportedOperatingSystem | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match '1 of 2 .* and 1 need checking' }
    }

    It 'applies <Parameter> = <Value>' -ForEach @(
        @{ Parameter = 'MinimumWindowsBuild'; Value = 26100; OperatingSystem = 'Windows'; OsVersion = '10.0.26100.1'; Expected = $true }
        @{ Parameter = 'WindowsInvestigateBuilds'; Value = @(14393); OperatingSystem = 'Windows'; OsVersion = '10.0.19045.1'; Expected = $false }
        @{ Parameter = 'MinimumMacOSVersion'; Value = 14; OperatingSystem = 'macOS'; OsVersion = '14.8'; Expected = $true }
        @{ Parameter = 'MinimumIosVersion'; Value = 27; OperatingSystem = 'iOS'; OsVersion = '26.7.3'; Expected = $false }
        @{ Parameter = 'IosInvestigateVersions'; Value = @(26); OperatingSystem = 'iOS'; OsVersion = '18.7.12'; Expected = $false }
        @{ Parameter = 'MinimumAndroidVersion'; Value = 15; OperatingSystem = 'Android'; OsVersion = '14'; Expected = $false }
    ) {
        Mock Invoke-MtGraphRequest { New-Device -Name 'dev-01' -OperatingSystem $OperatingSystem -OsVersion $OsVersion }
        $arguments = @{ $Parameter = $Value }

        Test-CeSupportedOperatingSystem @arguments | Should -Be $Expected
        if (-not $Expected) {
            Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match 'Unsupported' }
        }
    }

    It 'limits the table and says how many rows were left out' {
        Mock Invoke-MtGraphRequest {
            New-Device -Name 'a' -OperatingSystem 'Android' -OsVersion '11'
            New-Device -Name 'b' -OperatingSystem 'Android' -OsVersion '12'
            New-Device -Name 'c' -OperatingSystem 'Android' -OsVersion '13'
        }

        Test-CeSupportedOperatingSystem -MaximumRowsShown 2 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Showing 2 of 3 rows' }
    }

    It 'lets a failed Graph request end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeSupportedOperatingSystem } | Should -Throw '*Forbidden*'
    }
}

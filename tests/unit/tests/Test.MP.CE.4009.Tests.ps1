#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.4009.ps1')

    function New-ManagedDevice {
        param([string] $OperatingSystem)
        [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = "$OperatingSystem-1"; operatingSystem = $OperatingSystem }
    }

    function New-Row {
        param([string] $Result)
        [pscustomobject]@{
            Id           = 'MT.1234'
            Result       = $Result
            ReasonCode   = ''
            ReasonDetail = ''
            HelpUrl      = 'https://maester.dev/docs/tests/MT.1234'
            ResultDetail = [pscustomobject]@{ TestResult = 'No Android compliance policies were found in Intune.' }
        }
    }
}

Describe 'MP.CE.4009 Android security patch level' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'Windows'), (New-ManagedDevice -OperatingSystem 'Android'))
        Mock Invoke-MtGraphRequest { $script:ManagedDevices }
        $script:InnerResult = 'Passed'
        Mock Invoke-MtTest { New-Row -Result $script:InnerResult }
    }

    It 'skips, and does not run MT.1234, when Intune manages no Android device' {
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'Windows'), (New-ManagedDevice -OperatingSystem 'iOS'))

        Test-CeAndroidSecurityPatchLevel | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no Android device' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'skips, and does not pass, when Intune returns no devices' {
        $script:ManagedDevices = @()

        Test-CeAndroidSecurityPatchLevel | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'returns the verdict of MT.1234 when Intune manages Android devices: <Result>' -ForEach @(
        @{ Result = 'Passed'; Expected = $true }
        @{ Result = 'Failed'; Expected = $false }
    ) {
        $script:InnerResult = $Result

        Test-CeAndroidSecurityPatchLevel | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter { $Id -eq 'MT.1234' }
    }

    It 'runs MT.1234 with a <Days>-day limit' -ForEach @(@{ Days = 90; Arguments = @{} }, @{ Days = 60; Arguments = @{ MaximumPatchLevelAgeDays = 60 } }) {
        Test-CeAndroidSecurityPatchLevel @Arguments | Out-Null
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter { $Parameter.MaximumPatchLevelAgeDays -eq $Days }
    }

    It 'rejects a patch level age of <Value> days' -ForEach @(@{ Value = 29 }, @{ Value = 366 }) {
        { Test-CeAndroidSecurityPatchLevel -MaximumPatchLevelAgeDays $Value } | Should -Throw -ErrorId 'ParameterArgumentValidationError,Test-CeAndroidSecurityPatchLevel'
    }

    It 'lets a failed Intune request end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeAndroidSecurityPatchLevel } | Should -Throw '*Forbidden*'
        Should -Invoke Invoke-MtTest -Times 0
    }
}

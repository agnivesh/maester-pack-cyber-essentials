#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.3003.ps1')

    function New-ManagedDevice {
        param([string] $OperatingSystem)
        [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = "$OperatingSystem-1"; operatingSystem = $OperatingSystem }
    }

    function New-Row {
        param([string] $Result)
        [pscustomobject]@{
            Id           = 'MT.1229'
            Result       = $Result
            ReasonCode   = ''
            ReasonDetail = ''
            HelpUrl      = 'https://maester.dev/docs/tests/MT.1229'
            ResultDetail = [pscustomobject]@{ TestResult = 'Built-in result.' }
        }
    }
}

Describe 'MP.CE.3003 iOS passcode' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'Windows'), (New-ManagedDevice -OperatingSystem 'iPadOS'))
        Mock Invoke-MtGraphRequest { $script:ManagedDevices }
        $script:InnerResult = 'Passed'
        Mock Invoke-MtTest { New-Row -Result $script:InnerResult }
    }

    It 'skips, and does not run MT.1229, when Intune manages no iOS or iPadOS device' {
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'Windows'))

        Test-CeIosPasscode | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no iOS or iPadOS device' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'skips, and does not pass, when Intune returns no devices' {
        $script:ManagedDevices = @()

        Test-CeIosPasscode | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'returns the verdict of MT.1229 when Intune manages iOS or iPadOS devices: <Result>' -ForEach @(
        @{ Result = 'Passed'; Expected = $true }
        @{ Result = 'Failed'; Expected = $false }
    ) {
        $script:InnerResult = $Result

        Test-CeIosPasscode | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter { $Id -eq 'MT.1229' }
    }

    It 'lets a failed Intune request end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeIosPasscode } | Should -Throw '*Forbidden*'
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'passes MinimumPasscodeLength = 6 to MT.1229' {
        Test-CeIosPasscode | Out-Null
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter { "$($Parameter.MinimumPasscodeLength)" -eq '6' }
    }
}

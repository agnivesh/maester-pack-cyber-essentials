#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.6005.ps1')

    function New-ManagedDevice {
        param([string] $OperatingSystem)
        [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = "$OperatingSystem-1"; operatingSystem = $OperatingSystem }
    }

    function New-Row {
        param([string] $Result)
        [pscustomobject]@{
            Id           = 'MT.1215'
            Result       = $Result
            ReasonCode   = ''
            ReasonDetail = ''
            HelpUrl      = 'https://maester.dev/docs/tests/MT.1215'
            ResultDetail = [pscustomobject]@{ TestResult = 'Built-in result.' }
        }
    }
}

Describe 'MP.CE.6005 macOS Gatekeeper' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'Windows'), (New-ManagedDevice -OperatingSystem 'macOS'))
        Mock Invoke-MtGraphRequest { $script:ManagedDevices }
        $script:InnerResult = 'Passed'
        Mock Invoke-MtTest { New-Row -Result $script:InnerResult }
    }

    It 'skips, and does not run MT.1215, when Intune manages no macOS device' {
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'Windows'))

        Test-CeMacGatekeeperRestriction | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no macOS device' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'skips, and does not pass, when Intune returns no devices' {
        $script:ManagedDevices = @()

        Test-CeMacGatekeeperRestriction | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'marks Investigate on both pass and fail of MT.1215 when Intune manages macOS devices: <Result>' -ForEach @(
        @{ Result = 'Passed'; Pattern = 'every Mac in scope' }
        @{ Result = 'Failed'; Pattern = 'allow listing' }
    ) {
        $script:InnerResult = $Result

        Test-CeMacGatekeeperRestriction | Should -BeFalse
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter { $Id -eq 'MT.1215' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match $Pattern }
    }

    It 'lets a failed Intune request end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeMacGatekeeperRestriction } | Should -Throw '*Forbidden*'
        Should -Invoke Invoke-MtTest -Times 0
    }
}

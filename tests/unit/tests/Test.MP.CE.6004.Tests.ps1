#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.6004.ps1')

    function New-ManagedDevice {
        param([string] $OperatingSystem)
        [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = "$OperatingSystem-1"; operatingSystem = $OperatingSystem }
    }

    function New-Row {
        param([string] $Result)
        [pscustomobject]@{
            Id           = 'MT.1179'
            Result       = $Result
            ReasonCode   = ''
            ReasonDetail = ''
            HelpUrl      = 'https://maester.dev/docs/tests/MT.1179'
            ResultDetail = [pscustomobject]@{ TestResult = 'Built-in result.' }
        }
    }
}

Describe 'MP.CE.6004 App Control for Business' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'Android'), (New-ManagedDevice -OperatingSystem 'Windows'))
        Mock Invoke-MtGraphRequest { $script:ManagedDevices }
        $script:InnerResult = 'Passed'
        Mock Invoke-MtTest { New-Row -Result $script:InnerResult }
    }

    It 'skips, and does not run MT.1179, when Intune manages no Windows device' {
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'Android'))

        Test-CeAppControlEnforced | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no Windows device' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'skips, and does not pass, when Intune returns no devices' {
        $script:ManagedDevices = @()

        Test-CeAppControlEnforced | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'passes when MT.1179 passes and marks Investigate when MT.1179 fails' -ForEach @(
        @{ Result = 'Passed'; Expected = $true; Investigated = $false }
        @{ Result = 'Failed'; Expected = $false; Investigated = $true }
    ) {
        $script:InnerResult = $Result

        Test-CeAppControlEnforced | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter { $Id -eq 'MT.1179' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { [bool]$Investigate -eq $Investigated }
    }

    It 'lets a failed Intune request end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeAppControlEnforced } | Should -Throw '*Forbidden*'
        Should -Invoke Invoke-MtTest -Times 0
    }
}

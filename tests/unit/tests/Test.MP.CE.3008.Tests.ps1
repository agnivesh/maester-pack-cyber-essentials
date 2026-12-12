#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.3008.ps1')

    function New-ManagedDevice {
        param([string] $OperatingSystem)
        [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = "$OperatingSystem-1"; operatingSystem = $OperatingSystem }
    }

    function New-Row {
        param([string] $Result)
        [pscustomobject]@{
            Id           = 'MT.1233'
            Result       = $Result
            ReasonCode   = ''
            ReasonDetail = ''
            HelpUrl      = 'https://maester.dev/docs/tests/MT.1233'
            ResultDetail = [pscustomobject]@{ TestResult = 'Built-in result.' }
        }
    }
}

Describe 'MP.CE.3008 Android password' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'iOS'), (New-ManagedDevice -OperatingSystem 'Android'))
        Mock Invoke-MtGraphRequest { $script:ManagedDevices }
        $script:InnerResult = 'Passed'
        Mock Invoke-MtTest { New-Row -Result $script:InnerResult }
    }

    It 'skips, and does not run MT.1233, when Intune manages no Android device' {
        $script:ManagedDevices = @((New-ManagedDevice -OperatingSystem 'iOS'))

        Test-CeAndroidPassword | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no Android device' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'skips, and does not pass, when Intune returns no devices' {
        $script:ManagedDevices = @()

        Test-CeAndroidPassword | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'returns the verdict of MT.1233 when Intune manages Android devices: <Result>' -ForEach @(
        @{ Result = 'Passed'; Expected = $true }
        @{ Result = 'Failed'; Expected = $false }
    ) {
        $script:InnerResult = $Result

        Test-CeAndroidPassword | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter { $Id -eq 'MT.1233' }
    }

    It 'lets a failed Intune request end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeAndroidPassword } | Should -Throw '*Forbidden*'
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'passes MinimumPasswordLength = 6 to MT.1233' {
        Test-CeAndroidPassword | Out-Null
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter { "$($Parameter.MinimumPasswordLength)" -eq '6' }
    }
}

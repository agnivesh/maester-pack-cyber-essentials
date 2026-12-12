#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.1003.ps1')

    function New-Row {
        param([string] $Result)
        [pscustomobject]@{
            Id           = 'MT.1001'
            Result       = $Result
            ReasonCode   = 'LicenseNotFound'
            ReasonDetail = 'inner reason'
            HelpUrl      = 'https://maester.dev/docs/tests/MT.1001'
            ResultDetail = [pscustomobject]@{ TestResult = 'MT.1001 result text' }
        }
    }
}

Describe 'MP.CE.1003 compliant device required' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'runs MT.1001' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Test-CeCompliantDeviceRequirement | Out-Null
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'MT.1001' }
    }

    It 'is Investigate, never passed, when MT.1001 passes' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        Test-CeCompliantDeviceRequirement | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'MT.1001 result text' -and $Result -match 'all users and all resources'
        }
    }

    It 'fails when MT.1001 fails' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Test-CeCompliantDeviceRequirement | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { -not $Investigate -and $Result -notmatch 'all users and all resources' }
    }

    It 'skips, and gives no verdict, when MT.1001 is skipped' {
        Mock Invoke-MtTest { New-Row -Result Skipped }

        Test-CeCompliantDeviceRequirement | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'inner reason' }
    }

    It 'ends as an error when MT.1001 errors' {
        Mock Invoke-MtTest { New-Row -Result Error }

        { Test-CeCompliantDeviceRequirement } | Should -Throw '*MT.1001*'
    }
}

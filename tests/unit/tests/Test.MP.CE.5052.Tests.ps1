#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.5052.ps1')

    function New-Row {
        param([string] $Result)
        [pscustomobject]@{
            Id           = 'MT.1029'
            Result       = $Result
            ReasonCode   = 'LicenseNotFound'
            ReasonDetail = 'inner reason'
            HelpUrl      = 'https://maester.dev/docs/tests/MT.1029'
            ResultDetail = [pscustomobject]@{ TestResult = 'MT.1029 result text' }
        }
    }
}

Describe 'MP.CE.5052 no unused administrator' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'runs MT.1029' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Test-CeStaleAdministrator | Out-Null
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'MT.1029' }
    }

    It 'is Investigate, never passed, when MT.1029 passes' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        Test-CeStaleAdministrator | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'MT.1029 result text' -and $Result -match 'alert is enabled'
        }
    }

    It 'is Investigate when MT.1029 fails' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Test-CeStaleAdministrator | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate -and $Result -match 'stale-account alert' }
    }

    It 'skips, and gives no verdict, when MT.1029 is skipped' {
        Mock Invoke-MtTest { New-Row -Result Skipped }

        Test-CeStaleAdministrator | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'inner reason' }
    }

    It 'ends as an error when MT.1029 errors' {
        Mock Invoke-MtTest { New-Row -Result Error }

        { Test-CeStaleAdministrator } | Should -Throw '*MT.1029*'
    }
}

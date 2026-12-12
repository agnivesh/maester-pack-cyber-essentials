#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.5051.ps1')

    function New-Row {
        param([string] $Result)
        [pscustomobject]@{
            Id           = 'MT.1028'
            Result       = $Result
            ReasonCode   = 'LicenseNotFound'
            ReasonDetail = 'inner reason'
            HelpUrl      = 'https://maester.dev/docs/tests/MT.1028'
            ResultDetail = [pscustomobject]@{ TestResult = 'MT.1028 result text' }
        }
    }
}

Describe 'MP.CE.5051 administrators without a mailbox' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'runs MT.1028' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Test-CeAdministratorWithoutMailbox | Out-Null
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'MT.1028' }
    }

    It 'is Investigate, never passed, when MT.1028 passes' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        Test-CeAdministratorWithoutMailbox | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'MT.1028 result text' -and $Result -match 'eligible assignments'
        }
    }

    It 'fails when MT.1028 fails' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Test-CeAdministratorWithoutMailbox | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { -not $Investigate -and $Result -notmatch 'eligible assignments' }
    }

    It 'skips, and gives no verdict, when MT.1028 is skipped' {
        Mock Invoke-MtTest { New-Row -Result Skipped }

        Test-CeAdministratorWithoutMailbox | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'inner reason' }
    }

    It 'ends as an error when MT.1028 errors' {
        Mock Invoke-MtTest { New-Row -Result Error }

        { Test-CeAdministratorWithoutMailbox } | Should -Throw '*MT.1028*'
    }
}

#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.5004.ps1')

    function New-Row {
        param([string] $Id, [string] $Result)
        [pscustomobject]@{
            Id           = $Id
            Result       = $Result
            ReasonCode   = ''
            ReasonDetail = 'inner reason'
            HelpUrl      = "https://maester.dev/docs/tests/$Id"
            ResultDetail = [pscustomobject]@{ TestResult = "$Id result text" }
        }
    }
}

Describe 'MP.CE.5004 legacy authentication blocked' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $false } }
        Mock Get-MtLicenseInformation { 'P1' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed }
    }

    It 'passes when Security Defaults are on' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $true } }

        Test-CeLegacyAuthenticationBlock | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match 'Security Defaults are on' }
    }

    It 'is Investigate, not passed, without Entra ID P1 and with Security Defaults off' {
        Mock Get-MtLicenseInformation { 'Free' }

        Test-CeLegacyAuthenticationBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate }
    }

    It 'asks CIS.M365.5.2.2.3 with Entra ID P1 and Security Defaults off: <Inner>' -ForEach @(
        @{ Inner = 'Passed'; Expected = $true }
        @{ Inner = 'Failed'; Expected = $false }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.3' }

        Test-CeLegacyAuthenticationBlock | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.3' }
    }

    It 'skips, and gives no verdict, when the Conditional Access test is skipped' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Skipped }

        Test-CeLegacyAuthenticationBlock | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'lets a failed read of Security Defaults end the check as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeLegacyAuthenticationBlock } | Should -Throw '*Forbidden*'
    }
}

#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.5002.ps1')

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

Describe 'MP.CE.5002 MFA for every administrator' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $false } }
        Mock Get-MtLicenseInformation { 'P1' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed }
    }

    It 'passes when Security Defaults are on' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $true } }

        Test-CeMfaForAdministrator | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match 'Security Defaults are on' }
    }

    It 'is Investigate, not passed, without Entra ID P1 and with Security Defaults off' {
        Mock Get-MtLicenseInformation { 'Free' }

        Test-CeMfaForAdministrator | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate }
    }

    It 'asks CIS.M365.5.2.2.1 with Entra ID P1 and Security Defaults off: <Inner>' -ForEach @(
        @{ Inner = 'Passed'; Expected = $true }
        @{ Inner = 'Failed'; Expected = $false }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.1' }

        Test-CeMfaForAdministrator | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.1' }
    }

    It 'skips, and gives no verdict, when the Conditional Access test is skipped' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Skipped }

        Test-CeMfaForAdministrator | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'lets a failed read of Security Defaults end the check as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeMfaForAdministrator } | Should -Throw '*Forbidden*'
    }
}

Describe 'MP.CE.5002 when the all-users MFA policy has exclusions' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $false } }
        Mock Get-MtLicenseInformation { 'P1' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result Passed } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }
        Mock Get-CeMfaPolicyExclusion { [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = @('group g-sales') } }
    }

    It 'asks CIS.M365.5.2.2.1, and is Investigate with the exclusions when it is <Inner>' -ForEach @(
        @{ Inner = 'Passed'; Expected = $true }
        @{ Inner = 'Failed'; Expected = $false }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.1' }

        Test-CeMfaForAdministrator | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.1' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Expected -or ($Investigate -and $Result -match 'group g-sales') }
    }
}

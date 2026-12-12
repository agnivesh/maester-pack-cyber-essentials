#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.6011.ps1')
}

Describe 'MP.CE.6011 Safe Attachments for SharePoint, OneDrive and Teams' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'passes when the setting is on, whatever Safe Documents is set to' {
        Mock Get-MtExo { [pscustomobject]@{ Identity = 'Default'; EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $false } } -ParameterFilter { $Request -eq 'AtpPolicyForO365' }

        Test-CeSafeAttachmentsForCollaboration | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match '\| Default \| True \|' }
    }

    It 'fails when the setting is off' {
        Mock Get-MtExo { [pscustomobject]@{ Identity = 'Default'; EnableATPForSPOTeamsODB = $false } } -ParameterFilter { $Request -eq 'AtpPolicyForO365' }

        Test-CeSafeAttachmentsForCollaboration | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'is off' }
    }

    It 'fails when the setting is missing from the policy' {
        Mock Get-MtExo { [pscustomobject]@{ Identity = 'Default' } } -ParameterFilter { $Request -eq 'AtpPolicyForO365' }

        Test-CeSafeAttachmentsForCollaboration | Should -BeFalse
    }

    It 'skips, and gives no verdict, when no policy is returned' {
        Mock Get-MtExo { @() } -ParameterFilter { $Request -eq 'AtpPolicyForO365' }

        Test-CeSafeAttachmentsForCollaboration | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'lets a failed read end the test as an error' {
        Mock Get-MtExo { throw 'Exchange Online is not connected' }

        { Test-CeSafeAttachmentsForCollaboration } | Should -Throw '*not connected*'
    }
}

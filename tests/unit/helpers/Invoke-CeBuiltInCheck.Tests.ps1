#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    . (Join-Path $PSScriptRoot '../../../pack/helpers/Invoke-CeBuiltInCheck.ps1')

    function New-Row {
        param([string] $Result, [string] $ReasonCode = '', [string] $ReasonDetail = '')
        [pscustomobject]@{
            Id           = 'MT.1007'
            Result       = $Result
            ReasonCode   = $ReasonCode
            ReasonDetail = $ReasonDetail
            HelpUrl      = 'https://maester.dev/docs/tests/MT.1007'
            ResultDetail = [pscustomobject]@{ TestResult = 'Inner result text' }
        }
    }
}

Describe 'Invoke-CeBuiltInCheck' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'returns true and carries the result text when the built-in test passes' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Result -match 'MT\.1007' -and $Result -match 'Inner result text' -and -not $Investigate
        }
    }

    It 'returns false when the built-in test fails' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' | Should -BeFalse
    }

    It 'marks the result Investigate when the built-in test needs investigation' {
        Mock Invoke-MtTest { New-Row -Result Investigate }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate }
    }

    It 'skips with the inner reason, and returns no verdict, when the built-in test is <Result>' -ForEach @(
        @{ Result = 'Skipped'; Code = 'LicenseNotFound' }
        @{ Result = 'NotRun'; Code = 'Disabled' }
    ) {
        Mock Invoke-MtTest { New-Row -Result $Result -ReasonCode $Code -ReasonDetail 'inner reason' }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match $Code -and $SkippedCustomReason -match 'inner reason'
        }
    }

    It 'throws with the inner reason when the built-in test errors' {
        Mock Invoke-MtTest { New-Row -Result Error -ReasonCode TestError -ReasonDetail 'Graph returned 403' }

        { Invoke-CeBuiltInCheck -TestId 'MT.1007' } | Should -Throw '*TestError*Graph returned 403*'
    }

    It 'throws on an unknown result value' {
        Mock Invoke-MtTest { New-Row -Result Weird }

        { Invoke-CeBuiltInCheck -TestId 'MT.1007' } | Should -Throw "*unknown result 'Weird'*"
    }

    It 'throws when the built-in test returns <Count> rows' -ForEach @(
        @{ Count = 0 }
        @{ Count = 2 }
    ) {
        Mock Invoke-MtTest { if ($Count -gt 0) { 1..$Count | ForEach-Object { New-Row -Result Passed } } }

        { Invoke-CeBuiltInCheck -TestId 'MT.1007' } | Should -Throw "*returned $Count results*"
    }

    It 'passes parameter values to the built-in test and names them in the result' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        Invoke-CeBuiltInCheck -TestId 'ASD.ISM-1695' -Parameter @{ MaximumInstallDelayDays = 14 } | Should -BeTrue
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter {
            $Id -eq 'ASD.ISM-1695' -and $Parameter.MaximumInstallDelayDays -eq 14
        }
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'MaximumInstallDelayDays = 14' }
    }

    It 'does not pass -Parameter when none is given' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' | Out-Null
        Should -Invoke Invoke-MtTest -Times 1 -ParameterFilter { -not $PSBoundParameters.ContainsKey('Parameter') }
    }

    It 'reports a pass as Investigate, with the inner text and the reason, when PassedMeansInvestigate is given' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -PassedMeansInvestigate 'Confirm the scope.' | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'Inner result text' -and $Result -match 'Confirm the scope\.'
        }
    }

    It 'keeps a <Inner> result unchanged when PassedMeansInvestigate is given' -ForEach @(
        @{ Inner = 'Failed'; Investigated = $false }
        @{ Inner = 'Investigate'; Investigated = $true }
    ) {
        Mock Invoke-MtTest { New-Row -Result $Inner }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -PassedMeansInvestigate 'Confirm the scope.' | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            [bool]$Investigate -eq $Investigated -and $Result -notmatch 'Confirm the scope'
        }
    }

    It 'still skips when the built-in test is skipped and PassedMeansInvestigate is given' {
        Mock Invoke-MtTest { New-Row -Result Skipped -ReasonCode LicenseNotFound }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -PassedMeansInvestigate 'Confirm the scope.' | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'adds the note after the inner text when the built-in test fails and FailedNote is given' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -FailedNote 'Record per-user MFA.' | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            -not $Investigate -and $Result -match 'Inner result text\s+Record per-user MFA\.$'
        }
    }

    It 'leaves out the FailedNote when the built-in test is <Inner>' -ForEach @(
        @{ Inner = 'Passed' }
        @{ Inner = 'Investigate' }
    ) {
        Mock Invoke-MtTest { New-Row -Result $Inner }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -FailedNote 'Record per-user MFA.' | Out-Null
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -notmatch 'Record per-user MFA' }
    }

    It 'rejects an empty <Name>' -ForEach @(
        @{ Name = 'PassedMeansInvestigate' }
        @{ Name = 'FailedNote' }
        @{ Name = 'FailedMeansInvestigate' }
        @{ Name = 'NotPassedMeansInvestigate' }
    ) {
        Mock Invoke-MtTest { New-Row -Result Passed }
        $splat = @{ TestId = 'MT.1007'; $Name = '' }

        { Invoke-CeBuiltInCheck @splat } | Should -Throw
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'rejects a malformed test ID before running anything' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        { Invoke-CeBuiltInCheck -TestId 'MT.1007; rm -rf' } | Should -Throw
        Should -Invoke Invoke-MtTest -Times 0
    }
}

Describe 'Invoke-CeBuiltInCheck with a row the caller already ran' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtTest { throw 'must not run' }
    }

    It 'reports the given row without running the built-in test again' {
        $row = [pscustomobject]@{ Id = 'MT.1007'; Result = 'Failed'; ReasonCode = ''; ReasonDetail = ''; HelpUrl = ''; ResultDetail = [pscustomobject]@{ TestResult = 'given row text' } }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -Row $row | Should -BeFalse
        Should -Invoke Invoke-MtTest -Times 0 -Exactly
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match 'given row text' }
    }
}

Describe 'Invoke-CeBuiltInCheck result text and NotPassedMeansInvestigate' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'throws "returned 0 results" for a supplied $null row, without running the built-in test' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        { Invoke-CeBuiltInCheck -TestId 'MT.1007' -Row $null } | Should -Throw '*returned 0 results*'
        Should -Invoke Invoke-MtTest -Times 0 -Exactly
    }

    It 'names no Cyber Essentials values for an empty parameter table' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -Parameter @{} | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -notmatch 'Cyber Essentials values' }
    }

    It 'escapes parameter values as Markdown' {
        Mock Invoke-MtTest { New-Row -Result Passed }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -Parameter @{ MinimumOsVersion = '[x](https://evil)' } | Out-Null
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Result -match ([regex]::Escape('MinimumOsVersion = \[x\]\(https\://evil\)'))
        }
    }

    It 'names the test as plain text when it has no help link' {
        $row = New-Row -Result Passed
        $row.HelpUrl = ''

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -Row $row | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match "built-in test MT\.1007\." -and $Result -notmatch '\]\(' }
    }

    It 'reports <Inner> as Investigate, with the reason first, when NotPassedMeansInvestigate is given' -ForEach @(
        @{ Inner = 'Failed'; Text = 'Inner result text' }
        @{ Inner = 'Investigate'; Text = 'Inner result text' }
        @{ Inner = 'Skipped'; Text = 'did not run \(Skipped, LicenseNotFound\): inner reason' }
        @{ Inner = 'NotRun'; Text = 'did not run \(NotRun, LicenseNotFound\): inner reason' }
    ) {
        Mock Invoke-MtTest { New-Row -Result $Inner -ReasonCode LicenseNotFound -ReasonDetail 'inner reason' }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -NotPassedMeansInvestigate 'Partial evidence.' | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match '^Partial evidence\.' -and $Result -match $Text
        }
    }

    It 'keeps the FailedNote when a failure is reported as Investigate' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -NotPassedMeansInvestigate 'Partial evidence.' -FailedNote 'Record per-user MFA.' | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate -and $Result -match 'Record per-user MFA\.$' }
    }

    It 'still passes, and still throws on Error, when NotPassedMeansInvestigate is given' {
        Mock Invoke-MtTest { New-Row -Result Passed }
        Invoke-CeBuiltInCheck -TestId 'MT.1007' -NotPassedMeansInvestigate 'Partial evidence.' | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { -not $Investigate -and $Result -notmatch 'Partial evidence' }

        Mock Invoke-MtTest { New-Row -Result Error -ReasonCode TestError -ReasonDetail 'boom' }
        { Invoke-CeBuiltInCheck -TestId 'MT.1007' -NotPassedMeansInvestigate 'Partial evidence.' } | Should -Throw '*TestError*boom*'
    }

    It 'reports Failed as Investigate, with the reason after the inner text, when FailedMeansInvestigate is given' {
        Mock Invoke-MtTest { New-Row -Result Failed }

        Invoke-CeBuiltInCheck -TestId 'MT.1007' -FailedMeansInvestigate 'Another control may satisfy CE.' | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'Inner result text\s+Another control may satisfy CE\.$'
        }
    }

    It 'still passes and still skips when FailedMeansInvestigate is given' {
        Mock Invoke-MtTest { New-Row -Result Passed }
        Invoke-CeBuiltInCheck -TestId 'MT.1007' -FailedMeansInvestigate 'Another control may satisfy CE.' | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { -not $Investigate -and $Result -notmatch 'Another control' }

        Mock Invoke-MtTest { New-Row -Result Skipped -ReasonCode LicenseNotFound -ReasonDetail 'missing' }
        Invoke-CeBuiltInCheck -TestId 'MT.1007' -FailedMeansInvestigate 'Another control may satisfy CE.' | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }
}

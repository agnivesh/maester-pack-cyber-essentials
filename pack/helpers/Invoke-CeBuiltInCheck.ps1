function Invoke-CeBuiltInCheck {
    <#
    .SYNOPSIS
    Runs one of Maester's built-in tests and reports its verdict as the calling Cyber Essentials test's result.

    .DESCRIPTION
    A Cyber Essentials test that asks for what a built-in Maester test already checks calls this helper
    instead of copying the check. The built-in test runs through the engine with Invoke-MtTest, and its
    result is carried over:

    - Passed and Failed return $true and $false, with the built-in test's result text. With
      PassedMeansInvestigate, Passed is reported as Investigate instead; with FailedMeansInvestigate, Failed
      is reported as Investigate instead; with FailedNote, Failed carries the note after the built-in test's
      text.
    - Investigate marks the calling test Investigate.
    - Skipped and NotRun skip the calling test with the built-in test's reason, so a check that did not
      run is never reported as met.
    - With NotPassedMeansInvestigate, every result but Passed (Failed, Investigate, Skipped, NotRun) is
      reported as Investigate instead, with that reason first.
    - Error, or any result other than one row, throws so that the calling test is an Error.

    .PARAMETER TestId
    The ID of the built-in test to run, such as MT.1007.

    .PARAMETER Parameter
    Parameter values for the built-in test, such as @{ MaximumInstallDelayDays = 14 } to apply the
    Cyber Essentials 14-day limit to a test whose default is longer.

    .PARAMETER PassedMeansInvestigate
    For a built-in test too weak to certify the Cyber Essentials requirement on its own: when it passes,
    the calling test is Investigate and returns $false, with this reason after the built-in test's text.

    .PARAMETER FailedNote
    Text added after the built-in test's text when it fails, such as evidence the check cannot read.

    .PARAMETER FailedMeansInvestigate
    For a check where Cyber Essentials allows another control or tool: when the built-in test fails, the
    calling test is Investigate and returns $false, with this reason after the built-in test's text. Skipped
    and NotRun results still skip cleanly.

    .PARAMETER NotPassedMeansInvestigate
    For a caller that already found partial evidence: when the built-in test does not pass, the calling
    test is Investigate and returns $false, with this reason before the built-in test's text.

    .PARAMETER Row
    The result row of the built-in test when the caller has already run it, so it is not run twice.

    .EXAMPLE
    return Invoke-CeBuiltInCheck -TestId 'MT.1029' -PassedMeansInvestigate 'Confirm the alert is enabled.'

    .EXAMPLE
    return Invoke-CeBuiltInCheck -TestId 'MT.1007'

    .EXAMPLE
    return Invoke-CeBuiltInCheck -TestId 'ASD.ISM-1695' -Parameter @{ MaximumInstallDelayDays = 14 }
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z][A-Za-z0-9._-]*$')]
        [string] $TestId,

        [Parameter()]
        [hashtable] $Parameter,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $PassedMeansInvestigate,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $FailedNote,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $FailedMeansInvestigate,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $NotPassedMeansInvestigate,

        [Parameter()]
        [object] $Row
    )

    if ($PSBoundParameters.ContainsKey('Row')) {
        $rows = @($Row | Where-Object { $null -ne $_ })
    } else {
        $invokeArgs = @{ Id = $TestId; ErrorAction = 'Stop' }
        if ($Parameter) { $invokeArgs.Parameter = $Parameter }
        $rows = @(Invoke-MtTest @invokeArgs)
    }
    if ($rows.Count -ne 1) {
        throw "The built-in test $TestId returned $($rows.Count) results; a Cyber Essentials check expects one. Check the test ID with Get-MtTest -Id $TestId."
    }
    $testRow = $rows[0]
    if ($testRow.Result -eq 'Error') {
        throw "The built-in test $TestId ended with an error ($($testRow.ReasonCode)): $($testRow.ReasonDetail)"
    }
    if ($testRow.Result -notin 'Passed', 'Failed', 'Investigate', 'Skipped', 'NotRun') {
        throw "The built-in test $TestId returned the unknown result '$($testRow.Result)'."
    }

    $verdictArgs = @{
        Result                    = [string] $testRow.Result
        Source                    = Get-CeBuiltInSource -TestId $TestId -HelpUrl $testRow.HelpUrl -Parameter $Parameter
        Detail                    = [string] $testRow.ResultDetail.TestResult
        SkipReason                = "The built-in test $TestId did not run ($($testRow.Result), $($testRow.ReasonCode)): $($testRow.ReasonDetail)"
        PassedMeansInvestigate    = $PassedMeansInvestigate
        FailedNote                = $FailedNote
        FailedMeansInvestigate    = $FailedMeansInvestigate
        NotPassedMeansInvestigate = $NotPassedMeansInvestigate
    }
    return Write-CeBuiltInVerdict @verdictArgs
}

function Get-CeBuiltInSource {
    <#
    .SYNOPSIS
    Returns the sentence that names the built-in test a check runs, and the Cyber Essentials values it
    applies.

    .PARAMETER TestId
    The ID of the built-in test.

    .PARAMETER HelpUrl
    The built-in test's documentation link; without one the ID is shown as plain text.

    .PARAMETER Parameter
    The parameter values given to the built-in test.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $TestId,

        [AllowNull()]
        [AllowEmptyString()]
        [string] $HelpUrl,

        [AllowNull()]
        [hashtable] $Parameter
    )

    $link = if ($HelpUrl) { "[$TestId]($HelpUrl)" } else { $TestId }
    $source = "This check runs Maester's built-in test $link."
    if ($Parameter -and $Parameter.Count -gt 0) {
        $values = ($Parameter.GetEnumerator() | Sort-Object Key | ForEach-Object {
                "$($_.Key) = $(Get-MtSafeMarkdown -Text ([string] $_.Value))"
            }) -join ', '
        $source += " Cyber Essentials values: $values."
    }
    return $source
}

function Write-CeBuiltInVerdict {
    <#
    .SYNOPSIS
    Reports the result of a built-in test as the calling test's result and returns its verdict.

    .PARAMETER Result
    Passed, Failed, Investigate, Skipped or NotRun.

    .PARAMETER Source
    The sentence that names the built-in test.

    .PARAMETER Detail
    The built-in test's result text.

    .PARAMETER SkipReason
    Why the built-in test did not run, used for Skipped and NotRun.

    .PARAMETER PassedMeansInvestigate
    When given, Passed is reported as Investigate with this reason.

    .PARAMETER FailedNote
    When given, added after the text of a Failed result.

    .PARAMETER FailedMeansInvestigate
    When given, Failed is reported as Investigate with this reason after the built-in test's text.

    .PARAMETER NotPassedMeansInvestigate
    When given, every result but Passed is reported as Investigate with this reason first.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Passed', 'Failed', 'Investigate', 'Skipped', 'NotRun')]
        [string] $Result,

        [Parameter(Mandatory)]
        [string] $Source,

        [AllowEmptyString()]
        [string] $Detail,

        [Parameter(Mandatory)]
        [string] $SkipReason,

        [string] $PassedMeansInvestigate,

        [string] $FailedNote,

        [string] $FailedMeansInvestigate,

        [string] $NotPassedMeansInvestigate
    )

    $notRun = $Result -in 'Skipped', 'NotRun'
    $text = if ($notRun) { "$Source`n`n$SkipReason" } else { "$Source`n`n$Detail" }
    if ($Result -eq 'Passed') {
        if ($PassedMeansInvestigate) {
            Add-MtTestResultDetail -Result "$text`n`n$PassedMeansInvestigate" -Investigate
            return $false
        }
        Add-MtTestResultDetail -Result $text
        return $true
    }

    if ($Result -eq 'Failed' -and $FailedNote) { $text += "`n`n$FailedNote" }
    if ($NotPassedMeansInvestigate) {
        Add-MtTestResultDetail -Result "$NotPassedMeansInvestigate`n`n$text" -Investigate
        return $false
    }
    if ($Result -eq 'Failed' -and $FailedMeansInvestigate) {
        Add-MtTestResultDetail -Result "$text`n`n$FailedMeansInvestigate" -Investigate
        return $false
    }
    if ($notRun) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $SkipReason
        return
    }
    Add-MtTestResultDetail -Result $text -Investigate:($Result -eq 'Investigate')
    return $false
}

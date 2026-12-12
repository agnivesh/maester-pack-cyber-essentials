function Test-CeGraphAccessDenied {
    <#
    .SYNOPSIS
    Tells whether a failed Microsoft Graph request was refused for lack of permission (401 or 403).

    .DESCRIPTION
    A check that cannot read its data because the signed-in account or app lacks a scope or an Intune role
    reports NotAuthorized instead of an error or a false finding. Any other failure stays an error, so a
    caller rethrows when this returns $false.

    .PARAMETER ErrorRecord
    The error caught from Invoke-MtGraphRequest.

    .EXAMPLE
    try { $users = Invoke-MtGraphRequest -RelativeUri 'users' -ErrorAction Stop }
    catch { if (Test-CeGraphAccessDenied -ErrorRecord $_) { Add-MtTestResultDetail -SkippedBecause NotAuthorized; return }; throw }
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord
    )

    $response = $ErrorRecord.Exception.Response
    if (-not $response -and $ErrorRecord.Exception.InnerException) {
        $response = $ErrorRecord.Exception.InnerException.Response
    }
    return [bool] ($response -and [int] $response.StatusCode -in @(401, 403))
}

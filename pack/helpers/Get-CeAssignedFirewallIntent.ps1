function Get-CeAssignedFirewallIntent {
    <#
    .SYNOPSIS
    Lists the assigned endpoint security firewall policies that still use Intune's older template format.

    .DESCRIPTION
    Endpoint security policies made before the settings catalog format are intents
    (deviceManagement/intents), and their settings use another schema that the firewall checks do not read.
    This helper finds the firewall templates of a platform (templateSubtype firewall) and returns the
    intents made from them that are assigned, so a check can mark the result Investigate rather than
    report a firewall policy as missing. Throws when a request fails.

    .PARAMETER Platform
    The platformType of the template: windows10AndLater or macOS.

    .EXAMPLE
    Get-CeAssignedFirewallIntent -Platform windows10AndLater
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('windows10AndLater', 'macOS')]
        [string] $Platform
    )

    $templates = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/templates' -ApiVersion beta -ErrorAction Stop)
    $firewallTemplateIds = @($templates | Where-Object { $_.templateSubtype -eq 'firewall' -and $_.platformType -eq $Platform } |
            ForEach-Object { $_.id })
    if ($firewallTemplateIds.Count -eq 0) { return }

    $intents = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/intents' -ApiVersion beta -ErrorAction Stop)
    $intents | Where-Object { $_.templateId -in $firewallTemplateIds -and $_.isAssigned -eq $true }
}

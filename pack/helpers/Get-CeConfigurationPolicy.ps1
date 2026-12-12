function Get-CeConfigurationPolicy {
    <#
    .SYNOPSIS
    Lists the Intune configuration policies of one platform with their inclusion assignments and every
    setting they configure.

    .DESCRIPTION
    Reads beta deviceManagement/configurationPolicies for the platform, with $expand=assignments, then the
    settings of each policy. Settings catalog, endpoint security and current security baseline policies all
    live there and use the same setting definition IDs. Every caller sends the same requests, so Maester's
    cache serves the later ones.

    Returns one object per policy, assigned or not, with:

    - Id and Name;
    - Assignment: who the policy reaches, from Get-CeAssignmentScope. Reach is All, Limited (groups
      only) or None; pass the scopes a result shows to Resolve-CeAssignmentScope to name their groups;
    - Settings: every setting instance in the policy, nested ones included, from ConvertTo-CeFlatSetting.

    Throws when a request fails, so a failed read is never mistaken for a missing setting.

    .PARAMETER Platform
    The platforms value of the policies to read: windows10, macOS or iOS.

    .EXAMPLE
    Get-CeConfigurationPolicy -Platform windows10 | Where-Object { $_.Assignment.Reach -ne 'None' }
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('windows10', 'macOS', 'iOS')]
        [string] $Platform
    )

    $policies = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/configurationPolicies' -ApiVersion beta `
            -Filter "platforms has '$Platform'" -QueryParameters @{ '$expand' = 'assignments' } -ErrorAction Stop)

    foreach ($policy in ($policies | Where-Object { $_.id })) {
        $uri = "deviceManagement/configurationPolicies/$($policy.id)/settings"
        $settings = @(Invoke-MtGraphRequest -RelativeUri $uri -ApiVersion beta -ErrorAction Stop)
        $instances = @($settings | Where-Object { $_.settingInstance } | ForEach-Object { $_.settingInstance })
        [pscustomobject]@{
            Id         = $policy.id
            Name       = [string] $policy.name
            Assignment = Get-CeAssignmentScope -Assignment $policy.assignments
            Settings   = @(ConvertTo-CeFlatSetting -SettingInstance $instances -PolicyId $policy.id -PolicyName $policy.name)
        }
    }
}

function ConvertTo-CeFlatSetting {
    <#
    .SYNOPSIS
    Flattens Intune setting instances, and every setting nested inside them, into one row per instance.

    .DESCRIPTION
    A setting can sit under another one: an ADMX-backed setting carries its options as children of the
    enabled choice, attack surface reduction rules sit in a group collection, and some Device Lock settings
    sit under Device Password Enabled. The tree is walked breadth first through the children of choice,
    choice collection, group and group collection values.

    Each row has PolicyId, PolicyName, SettingDefinitionId and Value: the selected option ID of a choice
    setting, the value of a simple setting, the values of a choice or simple collection, or $null for a
    group.

    .PARAMETER SettingInstance
    The settingInstance of each setting Graph returns for a policy.

    .PARAMETER PolicyId
    The ID of the policy the settings belong to.

    .PARAMETER PolicyName
    The name of the policy the settings belong to.

    .EXAMPLE
    ConvertTo-CeFlatSetting -SettingInstance $settings.settingInstance -PolicyId $id -PolicyName $name
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $SettingInstance,

        [string] $PolicyId,

        [string] $PolicyName
    )

    $pending = [System.Collections.Generic.Queue[object]]::new()
    foreach ($instance in ($SettingInstance | Where-Object { $null -ne $_ })) { $pending.Enqueue($instance) }
    while ($pending.Count -gt 0) {
        $instance = $pending.Dequeue()
        $value = $null
        if ($instance.choiceSettingValue) {
            $value = $instance.choiceSettingValue.value
        } elseif ($instance.choiceSettingCollectionValue) {
            $value = @($instance.choiceSettingCollectionValue | ForEach-Object { $_.value })
        } elseif ($instance.simpleSettingValue) {
            $value = $instance.simpleSettingValue.value
        } elseif ($instance.simpleSettingCollectionValue) {
            $value = @($instance.simpleSettingCollectionValue | ForEach-Object { $_.value })
        }
        [pscustomobject]@{
            PolicyId            = $PolicyId
            PolicyName          = $PolicyName
            SettingDefinitionId = [string] $instance.settingDefinitionId
            Value               = $value
        }

        $parents = @($instance.choiceSettingValue) + @($instance.choiceSettingCollectionValue) +
            @($instance.groupSettingValue) + @($instance.groupSettingCollectionValue)
        $children = @($parents | Where-Object { $null -ne $_ } | ForEach-Object { $_.children })
        foreach ($child in ($children | Where-Object { $null -ne $_ })) { $pending.Enqueue($child) }
    }
}

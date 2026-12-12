#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.2001.ps1')

    $include = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
    $groupOnly = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = '11111111-1111-1111-1111-111111111111' } })
    $exclude = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = '22222222-2222-2222-2222-222222222222' } })

    # One profile of a Windows Firewall policy, in the shape the settings catalog returns it: the default
    # inbound action is a child of Enable Firewall.
    function New-ProfileSetting {
        param([string] $Name, [string] $Enable = 'true', [string] $Inbound = '1')
        $base = "vendor_msft_firewall_mdmstore_$($Name)profile"
        $children = @()
        if ($Inbound) {
            $children += [pscustomobject]@{
                settingDefinitionId = "$($base)_defaultinboundaction"
                choiceSettingValue  = [pscustomobject]@{ value = "$($base)_defaultinboundaction_$Inbound"; children = @() }
            }
        }
        [pscustomobject]@{
            settingInstance = [pscustomobject]@{
                settingDefinitionId = "$($base)_enablefirewall"
                choiceSettingValue  = [pscustomobject]@{ value = "$($base)_enablefirewall_$Enable"; children = $children }
            }
        }
    }

    function Set-FirewallTenant {
        param([object[]] $Policies, [hashtable] $Settings, [object[]] $Templates = @(), [object[]] $Intents = @(), [int] $Devices = 1)
        $script:policies = $Policies
        $script:settingsById = $Settings
        $script:templates = $Templates
        $script:intents = $Intents
        $script:deviceCount = $Devices
    }

    $script:fullPolicy = { 'domain', 'private', 'public' | ForEach-Object { New-ProfileSetting -Name $_ } }
}

Describe 'MP.CE.2001 Windows firewall policy' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { if ($script:deviceCount -gt 0) { [pscustomobject]@{ id = 'device-1'; operatingSystem = 'Windows' } } } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphRequest { $script:policies } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
        Mock Invoke-MtGraphRequest {
            $id = [regex]::Match($RelativeUri, 'configurationPolicies/([^/]+)/settings').Groups[1].Value
            $script:settingsById[$id]
        } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies/*/settings' }
        Mock Invoke-MtGraphRequest { $script:templates } -ParameterFilter { $RelativeUri -eq 'deviceManagement/templates' }
        Mock Invoke-MtGraphRequest { $script:intents } -ParameterFilter { $RelativeUri -eq 'deviceManagement/intents' }
        Mock Invoke-MtGraphRequest {
            [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Pilot devices' }
            [pscustomobject]@{ id = '22222222-2222-2222-2222-222222222222'; displayName = 'Kiosks' }
        } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'skips, and gives no verdict, when Intune manages no Windows device' {
        Set-FirewallTenant -Policies @() -Settings @{} -Devices 0

        Test-CeWindowsFirewallPolicy | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
    }

    It 'skips when Intune manages only devices of other platforms' {
        Set-FirewallTenant -Policies @() -Settings @{}
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = 'mac-1'; operatingSystem = 'macOS' } } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        Test-CeWindowsFirewallPolicy | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'passes when an assigned policy turns on all three profiles with inbound blocked' {
        Set-FirewallTenant -Policies @([pscustomobject]@{ id = 'p1'; name = 'Firewall'; assignments = $include }) -Settings @{ p1 = @(& $script:fullPolicy) }

        Test-CeWindowsFirewallPolicy | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match '\| Public \| On \| Block \| Yes \| Firewall \(All devices\) \|' }
    }

    It 'passes when the profiles are split across assigned policies' {
        $policies = @(
            [pscustomobject]@{ id = 'p1'; name = 'Domain and private'; assignments = $include }
            [pscustomobject]@{ id = 'p2'; name = 'Public'; assignments = $include }
        )
        Set-FirewallTenant -Policies $policies -Settings @{ p1 = @((New-ProfileSetting -Name domain), (New-ProfileSetting -Name private)); p2 = @(New-ProfileSetting -Name public) }

        Test-CeWindowsFirewallPolicy | Should -BeTrue
    }

    It 'fails when no Windows configuration policy exists' {
        Set-FirewallTenant -Policies @() -Settings @{}

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'domain, private, public profile' -and $Result -match '\| Domain \| Not configured \| Not configured \| No \| None \|' }
    }

    It 'does not count a policy that is unassigned or assigned only as an exclusion' {
        $policies = @(
            [pscustomobject]@{ id = 'p1'; name = 'Unassigned'; assignments = @() }
            [pscustomobject]@{ id = 'p2'; name = 'Excluded'; assignments = $exclude }
        )
        Set-FirewallTenant -Policies $policies -Settings @{ p1 = @(& $script:fullPolicy); p2 = @(& $script:fullPolicy) }

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '\| Domain \| Not configured \| Not configured \| No \| None \|' }
    }

    It 'fails when a profile allows inbound connections by default' {
        $settings = @((New-ProfileSetting -Name domain), (New-ProfileSetting -Name private), (New-ProfileSetting -Name public -Inbound '0'))
        Set-FirewallTenant -Policies @([pscustomobject]@{ id = 'p1'; name = 'Firewall'; assignments = $include }) -Settings @{ p1 = $settings }

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'for the public profile' -and $Result -match '\| Public \| On \| Allow \| No \|' }
    }

    It 'fails when a profile turns the firewall off' {
        $settings = @((New-ProfileSetting -Name domain -Enable 'false' -Inbound ''), (New-ProfileSetting -Name private), (New-ProfileSetting -Name public))
        Set-FirewallTenant -Policies @([pscustomobject]@{ id = 'p1'; name = 'Firewall'; assignments = $include }) -Settings @{ p1 = $settings }

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '\| Domain \| Off \| Not configured \| No \|' }
    }

    It 'is Investigate, not a pass, when the default inbound action is left not configured' {
        $settings = @((New-ProfileSetting -Name domain -Inbound ''), (New-ProfileSetting -Name private), (New-ProfileSetting -Name public))
        Set-FirewallTenant -Policies @([pscustomobject]@{ id = 'p1'; name = 'Firewall'; assignments = $include }) -Settings @{ p1 = $settings }

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match 'not configured for the domain profile' -and $Result -match '\| Domain \| On \| Not configured \| Check \|'
        }
    }

    It 'is Investigate, naming the groups, when the policy is assigned only to groups' {
        Set-FirewallTenant -Policies @([pscustomobject]@{ id = 'p1'; name = 'Firewall'; assignments = @($groupOnly + $exclude) }) -Settings @{ p1 = @(& $script:fullPolicy) }

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match 'assigned only to groups' -and $Result -match 'Firewall \(Pilot devices, excluding Kiosks\)' -and $Result -match '\| Public \| On \| Block \| Check \|'
        }
    }

    It 'is Investigate when one profile is set only by a group-assigned policy' {
        $policies = @(
            [pscustomobject]@{ id = 'p1'; name = 'Domain and private'; assignments = $include }
            [pscustomobject]@{ id = 'p2'; name = 'Public pilot'; assignments = $groupOnly }
        )
        Set-FirewallTenant -Policies $policies -Settings @{ p1 = @((New-ProfileSetting -Name domain), (New-ProfileSetting -Name private)); p2 = @(New-ProfileSetting -Name public) }

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'for the public profile are assigned only to groups' }
    }

    It 'passes, listing the excluded groups, when a policy reaches all devices with an exclusion' {
        Set-FirewallTenant -Policies @([pscustomobject]@{ id = 'p1'; name = 'Firewall'; assignments = @($include + $exclude) }) -Settings @{ p1 = @(& $script:fullPolicy) }

        Test-CeWindowsFirewallPolicy | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Firewall \(All devices, excluding Kiosks\)' }
    }

    It 'shows the group ID when group names cannot be read' {
        $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Forbidden)
        $denied = [System.Management.Automation.ErrorRecord]::new([Microsoft.PowerShell.Commands.HttpResponseException]::new('Forbidden', $response), 'Forbidden', 'PermissionDenied', $null)
        Mock Invoke-MtGraphRequest { throw $denied } -ParameterFilter { $RelativeUri -eq 'groups' }
        Set-FirewallTenant -Policies @([pscustomobject]@{ id = 'p1'; name = 'Firewall'; assignments = $groupOnly }) -Settings @{ p1 = @(& $script:fullPolicy) }

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'Firewall \(11111111-1111-1111-1111-111111111111\)' }
    }

    It 'fails when two assigned policies conflict' {
        $policies = @(
            [pscustomobject]@{ id = 'p1'; name = 'Firewall on'; assignments = $include }
            [pscustomobject]@{ id = 'p2'; name = 'Firewall off'; assignments = $include }
        )
        Set-FirewallTenant -Policies $policies -Settings @{ p1 = @(& $script:fullPolicy); p2 = @(New-ProfileSetting -Name public -Enable 'false' -Inbound '') }

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '\| Public \| Conflict \| Block \| No \| Firewall off \(All devices\), Firewall on \(All devices\) \|' }
    }

    It 'is Investigate when an assigned firewall policy uses the older template format' {
        $templates = @(
            [pscustomobject]@{ id = 't-win'; templateSubtype = 'firewall'; platformType = 'windows10AndLater' }
            [pscustomobject]@{ id = 't-mac'; templateSubtype = 'firewall'; platformType = 'macOS' }
        )
        $intents = @(
            [pscustomobject]@{ displayName = 'Old Windows firewall'; templateId = 't-win'; isAssigned = $true }
            [pscustomobject]@{ displayName = 'Old Mac firewall'; templateId = 't-mac'; isAssigned = $true }
        )
        Set-FirewallTenant -Policies @() -Settings @{} -Templates $templates -Intents $intents

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'Old Windows firewall' -and $Result -notmatch 'Old Mac firewall' }
    }

    It 'fails, not Investigate, when the older firewall policy is unassigned' {
        $templates = @([pscustomobject]@{ id = 't-win'; templateSubtype = 'firewall'; platformType = 'windows10AndLater' })
        $intents = @([pscustomobject]@{ displayName = 'Old Windows firewall'; templateId = 't-win'; isAssigned = $false })
        Set-FirewallTenant -Policies @() -Settings @{} -Templates $templates -Intents $intents

        Test-CeWindowsFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate }
    }

    It 'lets a failed request end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }

        { Test-CeWindowsFirewallPolicy } | Should -Throw '*Forbidden*'
    }
}

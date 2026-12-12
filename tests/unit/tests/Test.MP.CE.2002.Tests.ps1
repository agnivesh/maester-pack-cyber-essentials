#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.2002.ps1')

    $include = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
    $exclude = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = '22222222-2222-2222-2222-222222222222' } })
    $groupOnly = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = '11111111-1111-1111-1111-111111111111' } })

    # The firewall payload of a macOS settings catalog policy: a group whose children hold Enable Firewall.
    function New-FirewallPayload {
        param([string] $Enable = 'true')
        [pscustomobject]@{
            settingInstance = [pscustomobject]@{
                settingDefinitionId         = 'com.apple.security.firewall_com.apple.security.firewall'
                groupSettingCollectionValue = @([pscustomobject]@{
                        children = @(
                            [pscustomobject]@{
                                settingDefinitionId = 'com.apple.security.firewall_enablestealthmode'
                                choiceSettingValue  = [pscustomobject]@{ value = 'com.apple.security.firewall_enablestealthmode_true'; children = @() }
                            }
                            [pscustomobject]@{
                                settingDefinitionId = 'com.apple.security.firewall_enablefirewall'
                                choiceSettingValue  = [pscustomobject]@{ value = "com.apple.security.firewall_enablefirewall_$Enable"; children = @() }
                            }
                        )
                    })
            }
        }
    }

    function Set-MacTenant {
        param(
            [object[]] $Compliance = @(), [object[]] $Configurations = @(), [object[]] $CatalogPolicies = @(), [hashtable] $Settings = @{},
            [object[]] $Templates = @(), [object[]] $Intents = @(), [int] $Devices = 1
        )
        $script:compliance = $Compliance
        $script:configurations = $Configurations
        $script:catalogPolicies = $CatalogPolicies
        $script:settingsById = $Settings
        $script:templates = $Templates
        $script:intents = $Intents
        $script:deviceCount = $Devices
    }

    function New-MacCompliance {
        param([bool] $Firewall, [object[]] $Assignments)
        [pscustomobject]@{ '@odata.type' = '#microsoft.graph.macOSCompliancePolicy'; id = 'c1'; displayName = 'Mac compliance'; firewallEnabled = $Firewall; assignments = $Assignments }
    }
}

Describe 'MP.CE.2002 macOS firewall policy' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { if ($script:deviceCount -gt 0) { [pscustomobject]@{ id = 'mac-1'; operatingSystem = 'macOS' } } } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphRequest { $script:compliance } -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceCompliancePolicies' }
        Mock Invoke-MtGraphRequest { $script:configurations } -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceConfigurations' }
        Mock Invoke-MtGraphRequest { $script:catalogPolicies } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
        Mock Invoke-MtGraphRequest {
            $id = [regex]::Match($RelativeUri, 'configurationPolicies/([^/]+)/settings').Groups[1].Value
            $script:settingsById[$id]
        } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies/*/settings' }
        Mock Invoke-MtGraphRequest { $script:templates } -ParameterFilter { $RelativeUri -eq 'deviceManagement/templates' }
        Mock Invoke-MtGraphRequest { $script:intents } -ParameterFilter { $RelativeUri -eq 'deviceManagement/intents' }
        Mock Invoke-MtGraphRequest {
            [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Mac pilot' }
            [pscustomobject]@{ id = '22222222-2222-2222-2222-222222222222'; displayName = 'Lab Macs' }
        } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'skips, and gives no verdict, when Intune manages no macOS device' {
        Set-MacTenant -Compliance @(New-MacCompliance -Firewall $true -Assignments $include) -Devices 0

        Test-CeMacOSFirewallPolicy | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
    }

    It 'is Investigate, not a pass, when only a compliance policy requires the firewall' {
        Set-MacTenant -Compliance @(New-MacCompliance -Firewall $true -Assignments $include)

        Test-CeMacOSFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match 'does not turn it on' -and $Result -match '\| Mac compliance \| Compliance policy \| Required for compliance \| All devices \|'
        }
    }

    It 'is Investigate, naming the groups, when the configuration policy is assigned only to groups' {
        Set-MacTenant -CatalogPolicies @([pscustomobject]@{ id = 's1'; name = 'Mac firewall'; assignments = @($groupOnly + $exclude) }) -Settings @{ s1 = @(New-FirewallPayload) }

        Test-CeMacOSFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match 'assigned only to groups' -and $Result -match '\| Mac firewall \| Settings catalog policy \| Turned on \| Mac pilot, excluding Lab Macs \|'
        }
    }

    It 'passes on a configuration policy for all devices even when a compliance policy is also assigned' {
        Set-MacTenant -Compliance @(New-MacCompliance -Firewall $true -Assignments $include) -CatalogPolicies @([pscustomobject]@{ id = 's1'; name = 'Mac firewall'; assignments = $include }) -Settings @{ s1 = @(New-FirewallPayload) }

        Test-CeMacOSFirewallPolicy | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match '\| Mac firewall \| Settings catalog policy \| Turned on \| All devices \|' }
    }

    It 'passes on an assigned settings catalog policy that turns the firewall on' {
        Set-MacTenant -CatalogPolicies @([pscustomobject]@{ id = 's1'; name = 'Mac firewall'; assignments = $include }) -Settings @{ s1 = @(New-FirewallPayload) }

        Test-CeMacOSFirewallPolicy | Should -BeTrue
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter { $Filter -eq "platforms has 'macOS'" -and $QueryParameters['$expand'] -eq 'assignments' }
    }

    It 'passes on an assigned endpoint protection profile that enables the firewall' {
        $endpointProfile = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.macOSEndpointProtectionConfiguration'; displayName = 'Mac endpoint protection'; firewallEnabled = $true; assignments = $include }
        Set-MacTenant -Configurations @($endpointProfile)

        Test-CeMacOSFirewallPolicy | Should -BeTrue
    }

    It 'fails when Intune has no macOS policy at all' {
        Set-MacTenant

        Test-CeMacOSFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match 'Intune has no macOS' }
    }

    It 'fails when the compliance policy does not require the firewall' {
        Set-MacTenant -Compliance @(New-MacCompliance -Firewall $false -Assignments $include)

        Test-CeMacOSFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match '\| Mac compliance \| Compliance policy \| Not set \| All devices \|' }
    }

    It 'fails when the settings catalog policy turns the firewall off' {
        Set-MacTenant -CatalogPolicies @([pscustomobject]@{ id = 's1'; name = 'Mac firewall'; assignments = $include }) -Settings @{ s1 = @(New-FirewallPayload -Enable 'false') }

        Test-CeMacOSFirewallPolicy | Should -BeFalse
    }

    It 'does not count policies that are unassigned or assigned only as an exclusion' {
        $endpointProfile = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.macOSEndpointProtectionConfiguration'; displayName = 'Mac endpoint protection'; firewallEnabled = $true; assignments = @() }
        Set-MacTenant -Compliance @(New-MacCompliance -Firewall $true -Assignments $exclude) -Configurations @($endpointProfile) `
            -CatalogPolicies @([pscustomobject]@{ id = 's1'; name = 'Mac firewall'; assignments = $exclude }) -Settings @{ s1 = @(New-FirewallPayload) }

        Test-CeMacOSFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match '\| Mac compliance \| Compliance policy \| Required for compliance \| Not assigned, excluding Lab Macs \|' -and $Result -match '\| Mac endpoint protection \| Endpoint protection profile \| Turned on \| Not assigned \|' }
    }

    It 'ignores compliance policies and profiles of other platforms' {
        $windows = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.windows10CompliancePolicy'; displayName = 'Windows'; firewallEnabled = $true; assignments = $include }
        Set-MacTenant -Compliance @($windows)

        Test-CeMacOSFirewallPolicy | Should -BeFalse
    }

    It 'is Investigate when an assigned macOS firewall policy uses the older template format' {
        $templates = @([pscustomobject]@{ id = 't-mac'; templateSubtype = 'firewall'; platformType = 'macOS' })
        $intents = @([pscustomobject]@{ displayName = 'Old Mac firewall'; templateId = 't-mac'; isAssigned = $true })
        Set-MacTenant -Templates $templates -Intents $intents

        Test-CeMacOSFirewallPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'Old Mac firewall' }
    }

    It 'lets a failed request end the test as an error' {
        Set-MacTenant
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceCompliancePolicies' }

        { Test-CeMacOSFirewallPolicy } | Should -Throw '*Forbidden*'
    }
}

**Cyber Essentials:** A6.5.1

Automatic updates should be enabled for applications wherever possible so that high-risk and critical fixes
are applied within 14 days without manual intervention. In a typical Microsoft 365 tenant, Microsoft 365
Apps (Word, Excel, Outlook, and related apps) are installed across the estate, and an Intune policy can
ensure their automatic updates stay enabled.

**Fails when:** an assigned Intune settings catalog policy sets **Microsoft Office 2016 (Machine)** >
**Updates** > **Enable Automatic Updates** to Disabled.

**Passes when:** a policy assigned to **All devices** or **All users** sets it to Enabled and no assigned
policy sets it to Disabled. Unassigned policies do not count.

**Investigate when:** the policies setting it to Enabled are assigned only to specific groups (the result
lists the included and excluded groups so you can confirm they cover every Windows device), or no assigned
Intune policy configures the setting. Microsoft 365 Apps update automatically by default unless turned off
elsewhere, and other management channels (Office cloud policy at config.office.com, Group Policy, the
Office Deployment Tool, or Windows Autopatch) cannot be read through Microsoft Graph.

This check applies to Windows only and is skipped if Intune does not manage any Windows devices. On macOS,
Microsoft AutoUpdate keeps the apps current; record its configuration separately.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/configuration),
   open **Devices** > **Configuration** > **Create** > **New policy**, and choose **Windows 10 and later**
   and **Settings catalog**.
2. Add **Microsoft Office 2016 (Machine)** > **Updates** and set **Enable Automatic Updates** to Enabled,
   **Hide option to enable or disable updates** to Enabled, and **Update Deadline** to 7 days or fewer.
   Optionally set **Update Channel** to Monthly Enterprise Channel or Current Channel.
3. Assign the policy to **All devices**, or confirm the groups you assign it to cover every Windows device
   in scope, and remove any policy that sets **Enable Automatic Updates** to Disabled.
4. If you manage Office updates with cloud policy or Windows Autopatch instead, keep a screenshot of that
   configuration as evidence.

#### Evidence for the assessor

- An export of the update policy settings and assignments.
- The Microsoft 365 Apps health or inventory report in the
  [Microsoft 365 Apps admin center](https://config.office.com/), showing devices on a current build.

#### Related links

- [Set the Microsoft 365 Apps update channel with the settings catalog](https://learn.microsoft.com/intune/device-configuration/settings-catalog/update-office)
- [Configure update settings for Microsoft 365 Apps](https://learn.microsoft.com/microsoft-365-apps/updates/configure-update-settings-microsoft-365-apps)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

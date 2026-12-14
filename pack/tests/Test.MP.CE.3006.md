**Cyber Essentials:** A5.8

Auto-run features that automatically execute or open files from removable media must be disabled. On
Windows, this means turning off both AutoPlay and AutoRun through an Intune configuration policy.

**Fails when:** no assigned Intune policy sets, in the same policy and at device scope, both:

- **Turn off Autoplay**: Enabled, with **Turn off Autoplay on**: All drives;
- **Set the default behavior for AutoRun**: Enabled, with **Do not execute any autorun commands**.

These match the defaults in the Microsoft security baseline for Windows, which configures both. The
check reads Settings catalog, endpoint security, and security baseline policies; Administrative
Templates profiles and Group Policy are not read, so record those as evidence if you use them. A pass
requires the policy to be assigned to **All devices** or **All users**.

**Investigate when:** the only compliant policy is assigned to specific groups (the result lists the
included and excluded groups so you can confirm they cover every Windows device), or Intune manages
Windows devices but has no Windows configuration policy at all.

The check is skipped if Intune does not manage any Windows devices, as no Windows policy is needed.
Record how AutoPlay and AutoRun are turned off on Windows devices outside Intune.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com), open **Devices** > **Configuration** >
   **Create** > **New policy**, platform **Windows 10 and later**, profile type **Settings catalog**; or
   deploy the Windows security baseline from **Endpoint security** > **Security baselines**.
2. Add **Administrative Templates** > **Windows Components** > **AutoPlay Policies**: set **Turn off
   Autoplay** to Enabled on **All drives**, and **Set the default behavior for AutoRun** to Enabled with
   **Do not execute any autorun commands**. Use the device settings, not the (User) ones.
3. Assign the policy to **All devices**, or confirm the groups you assign it to cover every Windows device
   in scope.

#### Evidence for the assessor

- An export of the policy settings and assignments.
- The per-device status of the policy in Intune.

#### Related links

- [Policy CSP - Autoplay](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-autoplay)
- [Settings catalog](https://learn.microsoft.com/intune/device-configuration/settings-catalog/)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

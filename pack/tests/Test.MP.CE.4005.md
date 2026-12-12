**Cyber Essentials:** A6.1 · **Cyber Essentials Plus:** sub-test 2.1

Every operating system in scope must remain within vendor support. Because an Intune Windows feature
update policy pins devices to the release it specifies, a policy targeting an end-of-support version keeps
devices on an unsupported operating system.

**Fails when:** any Windows feature update policy targets a Windows version whose end-of-support date has
passed. The check is skipped if the tenant has no feature update policies; MP.CE.4004 still reports the
versions devices actually run.

This check runs Maester's built-in test [MT.1102](https://maester.dev/docs/tests/MT.1102).

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesWindowsMenu/~/featureUpdateDeployments),
   open **Devices** > **Windows** > **Feature updates for Windows 10 and later**.
2. Edit each policy listed below and select a supported Windows 11 version (25H2 or later in December
   2026), then save it.
3. Check that the policy is assigned to every Windows device group in scope.

#### Evidence for the assessor

- An export of the feature update policies with their target versions and assignments.
- The Intune **Windows feature update report** showing devices on the target version.

#### Related links

- [Feature updates policy for Windows](https://learn.microsoft.com/intune/device-updates/windows/configure-feature-update-policy)
- [Windows 11 release information](https://learn.microsoft.com/windows/release-health/windows11-release-information)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

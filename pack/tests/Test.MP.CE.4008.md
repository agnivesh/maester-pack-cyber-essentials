**Cyber Essentials:** A6.1 · **Cyber Essentials Plus:** sub-test 2.1

All operating systems in scope must remain supported by their vendor. Apple delivers full security fixes
only in current iOS releases: as of December 2026, iOS 27 and 26 on supported models, and iOS 18 only on
hardware that cannot upgrade. Setting a minimum OS version in an iOS/iPadOS compliance policy marks older
devices as non-compliant so Conditional Access can block them from organisational data until they update.

**Fails when:** no assigned iOS/iPadOS compliance policy requires iOS 26.0 or later. Unassigned policies
do not count. Raise the value as Apple ends support for a release.

This check runs Maester's built-in test [MT.1230](https://maester.dev/docs/tests/MT.1230) with a
minimum version of 26.0.

The check is skipped when there are no iOS or iPadOS devices managed by Intune, as no iOS compliance
policy is needed. Record how iPhones and iPads outside Intune are kept on an iOS version Apple still
updates.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/compliance),
   open **Devices** > **Compliance**, and edit or create an **iOS/iPadOS** policy.
2. Under **Device Properties** > **Operating System Version**, set **Minimum OS version** to 26.0.
3. Assign the policy to your iOS and iPadOS device or user groups.
4. Check **Devices** > **All devices** first: devices that cannot reach the version stay non-compliant
   until they are updated or replaced.

#### Evidence for the assessor

- An export of the iOS/iPadOS compliance policy settings and assignments.
- The iOS device compliance report.

#### Related links

- [iOS/iPadOS compliance settings](https://learn.microsoft.com/intune/device-security/compliance/ref-ios-ipados-settings)
- [Apple security releases](https://support.apple.com/100100)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

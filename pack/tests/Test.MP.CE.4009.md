**Cyber Essentials:** A6.1 · **Cyber Essentials Plus:** sub-test 2.1

Cyber Essentials requires all software on in-scope devices to be licensed, supported by its vendor, and
still receiving security updates. On Android, the security patch level date indicates which monthly
security bulletin is installed; a device whose manufacturer has stopped shipping updates falls further
behind each month. Enforcing a minimum security patch level in a compliance policy marks such devices as
non-compliant so Conditional Access can block them from organisational data.

A 90-day limit shows that devices still receive updates, not that each update was installed within
14 days: the 14-day rule (A6.4) is checked by MP.CE.4002.

**Fails when:** no assigned Android compliance policy requires a security patch level from the last
90 days. Google publishes a bulletin each month and manufacturers ship it some weeks later, so move the
date forward every month. Unassigned policies do not count.

The check is skipped if Intune does not manage any Android devices, as no Android compliance policy is
needed.

The built-in test reads Android device administrator compliance policies only. A tenant whose Android
devices are all enrolled through Android Enterprise is skipped: check the patch levels those devices
report in **Devices** > **All devices** instead.

This check runs Maester's built-in test [MT.1234](https://maester.dev/docs/tests/MT.1234) with a
90-day limit in place of its 365-day default.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/compliance),
   open **Devices** > **Compliance**, and edit or create an **Android** policy.
2. Under **Device Properties**, set **Minimum security patch level** to the bulletin date from one or two
   months ago.
3. Assign the policy to your Android device or user groups.
4. Each month, move the date forward. Replace devices whose manufacturer no longer ships updates.

#### Evidence for the assessor

- An export of the Android compliance policy settings and assignments.
- An export of **Devices** > **All devices** filtered on Android, with the security patch level column.

#### Related links

- [Android device administrator compliance settings](https://learn.microsoft.com/intune/device-security/compliance/ref-android-administrator-settings)
- [Android Security Bulletins](https://source.android.com/docs/security/bulletin)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

**Cyber Essentials:** A5.9, A5.10

Cyber Essentials requires devices to be locked when not in use, with an unlock password or PIN of at
least six characters where it is used solely to unlock the device. An Intune compliance policy marks
non-compliant devices so Conditional Access can prevent them from reaching organisational data.

**Fails when:** no assigned Android compliance policy requires a password of at least six characters and
locks the screen after inactivity.

This check runs Maester's built-in test [MT.1233](https://maester.dev/docs/tests/MT.1233) with a six-character
minimum.

The built-in test also requires the screen to lock after inactivity. That is stricter than Cyber
Essentials, which requires only a password of at least six characters, so a fail can come from the lock
setting alone. The password complexity setting is shown in the result but does not decide it.

The check is skipped if Intune does not manage any Android devices, as no Android compliance policy is
needed. Record how Android devices outside Intune enforce a password of six or more characters.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com), open **Devices** > **Compliance** > **Policies**,
   and edit or create an Android device administrator compliance policy.
2. Under **System Security**, require a password, set the minimum length to 6 or more, and set the maximum
   minutes of inactivity before the password is required.
3. Assign the policy to every group of Android devices in scope.

#### Evidence for the assessor

- An export of the compliance policy settings and assignments.
- The device compliance report for Android devices.

#### Related links

- [Device compliance policies in Intune](https://learn.microsoft.com/intune/device-security/compliance/overview)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

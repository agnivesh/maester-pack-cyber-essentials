**Cyber Essentials:** A5.9, A5.10

Under Cyber Essentials, every device must require authentication before use, with a passcode or PIN of
at least six characters where it is used solely to unlock the device. An Intune compliance policy marks
non-compliant devices so Conditional Access can block them from accessing organisational data.

**Fails when:** no assigned iOS compliance policy requires a passcode of at least six characters,
blocks simple passcodes such as 1234, and locks the screen after inactivity.

This check runs Maester's built-in test [MT.1229](https://maester.dev/docs/tests/MT.1229) with a six-character
minimum.

The built-in test also requires simple passcodes (such as 1234) to be blocked and the screen to lock after
inactivity. Both are stricter than Cyber Essentials, which requires only a passcode of at least six
characters, so a fail can come from either setting alone. Check the result table to see which setting
failed.

The check is skipped when there are no iOS or iPadOS devices managed by Intune, as no iOS compliance
policy is needed. Record how iPhones and iPads outside Intune enforce a passcode of six or more
characters.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com), open **Devices** > **Compliance** > **Policies**,
   and edit or create an iOS/iPadOS compliance policy.
2. Under **System Security**, require a passcode, set the minimum length to 6 or more, and set the maximum
   minutes of inactivity before the passcode is required.
3. Assign the policy to every group of iOS devices in scope.

#### Evidence for the assessor

- An export of the compliance policy settings and assignments.
- The device compliance report for iOS devices.

#### Related links

- [Device compliance policies in Intune](https://learn.microsoft.com/intune/device-security/compliance/overview)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

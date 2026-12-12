**Cyber Essentials:** A5.9, A5.10

Devices must require the user to unlock them before use, with a password or PIN of at least six
characters where it is used solely for device unlock. This check also verifies that unattended devices
lock automatically. For Windows devices managed by Intune, a compliance policy enforces these
requirements and marks non-compliant devices accordingly.

**Fails when:** no assigned Windows compliance policy requires a password, sets a minimum length of
six or more characters, and configures a maximum inactivity timeout of 15 minutes or fewer before a
password is required. All three settings must be in the same policy, and unassigned policies do not
count. A pass requires the policy to be assigned to **All devices** or **All users**.

**Investigate when:** the only compliant policy is assigned to specific groups rather than **All
devices** or **All users** (the result lists the included and excluded groups so you can confirm they
cover every Windows device), or Intune manages Windows devices but has no Windows compliance policy at
all.

The inactivity lock is stricter than Cyber Essentials, which requires only that a device needs a
password or PIN to unlock. Raise `MaximumInactivityMinutes` (up to 60) if your policy differs.

Windows Hello for Business PINs are set separately; keep their minimum length at six or more as well.

The check is skipped if Intune does not manage any Windows devices, as no Windows compliance policy is
needed. Record how Windows devices outside Intune require a password or PIN of six or more characters.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com), open **Devices** > **Compliance** > **Policies**,
   and edit or create a **Windows 10 and later** policy.
2. Under **System Security** > **Password**, set **Require a password to unlock mobile devices** to
   **Require**, **Minimum password length** to 6 or more, and **Maximum minutes of inactivity before
   password is required** to 15 minutes or less.
3. Assign the policy to **All devices** or **All users**, or confirm the groups you assign it to cover
   every Windows device in scope.

#### Evidence for the assessor

- An export of the Windows compliance policy settings and assignments.
- The device compliance report for Windows devices.

#### Related links

- [Device compliance settings for Windows](https://learn.microsoft.com/intune/device-security/compliance/ref-windows-settings)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

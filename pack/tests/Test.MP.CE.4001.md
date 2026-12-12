**Cyber Essentials:** A6.4 (automatic fail), A6.4.1 · **Cyber Essentials Plus:** sub-test 2.1

Cyber Essentials requires high-risk and critical operating system updates to be installed within 14 days
of release, and automatic updates to be enabled where possible. A "No" to A6.4 fails the assessment.
For Windows devices managed by Intune, an update ring with a quality-update deadline enforces this.

**Passes when:** a Windows update ring assigned to **All devices** or **All users** does not pause quality
updates, and its quality update deferral period, deadline and grace period add up to 14 days or fewer.

**Fails when:** no assigned update ring meets these conditions. A ring with no quality update deadline
fails: without a deadline, nothing forces an update to install, so the ring cannot guarantee updates are
installed within 14 days. A paused ring also fails, as does one whose deferral or grace period Microsoft
Graph returns without a value. Assignments that only exclude groups do not count.

**Investigate when:** the only ring that meets the limit is assigned to specific groups rather than **All
devices** or **All users** (the result lists the included and excluded groups so you can confirm they
cover every Windows device), or Intune manages Windows devices but has no update ring at all. In that
case, Windows Autopatch, a settings catalog Windows Update policy, or another tool may install updates;
this check does not read those, so record their evidence instead.

The check is skipped when there are no Windows devices managed by Intune.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesWindowsMenu/~/windows10UpdateRings),
   open **Devices** > **Windows** > **Update rings for Windows 10 and later**.
2. Edit the ring for your workstations, or create one: **Quality update deferral period** 0 days,
   **Deadline for quality updates** 7 days or fewer, **Grace period** 0 days, and
   **Auto reboot before deadline** Yes.
3. Make sure quality updates are not paused, and assign the ring to **All devices**, or confirm the groups
   you assign it to cover every Windows device in scope.

Devices updated by Windows Autopatch, a settings catalog Windows Update policy or another tool are not read
by this check. Record their update evidence separately.

#### Evidence for the assessor

- An export of the update ring settings and assignments.
- The Windows quality update report in Intune (**Reports** > **Windows updates**), showing devices
  current within 14 days.

#### Related links

- [Update ring settings](https://learn.microsoft.com/intune/device-updates/windows/ref-update-ring-settings)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

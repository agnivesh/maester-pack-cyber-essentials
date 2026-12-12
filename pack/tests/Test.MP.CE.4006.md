**Cyber Essentials:** A6.4 (automatic fail), A6.4.1 · **Cyber Essentials Plus:** sub-test 2.1

Under Cyber Essentials, high-risk and critical operating system updates must be installed within 14 days
of release, with automatic updates enabled where possible; a "No" to A6.4 is an automatic fail. For
Intune-managed Macs, iPhones, and iPads, Apple's declarative setting **Software Update Enforce Latest**
enforces each new release by a deadline measured from Apple's publication date.

**Fails when:** Intune manages macOS or iOS/iPadOS devices and no assigned settings catalog policy for that
platform turns on **Enforce Latest Software Update Version** with a **Delay In Days** of 14 or fewer.
Unassigned policies do not count. A pass requires the policy to be assigned to **All devices** or **All
users**.

**Investigate when:** the policy is assigned only to specific groups (the result lists the included and
excluded groups so you can confirm they cover every Apple device), or a platform has only a targeted
version policy (**Software Update**: target OS version and date), which enforces a single release and must
be updated for each new one.

The check is skipped when there are no Apple devices managed by Intune.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/configuration),
   open **Devices** > **Configuration** > **Create** > **New policy**, choose **macOS** (and again for
   **iOS/iPadOS**) and **Settings catalog**.
2. Add **Declarative Device Management** > **Software Update Enforce Latest**: set **Enforce Latest
   Software Update Version** to True, **Delay In Days** to 7 or fewer, and an **Install Time** such as
   `12:00`.
3. Add **Declarative Device Management** > **Software Update Settings** > **Automatic Actions**: set
   **Download**, **Install OS Updates** and **Install Security Update** to Always On.
4. Assign both policies to **All devices**, or confirm the groups you assign them to cover every Apple
   device in scope. DDM updates require macOS 14 or iOS/iPadOS 17 and later; devices on older versions are
   reported by MP.CE.4004.

#### Evidence for the assessor

- An export of the software update policies with their settings and assignments.
- The device list for macOS and iOS/iPadOS with the OS version column, showing devices on the latest
  release.

#### Related links

- [Configure update policies for Apple devices](https://learn.microsoft.com/intune/device-updates/apple/)
- [Software updates planning guide for macOS](https://learn.microsoft.com/intune/device-updates/apple/planning-guide-macos)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

**Cyber Essentials:** A6.1 · **Cyber Essentials Plus:** sub-test 2.1

Cyber Essentials requires every operating system in scope to be licensed and supported by its vendor, so
that it still receives security updates. An operating system past its end of support, such as Windows 10
after 14 October 2025 without Extended Security Updates, must be upgraded, replaced, or moved to a
network segment with no internet access.

**Fails when:** any Intune-managed device runs a version its vendor no longer ships security updates for.
The defaults, read from the vendor pages in December 2026, are: Windows 11 25H2 (build 26200), macOS 15,
iOS and iPadOS 26, and Android 14. Raise them as vendors end support.

**Investigate when:** a device runs a version whose support status depends on details Microsoft Graph
cannot confirm: Windows 10 22H2 (requires Extended Security Updates), Windows 11 24H2 (Enterprise and
Education editions only), LTSC and Windows Server builds, iOS 18 (older iPhone and iPad models only),
versions Intune reports in an unrecognised format, or operating systems without a rule in this check
(such as Linux).

The check is skipped when there are no devices managed by Intune.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/mDMDevicesPreview),
   open **Devices** > **All devices**, add the **OS version** column, and find the devices listed below.
2. Upgrade each device to a supported version. For Windows, a
   [feature update policy](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesWindowsMenu/~/featureUpdateDeployments)
   moves devices to Windows 11 25H2 or later. For Apple devices, use an enforced software update policy
   (MP.CE.4006).
3. For Windows 10 devices that cannot be upgraded yet, enrol them in Extended Security Updates and keep
   the ESU licence or activation as evidence. Replace devices that cannot run a supported version, or move
   them to a segment with no internet access.
4. For devices marked Investigate, confirm the edition, ESU enrolment or model, and record it.

#### Evidence for the assessor

- An export of **Devices** > **All devices** with the operating system and OS version columns.
- For Windows 10 devices, the ESU licence or activation status (`slmgr /dlv` on the device).

#### Related links

- [Windows 11 release information](https://learn.microsoft.com/windows/release-health/windows11-release-information)
- [Windows 10 release information and ESU](https://learn.microsoft.com/windows/release-health/release-information)
- [Apple security releases](https://support.apple.com/100100)
- [Android Security Bulletins](https://source.android.com/docs/security/bulletin/asb-overview)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

**Cyber Essentials:** A6.5 (automatic fail) · **Cyber Essentials Plus:** sub-test 2.1

Under Cyber Essentials, high-risk and critical application updates (CVSS 7.0 or higher, or rated critical
or high by the vendor) must be installed within 14 days of release. This covers browsers, office suites,
PDF readers, runtimes, and all other installed applications along with their associated files and
extensions. Answering "No" to A6.5 is an automatic fail. During Cyber Essentials Plus testing, the
assessor scans sampled devices and fails any with such an update overdue by more than 14 days. This check
queries Microsoft Defender Vulnerability Management to report what that scan would find on onboarded
devices.

**Fails when:** any device has a high-risk or critical vulnerability in software other than its operating
system that is not tagged by Defender as having no security update and was published more than 14 days
ago.

Defender records when a vulnerability was published, not when its fix shipped. A device can be listed
early when the vendor's fix came out after the vulnerability was published. Operating system
vulnerabilities are checked by MP.CE.4002.

A clean result passes only when Defender sees enough devices. The check compares the number of devices
reporting to Defender Vulnerability Management with the Windows, macOS, iOS and Android devices that
checked in to Intune in the last 30 days. If the Defender count is below 90% of the Intune count
(`MinimumCoveragePercent`), or if Intune does not manage any devices on those platforms, the result is
**Investigate**, because unmonitored devices could still have overdue updates. Overdue devices fail the
check regardless of coverage. The two counts are compared as totals rather than matched device by device;
MP.CE.6010 lists the Windows and macOS Intune devices that are not onboarded.

Windows Update fixes and other vendors' fixes are treated alike: only vulnerabilities that Defender
tags as having no security update are excluded.

The check requires Defender for Endpoint Plan 2 or the Defender Vulnerability Management add-on: advanced
hunting is not part of Defender for Business. Without it, the check is skipped. Use your application
update reports as evidence instead.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/tvm_dashboard), open
   **Exposure management** > **Vulnerability management** > **Recommendations**, filter on
   **Remediation type: Software update**, and on the devices listed below.
2. Update the software named in the result. For Microsoft 365 Apps, check automatic updates
   (MP.CE.4007). For other software, deploy the update through
   [Intune](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/AppsMenu/~/allApps)
   (Enterprise App Management, if licensed, can keep catalogue apps current) or your own patching tool.
3. Remove software that is no longer used or no longer supported. Where an update cannot be installed,
   record the decision and the mitigation.

#### Evidence for the assessor

- The Defender **Device inventory** and the Intune **All devices** list for the same day, showing that
  every in-scope device reports to Defender.
- An export of the Defender **Weaknesses** list filtered on critical and high severity.
- The Defender **Software inventory** showing current versions of browsers, Microsoft 365 Apps and PDF
  readers.

#### Related links

- [Defender Vulnerability Management](https://learn.microsoft.com/defender-vulnerability-management/defender-vulnerability-management)
- [Enterprise App Management](https://learn.microsoft.com/intune/app-management/deployment/enterprise-app-management)
- [Cyber Essentials Plus test specification v3.2](https://www.ncsc.gov.uk/files/cyber-essentials-plus-test-specification-v3-2.pdf)

<!--- Results --->
%TestResult%

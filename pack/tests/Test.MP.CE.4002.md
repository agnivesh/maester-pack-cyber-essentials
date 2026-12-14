**Cyber Essentials:** A6.4 (automatic fail) · **Cyber Essentials Plus:** sub-test 2.1

High-risk and critical operating system updates (CVSS 7.0 or higher, or rated critical or high by the
vendor) must be installed within 14 days of release; answering "No" to A6.4 is an automatic fail. During
a Cyber Essentials Plus assessment, the assessor scans sampled devices and fails any device missing such
an update for more than 14 days. This check queries Microsoft Defender Vulnerability Management to
surface what the assessor's scan would find on onboarded devices.

**Fails when:** any device has a high-risk or critical operating system vulnerability that is not tagged
by Defender as having no security update and was published more than 14 days ago.

Defender records when a vulnerability was published, not when its fix shipped. For Microsoft updates these
are the same day. A device can be listed early when another vendor's fix came out after the vulnerability
was published.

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
hunting is not part of Defender for Business. Without it, the check is skipped. Use MP.CE.4001 and your
update reports as evidence instead.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/tvm_dashboard), open
   **Exposure management** > **Vulnerability management** > **Recommendations**, and filter on the
   devices listed below.
2. Install the missing updates: restart devices waiting for a reboot, and check why devices fell
   outside their Windows update ring or Apple update policy.
3. Where a device cannot be updated, remove it from scope or isolate it, and record the decision.

#### Evidence for the assessor

- The Defender **Device inventory** and the Intune **All devices** list for the same day, showing that
  every in-scope device reports to Defender.
- An export of the Defender **Weaknesses** list filtered on critical and high severity.
- The Intune Windows quality update report for the same dates.

#### Related links

- [Defender Vulnerability Management](https://learn.microsoft.com/defender-vulnerability-management/defender-vulnerability-management)
- [Cyber Essentials Plus test specification v3.2](https://www.ncsc.gov.uk/files/cyber-essentials-plus-test-specification-v3-2.pdf)

<!--- Results --->
%TestResult%

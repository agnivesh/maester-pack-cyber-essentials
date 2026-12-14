**Cyber Essentials:** A8.1 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3, 3.2

Cyber Essentials requires every in-scope device to run malware protection. This check verifies Defender
for Endpoint onboarding status only; it does not confirm that anti-malware protection is active or up to
date, which requires separate device-health evidence. A device managed by Intune without Defender
onboarding provides no onboarding evidence in the Defender portal.

**Investigate when:** a Windows or macOS device that checked in to Intune within `ActiveWithinDays` (30) is
not reported as onboarded by Defender, or is not seen by Defender at all. If another anti-malware product
protects those devices, record evidence from that console instead.

The check reads Intune's managed devices and the `OnboardingStatus` column of the advanced hunting
`DeviceInfo` table, matched on the Microsoft Entra device ID. It is Investigate when the query fails, when
Defender reports no devices, or when an onboarded device matches by name only. It skips when Intune
does not manage any active Windows or macOS devices.

Advanced hunting needs Defender for Endpoint Plan 2 (in Microsoft 365 E5); it is not part of Defender for
Business or Microsoft 365 Business Premium. Without it the check does not run: use the Intune **EDR
Onboarding Status** report as evidence instead.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/edr),
   open **Endpoint security** > **Endpoint detection and response** and check the **EDR Onboarding
   Status** tab.
2. Make sure the connection to Defender for Endpoint is on (**Tenant administration** > **Connectors and
   tokens** > **Microsoft Defender for Endpoint**).
3. Deploy an endpoint detection and response policy (**Auto from connector**) to every Windows device
   group, and onboard Macs with the Defender for Endpoint app and onboarding package.
4. Check the devices listed below: restart them, check they can reach the Defender service, and look at
   the sensor health in the Defender portal.

#### Evidence for the assessor

- The Intune **EDR Onboarding Status** report, or the Defender portal device inventory export.
- The list of in-scope devices, so the assessor can compare the two.

#### Related links

- [Deploy endpoint detection and response policy with Intune](https://learn.microsoft.com/intune/device-configuration/endpoint-security/deploy-edr)
- [DeviceInfo table in advanced hunting](https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceinfo-table)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

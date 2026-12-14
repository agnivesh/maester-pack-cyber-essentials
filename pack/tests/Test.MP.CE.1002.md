**Cyber Essentials:** A2.6

Every laptop and desktop that accesses organisational data is in scope and must meet the Cyber Essentials
controls. Intune evaluates each device against its assigned compliance policies. By default, a device with
no compliance policy assigned is marked as compliant, allowing it to satisfy a Conditional Access policy
that requires a compliant device (MP.CE.1003) without actually being checked.

**Investigate when:** the Intune compliance policy setting **Mark devices with no compliance policy assigned as**
is set to **Compliant**. Cyber Essentials does not mandate this Intune setting directly, but if you rely on
Conditional Access device compliance to enforce scope, confirm every managed device is targeted by a
compliance policy.

This check runs Maester's built-in test [MT.1054](https://maester.dev/docs/tests/MT.1054).

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesComplianceMenu/~/complianceSettings),
   go to **Endpoint security** > **Device compliance** > **Compliance policy settings**.
2. Set **Mark devices with no compliance policy assigned as** to **Not compliant**, then save.
3. Before making this change, ensure every platform in scope has an assigned compliance policy—otherwise
   users on devices without one will lose access once Conditional Access requires a compliant device.

#### Evidence for the assessor

- A screenshot of **Compliance policy settings** showing **Not compliant**.
- The list of compliance policies with their assignments, one for each platform in scope.

#### Related links

- [Compliance policy settings](https://learn.microsoft.com/intune/device-security/compliance/overview#compliance-policy-settings)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

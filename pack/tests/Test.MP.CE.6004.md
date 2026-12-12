**Cyber Essentials:** A8.2 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3

Potentially unwanted applications (PUAs) such as bundled adware, browser hijackers and cryptominers
are not blocked by Defender Antivirus unless PUA protection is enabled. To meet the Cyber Essentials
requirement to prevent malware from running, PUA protection must be set to Block mode; Audit mode
only logs detections.

**Fails when:** no assigned Intune Windows policy sets PUA protection to Block, or an assigned policy sets
it to Audit or Off, which conflicts with Block on devices that receive both.

**Investigate when:** the policies that set Block are assigned only to groups, not to **All devices** or
**All users**. The result names the groups (and any excluded groups) so you can confirm they cover every
Windows device.

This check reads every assigned Intune Windows configuration policy: endpoint security antivirus,
settings catalog and security baseline policies. It replaces Maester's built-in test
[MT.1164](https://maester.dev/docs/tests/MT.1164), which also passes on Audit mode. Unlike that test, it
ignores the `DefenderEndpointPolicyFiltering` and `DefenderEndpointComplianceLogic` settings and always
reads assigned policies only. It skips when Intune does not manage any Windows devices.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/antivirus),
   open **Endpoint security** > **Antivirus**.
2. In the **Windows** > **Microsoft Defender Antivirus** policy, set **PUA Protection** to
   **PUA Protection on** (block).
3. Remove or change any other assigned policy that sets it to audit or off, and assign the policy to
   **All devices**, or confirm the groups you assign it to cover every Windows device in scope.

#### Evidence for the assessor

- An export of the Defender Antivirus policy settings and assignments.
- The Intune per-setting status for the policy, showing no conflicts.

#### Related links

- [Detect and block potentially unwanted applications](https://learn.microsoft.com/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus)
- [Policy CSP - Defender PUAProtection](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-defender#puaprotection)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

**Cyber Essentials:** A8.3 · **Cyber Essentials Plus:** sub-test 3.1.2

Cyber Essentials requires malware protection to block connections to malicious websites. Defender
network protection prevents any application, not just web browsers, from reaching domains Microsoft
classifies as malicious. During Cyber Essentials Plus, the assessor attempts to download test malware
in a browser. Only Block mode stops the connection; Audit mode only logs it.

**Fails when:** an assigned Intune Windows policy explicitly sets network protection to audit mode or off,
which conflicts with block mode on devices that receive both.

**Investigate when:** no assigned Intune Windows policy configures Defender network protection (confirm
whether SmartScreen, a third-party web filter, or a secure web gateway covers A8.3), or when the policies
that set Block are assigned only to groups or exclude one or more groups. The result names the groups and
exclusions so you can confirm every Windows device is covered.

This check reads every assigned Intune Windows configuration policy: endpoint security antivirus,
settings catalog and security baseline policies. It replaces Maester's built-in test
[MT.1165](https://maester.dev/docs/tests/MT.1165), which also passes on audit mode. Unlike that test, it
ignores the `DefenderEndpointPolicyFiltering` and `DefenderEndpointComplianceLogic` settings and always
reads assigned policies only. It skips if there are no Windows devices managed by Intune. macOS
devices are not checked.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/antivirus),
   open **Endpoint security** > **Antivirus**.
2. In the **Windows** > **Microsoft Defender Antivirus** policy, set **Enable Network Protection** to
   **Enabled (block mode)**.
3. Remove or change any other assigned policy that sets it to audit mode or off, and assign the policy to
   **All devices**, or confirm the groups you assign it to cover every Windows device in scope.
4. Optionally, in the [Defender portal](https://security.microsoft.com/securitysettings/endpoints/integration)
   turn on **Web content filtering** under **Settings** > **Endpoints** > **Advanced features**.

#### Evidence for the assessor

- An export of the Defender Antivirus policy settings and assignments.
- A screenshot of a blocked visit to Microsoft's network protection test site from a managed device.

#### Related links

- [Turn on network protection](https://learn.microsoft.com/defender-endpoint/enable-network-protection)
- [Policy CSP - Defender EnableNetworkProtection](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-defender#enablenetworkprotection)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

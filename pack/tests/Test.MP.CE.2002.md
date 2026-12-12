**Cyber Essentials:** A4.1.1

Cyber Essentials requires a software firewall on every computer, including Macs used on home and public
networks. macOS includes a built-in application firewall, but it is disabled by default. Use an Intune
configuration policy to turn it on—a compliance policy can only mark a Mac with the firewall off as
non-compliant; it will not enable the firewall itself.

**Passes when:** a settings catalog or endpoint security policy with **Enable Firewall** set to true, or a
macOS **Endpoint protection** profile with **Enable Firewall** set to **Yes**, is assigned to **All
devices** or **All users**.

**Investigate when:** a matching policy is assigned only to specific groups (the result lists included and
excluded groups so you can confirm every Mac is covered), only a macOS compliance policy requires the
firewall, or an assigned macOS firewall policy still uses the older endpoint security template format that
this check cannot read.

**Fails when:** no assigned Intune policy enables or requires the macOS firewall. Pair the configuration
policy with a compliance policy and the Conditional Access policy in MP.CE.1003.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/firewall),
   go to **Endpoint security** > **Firewall**, select **Create Policy**, and choose platform **macOS** and
   profile **macOS firewall**.
2. Set **Enable Firewall** to **Yes**. Turn on **Enable stealth mode**, and enable **Block all incoming
   connections** where users do not need sharing services.
3. Assign the policy to **All devices**, or confirm that your assigned groups cover every Mac in scope.
4. In [**Devices** > **Compliance**](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesComplianceMenu/~/policies),
   edit or create the macOS compliance policy and set **System Security** > **Firewall** to **Enable**.

#### Evidence for the assessor

- An export or screenshot of the macOS firewall and compliance policies, with their assignments.
- The macOS compliance report, showing devices compliant with the firewall setting.
- On a sample Mac, **System Settings** > **Network** > **Firewall** showing the firewall on and managed.

#### Related links

- [macOS firewall settings in endpoint security policy](https://learn.microsoft.com/intune/device-configuration/endpoint-security/ref-firewall-settings#macos-firewall-profile)
- [macOS compliance settings](https://learn.microsoft.com/intune/device-security/compliance/ref-macos-settings#system-security)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

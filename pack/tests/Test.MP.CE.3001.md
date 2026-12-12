**Cyber Essentials:** A5.1

Unnecessary software and services must be removed or disabled, and cloud services configured securely.
In Microsoft 365, any application a user consents to can access organisational data without
administrator oversight. Blocking user consent ensures an administrator approves new applications
before they gain access.

**Fails when:** users can consent to applications that access organisational data on their behalf.

This check runs Maester's built-in test [CIS.M365.5.1.5.1](https://maester.dev/docs/tests/CIS.M365.5.1.5.1).

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), open **Entra ID** > **Enterprise apps** >
   **Consent and permissions** > **User consent settings**.
2. Under **User consent for applications**, select **Do not allow user consent**, and save.
3. Turn on the admin consent workflow (MP.CE.3002) so users can still ask for the applications they need.
4. Review **Enterprise apps** > **All applications** and remove unused applications.

#### Evidence for the assessor

- A screenshot of the user consent settings.
- An export of the enterprise application list, with the applications you removed.

#### Related links

- [Configure how users consent to applications](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-user-consent)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

**Cyber Essentials:** A5.1

Cyber Essentials requires cloud services to be configured securely and restricted to software the
organisation actually needs. With user consent blocked, the admin consent workflow lets users request
applications so an administrator can review and approve them.

**Fails when:** the admin consent workflow is off.

This check runs Maester's built-in test [CIS.M365.5.1.5.2](https://maester.dev/docs/tests/CIS.M365.5.1.5.2).

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), open **Entra ID** > **Enterprise apps** >
   **Consent and permissions** > **Admin consent settings**.
2. Set **Users can request admin consent to apps they are unable to consent to** to **Yes**.
3. Choose the reviewers (Global Administrator, Cloud Application Administrator or Application Administrator),
   and save.

#### Evidence for the assessor

- A screenshot of the admin consent settings, with the reviewers.
- The list of admin consent requests and the decisions made on them.

#### Related links

- [Configure the admin consent workflow](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-admin-consent-workflow)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

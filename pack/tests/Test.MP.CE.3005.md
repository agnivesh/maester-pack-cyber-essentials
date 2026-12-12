**Cyber Essentials:** A5.2

Cyber Essentials requires organisations to limit accounts and their permissions to what is strictly
necessary. Guest accounts fall in scope whenever they can reach organisational data. Restricting
directory permissions prevents guest accounts from enumerating the organisation's users and groups.

**Fails when:** guests have the same access to directory objects as members.

This check runs Maester's built-in test [CIS.M365.5.1.6.2](https://maester.dev/docs/tests/CIS.M365.5.1.6.2).

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), open **Entra ID** > **External Identities** >
   **External collaboration settings**.
2. Under **Guest user access restrictions**, select **Guest users have limited access to properties and
   memberships of directory objects**, or the most restrictive option, and save.

#### Evidence for the assessor

- A screenshot of the external collaboration settings.

#### Related links

- [Configure external collaboration settings](https://learn.microsoft.com/entra/external-id/external-collaboration-settings-configure)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

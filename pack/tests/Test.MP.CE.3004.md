**Cyber Essentials:** A5.2

Only user accounts the organisation genuinely needs, including guest accounts, should exist in the
directory. When any user can invite guests, external accounts can be created without administrative
oversight.

**Fails when:** users other than administrators and holders of the Guest Inviter role can invite guests.

This check runs Maester's built-in test [CIS.M365.5.1.6.3](https://maester.dev/docs/tests/CIS.M365.5.1.6.3).

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), open **Entra ID** > **External Identities** >
   **External collaboration settings**.
2. Under **Guest invite restrictions**, select **Only users assigned to specific admin roles can invite guest
   users**, or **No one in the organization can invite guest users**, and save.
3. Give the Guest Inviter role to the people who invite guests as part of their work.

#### Evidence for the assessor

- A screenshot of the external collaboration settings.
- An export of guest users, with when each was invited and by whom.

#### Related links

- [Configure external collaboration settings](https://learn.microsoft.com/entra/external-id/external-collaboration-settings-configure)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

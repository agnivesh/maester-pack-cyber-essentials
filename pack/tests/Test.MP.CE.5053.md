**Cyber Essentials:** A7.7

Administrator accounts must not be used for everyday tasks such as email and web browsing under Cyber
Essentials. Leaving an administrator account without licences for Exchange, Teams or the Office apps
removes those tools at the technical level rather than relying on user habit.

**Fails when:** an active member of a role whose name contains "Administrator", or of Global Reader, holds
any licence other than Microsoft Entra ID P1 or P2.

This check runs Maester's built-in test [CIS.M365.1.1.4](https://maester.dev/docs/tests/CIS.M365.1.1.4).
It reads only roles whose name contains "Administrator", plus Global Reader. Members of other privileged
roles, such as Security Reader, Compliance Data Investigator or a custom role with another name, are not
checked: confirm their licences by hand.

#### Remediation action

1. In the [Microsoft 365 admin center](https://admin.microsoft.com/#/users), open each account listed and,
   on **Licenses and apps**, remove every licence other than Entra ID P1 or P2.
2. Give each administrator a separate, licensed account for email and everyday work.

#### Evidence for the assessor

- A licence export of the administrator accounts.
- The organisation's policy that administrator accounts are not used for email or browsing.

#### Related links

- [Securing privileged access in Microsoft Entra ID](https://learn.microsoft.com/entra/identity/role-based-access-control/security-planning)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

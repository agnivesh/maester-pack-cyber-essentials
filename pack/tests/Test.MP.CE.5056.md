**Cyber Essentials:** A7.12

Under Cyber Essentials, organisations should help users choose strong, unique passwords and avoid forcing
regular password changes, which encourage weak, predictable choices. Having a process to change passwords
when compromise is suspected is a separate requirement (A7.13) and is not checked here.

**Fails when:** any verified domain whose sign-in Entra ID manages has a password expiry other than
never. Federated domains follow the identity provider's policy and are not checked.

This check runs Maester's built-in test [CISA.MS.AAD.6.1](https://maester.dev/docs/tests/CISA.MS.AAD.6.1).

#### Remediation action

1. In the [Microsoft 365 admin center](https://admin.microsoft.com/#/Settings/SecurityPrivacy/:/Settings/L1/PasswordPolicy),
   open **Settings** > **Org settings** > **Security & privacy** > **Password expiration policy**.
2. Tick **Set passwords to never expire (recommended)** and save.
3. For users synchronised from Active Directory, also remove the maximum password age from the domain
   password policy.

#### Evidence for the assessor

- A screenshot of the **Password expiration policy** setting.
- The organisation's password guidance for users.

#### Related links

- [Set the password expiration policy for your organisation](https://learn.microsoft.com/microsoft-365/admin/manage/set-password-expiration-policy)
- [NCSC password guidance](https://www.ncsc.gov.uk/collection/passwords)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

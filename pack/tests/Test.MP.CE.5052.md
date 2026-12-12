**Cyber Essentials:** A7.6 · **Cyber Essentials Plus:** sub-test 5.1

Dedicated administrator accounts should be used solely for administration. In Microsoft 365, that means
creating separate cloud-only accounts in Entra ID rather than synchronising them from on-premises Active
Directory, so a compromise of the local network does not expose the cloud tenant.

**Fails when:** a member of any role whose name contains "Administrator", or of Global Reader, is
synchronised from on-premises Active Directory.

This check runs Maester's built-in test [CIS.M365.1.1.1](https://maester.dev/docs/tests/CIS.M365.1.1.1).

#### Remediation action

1. For each account listed, create a cloud-only account in the
   [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/AllUsers)
   under **Identity** > **Users** > **New user**, using the tenant's `onmicrosoft.com` domain or a cloud-only domain.
2. Assign the role to the new account and remove it from the synchronised account under
   **Identity** > **Roles & admins**.

#### Evidence for the assessor

- A user export of the administrator accounts showing **On-premises sync enabled** as No.

#### Related links

- [Protecting Microsoft 365 from on-premises attacks](https://learn.microsoft.com/entra/architecture/protect-m365-from-on-premises-attacks)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

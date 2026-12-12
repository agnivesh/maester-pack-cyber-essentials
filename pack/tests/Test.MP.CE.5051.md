**Cyber Essentials:** A7.6, A7.7 · **Cyber Essentials Plus:** sub-test 5.1

Under Cyber Essentials, administrative work must use separate accounts that are not used for email or
web browsing. An administrator account with a mailbox can receive phishing emails with the full
privileges of its role. In Microsoft 365, administrators should keep a standard account for everyday
email and a separate, unlicensed account for administration.

**Fails when:** a user licensed for Exchange Online holds a permanent assignment of a tenant-critical
(control plane) directory role, such as Global Administrator or Privileged Role Administrator.

**Investigate when:** no such user is found. This check never passes on its own.

This check runs Maester's built-in test [MT.1028](https://maester.dev/docs/tests/MT.1028), which reads
permanent (active) assignments of control-plane roles held directly by users licensed for Exchange Online.
It does not check:

- eligible assignments in Privileged Identity Management, which become active on request;
- assignments made through a group (MP.CE.5050 lists them);
- roles outside the control plane, such as Exchange Administrator, SharePoint Administrator and Intune
  Administrator;
- whether an administrator account is used for web browsing.

Confirm that no administrator account, in any role, has a mailbox or is used for email and browsing.

#### Remediation action

1. For each user listed, create a separate cloud-only administrator account in the
   [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/AllUsers),
   with no Exchange Online licence.
2. Assign the role to the new account, preferably as eligible in Privileged Identity Management, and
   remove it from the everyday account under **Identity** > **Roles & admins**.
3. If administrator mail must be read, forward it to the administrator's everyday mailbox instead of
   licensing the administrator account.

#### Evidence for the assessor

- A list of administrator accounts, active and eligible, in every administrator role, showing that none
  has a mailbox or Exchange Online licence.
- The organisation's policy that administrator accounts are not used for email or browsing.

#### Related links

- [Securing privileged access in Microsoft Entra ID](https://learn.microsoft.com/entra/identity/role-based-access-control/security-planning)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

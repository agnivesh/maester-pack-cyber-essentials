**Cyber Essentials:** A7.4 · **Cyber Essentials Plus:** sub-test 5.1

Cyber Essentials requires users to have only the access their role needs. It does not specify a fixed
number of Global Administrators: keeping between two and four is good practice from the CIS Microsoft 365
benchmark that supports A7.4 rather than a strict Cyber Essentials requirement, so a failure here is low
severity. Because Global Administrator can change anything in the tenant, it should be held by as few
accounts as possible—at least two to prevent lockout, and no more than four. Other administrators should
use narrower roles.

**Fails when:** fewer than two or more than four user accounts are Global Administrators, counting active
and eligible assignments and members of groups that hold the role.

This check runs Maester's built-in test [CIS.M365.1.1.3](https://maester.dev/docs/tests/CIS.M365.1.1.3).

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/RolesManagementMenuBlade/~/AllRoles),
   open **Identity** > **Roles & admins** > **Global Administrator**.
2. For each extra account, assign the least-privileged role that covers its work, such as User
   Administrator or Exchange Administrator, and remove Global Administrator.
3. If there is only one, add a second, cloud-only emergency access account.

#### Evidence for the assessor

- An export of the Global Administrator assignments, with the reason each holder needs the role.

#### Related links

- [Least privileged roles by task](https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-by-task)
- [Manage emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

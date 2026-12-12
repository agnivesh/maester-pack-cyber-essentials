**Cyber Essentials:** A7.8 · **Cyber Essentials Plus:** sub-test 5.1

Cyber Essentials requires organisations to maintain a record of who holds administrator accounts, so that
access can be reviewed and removed when no longer needed. Because Entra ID already tracks role
assignments, this check lists every assignment of a role Microsoft marks as privileged so you can
compare it against your administrator register.

**Investigate when:** always—this check does not fail automatically; compare the table against your
administrator register and correct any discrepancies. The check is skipped when Microsoft Graph returns
no privileged assignment, because every tenant has at least one Global Administrator and an empty list
means the read failed.

Active assignments are always listed. Eligible assignments in Privileged Identity Management are listed
when the tenant has Microsoft Entra ID P2 or Entra ID Governance. An eligible assignment that is activated
now is listed once, as eligible. Members of a role-assignable group are listed under the group. Only
Microsoft 365 roles are read: local administrators on devices and administrators of other cloud services
need their own entries in the register.

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/RolesManagementMenuBlade/~/AllRoles),
   open **Identity** > **Roles & admins** and review the assignments of each privileged role listed below.
2. Remove any assignment that is not in your register or no longer needed, and add any missing,
   approved administrator to the register.
3. With Entra ID P2, make the remaining assignments eligible in
   [Privileged Identity Management](https://entra.microsoft.com/#view/Microsoft_Azure_PIMCommon/CommonMenuBlade/~/quickStart)
   so that each use is recorded.

#### Evidence for the assessor

- The organisation's register of administrator accounts, with the date it was last reviewed.
- An export of **Roles & admins** > **All roles** > **Download assignments**, or of the PIM assignments
  for Microsoft Entra roles.

#### Related links

- [Privileged roles and permissions in Microsoft Entra ID](https://learn.microsoft.com/entra/identity/role-based-access-control/privileged-roles-permissions)
- [List Microsoft Entra role assignments](https://learn.microsoft.com/entra/identity/role-based-access-control/view-assignments)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

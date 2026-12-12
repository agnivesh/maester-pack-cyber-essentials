**Cyber Essentials:** A7.9

Administrative access must be reviewed regularly and removed when no longer needed to meet Cyber
Essentials. With Privileged Identity Management (PIM), administrators are eligible for a role and
activate it for a few hours when needed, supplying MFA and a justification. This removes standing
privilege, logs every activation, and lets eligible assignments expire and undergo periodic review.

**Fails when:** an active assignment of a privileged role to a user or group was not activated through
PIM, apart from at most two emergency access accounts listed in the `EmergencyAccessAccounts` setting,
or a service principal holds a privileged role with no end date.

This check runs Maester's built-in test [CIS.M365.5.3.1](https://maester.dev/docs/tests/CIS.M365.5.3.1).
It needs Microsoft Entra ID P2 or Entra ID Governance and is skipped without it.

#### Remediation action

1. In [Privileged Identity Management](https://entra.microsoft.com/#view/Microsoft_Azure_PIMCommon/CommonMenuBlade/~/quickStart),
   open **Microsoft Entra roles** > **Assignments** > **Active assignments**.
2. For each assignment listed, select **Update** and change it to **Eligible**, or remove it and add an
   eligible assignment with an end date.
3. Under **Settings**, require MFA and a justification on activation and set the activation to 8 hours
   or less.
4. List your emergency access accounts in `EmergencyAccessAccounts` in `maester-config.json`.

#### Evidence for the assessor

- An export of the PIM eligible and active assignments for Microsoft Entra roles.
- The PIM activation audit log for the last three months.

#### Related links

- [Assign Microsoft Entra roles in PIM](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-add-role-to-user)
- [Emergency access accounts in Maester](https://maester.dev/docs/configuration/emergency-access-accounts)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

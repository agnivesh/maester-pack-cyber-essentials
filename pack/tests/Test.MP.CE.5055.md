**Cyber Essentials:** A7.9

Administrative access must be reviewed regularly and removed when no longer needed under Cyber
Essentials. An unused administrator account represents unnecessary privilege and an attractive target.
Privileged Identity Management raises an alert for such accounts.

**Fails when:** the Privileged Identity Management alert for privileged role holders who have not signed
in recently is active and lists at least one account.

**Investigate when:** the alert is not active. This check never passes on its own.

This check runs Maester's built-in test [MT.1029](https://maester.dev/docs/tests/MT.1029). It needs
Microsoft Entra ID P2 and is skipped without it. It does not check:

- that the alert is enabled: a turned-off alert is never active, so the built-in test passes;
- who should hold administrator access: an account that signs in often but no longer needs its role is
  not flagged.

Confirm the alert is enabled, and keep a record of the latest review of administrator role holders.

#### Remediation action

1. In [Privileged Identity Management](https://entra.microsoft.com/#view/Microsoft_Azure_PIMCommon/CommonMenuBlade/~/quickStart),
   open **Microsoft Entra roles** > **Alerts** > **Settings**, and make sure **Potential stale accounts in a
   privileged role** is enabled. Then open the alert from **Alerts**.
2. Remove the role from each account that no longer needs it, or disable the account.
3. Set up a recurring access review of privileged roles under **Identity Governance** > **Access reviews**.

#### Evidence for the assessor

- The PIM alert settings showing **Potential stale accounts in a privileged role** enabled, and the alerts
  page with no such alert.
- The decisions of the latest access review of administrator roles, with its date.

#### Related links

- [Configure security alerts for Microsoft Entra roles in PIM](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-configure-security-alerts)
- [Access reviews of Microsoft Entra roles](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-create-roles-and-resource-roles-review)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

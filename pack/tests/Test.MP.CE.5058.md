**Cyber Essentials:** A7.4 · **Cyber Essentials Plus:** sub-test 5.1

Every Windows device has a built-in local administrator account, and Cyber Essentials requires
administrative access to be tightly controlled. Windows LAPS gives this account a unique, random password
on each device, stores it in Entra ID where only approved administrators can read it, and rotates it
after use so that one leaked password does not compromise every device.

**Fails when:** no Intune Windows LAPS policy backs the password up to Entra ID with four-class complexity,
a length of at least 14 characters and a post-authentication action. These values are Maester's baseline;
Cyber Essentials does not set them.

This check runs Maester's built-in test [MT.1177](https://maester.dev/docs/tests/MT.1177).

The check is skipped if there are no Windows devices managed by Intune, as no Windows LAPS policy is then
needed. Record how the local administrator passwords of Windows devices outside Intune are managed.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/accountprotection),
   open **Endpoint security** > **Account protection** > **Create policy** > **Windows** > **Local admin
   password solution (Windows LAPS)**.
2. Set **Backup Directory** to **Backup the password to Azure AD only**, **Password Complexity** to large
   letters, small letters, numbers and special characters, **Password Length** to 14 or more, and
   **Post-authentication actions** to reset the password and log off.
3. Turn on **Enable local admin password management** under **Identity** > **Devices** > **Device
   settings** in the Entra admin center, and assign the policy to every Windows device group.

#### Evidence for the assessor

- An export of the LAPS policy settings and assignments.
- The **Local admin password** blade of a sample device showing a recent rotation.

#### Related links

- [Windows LAPS policy in Intune](https://learn.microsoft.com/intune/intune-service/protect/windows-laps-policy)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

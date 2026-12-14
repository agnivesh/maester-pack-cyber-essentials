**Cyber Essentials:** A7.4 · **Cyber Essentials Plus:** sub-test 5.1

Under Cyber Essentials, users should only hold the privileges their role requires. By default, the user
who joins a Windows device to Entra ID becomes its local administrator, allowing them to install software
and change security settings. In Cyber Essentials Plus, the assessor checks that a standard user cannot
run administrative tasks without a second sign-in.

**Fails when:** the device registration policy makes the registering user a local administrator on
Microsoft Entra join.

This check runs Maester's built-in test [MT.1091](https://maester.dev/docs/tests/MT.1091).

Devices enrolled through Windows Autopilot take this setting from the Autopilot profile (**User account
type: Standard**). Check those profiles too.

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_Devices/DevicesMenuBlade/~/DeviceSettings/menuId/Devices),
   open **Identity** > **Devices** > **Device settings**.
2. Under **Local administrator settings**, set **Registering user is added as local administrator on the
   device during Microsoft Entra join** to **None**, and save.
3. In Intune, set **User account type** to **Standard** in each Windows Autopilot deployment profile.

#### Evidence for the assessor

- A screenshot of the **Device settings** page and the Autopilot deployment profiles.
- The membership of the local Administrators group on a sample device.

#### Related links

- [Manage local administrators on Microsoft Entra joined devices](https://learn.microsoft.com/entra/identity/devices/assign-local-admin)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%

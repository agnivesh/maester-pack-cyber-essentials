function Test-CeSmtpAuthDisabled {
    <#
    .SYNOPSIS
    Checks that SMTP AUTH, which cannot use MFA, is turned off for the organisation.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.6.5.4, which reads SmtpClientAuthenticationDisabled from the
    Exchange Online transport configuration.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5005',
        Title              = 'SMTP AUTH is turned off for the organisation',
        Product            = 'exchange',
        Feature            = 'client-access',
        Area               = 'authentication',
        ResourceType       = 'Tenant',
        Severity           = 'Critical',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004', 'T1110.003'),
        Control            = 'ncsc-cyber-essentials:A7.17',
        Service            = 'ExchangeOnline',
        Tag                = ('CE', 'CE+', 'AutoFail')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $failReason = 'SMTP AUTH is enabled at the organisation level. Confirm it is disabled on every user mailbox (and any remaining relay account is documented and restricted), as user accounts must not authenticate without MFA.'
    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.6.5.4' -FailedMeansInvestigate $failReason
}

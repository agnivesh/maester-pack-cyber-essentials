function Test-CeSafeAttachmentsPolicy {
    <#
    .SYNOPSIS
    Checks that the Safe Attachments policy that applies first is on, blocks malware and covers every recipient.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.2.1.4.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6007',
        Title              = 'The highest-priority Safe Attachments policy blocks malicious email attachments for all recipients',
        Product            = 'defender',
        RelatedProduct     = 'exchange',
        Feature            = 'safe-attachments',
        Area               = 'email-protection',
        ResourceType       = 'Tenant',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1566.001', 'T1204.002'),
        Control            = 'ncsc-cyber-essentials:A8.2',
        Service            = ('ExchangeOnline', 'Graph'),
        License            = 'ATP_ENTERPRISE',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $failReason = 'Safe Attachments is one way to prepare for CE+ sub-test 3.1.1, not a mandatory Cyber Essentials requirement if a third-party secure email gateway or endpoint anti-malware blocks malicious email attachments.'
    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.2.1.4' -FailedMeansInvestigate $failReason
}

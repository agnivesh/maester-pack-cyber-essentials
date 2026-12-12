function Test-CeSafeAttachmentsPolicy {
    <#
    .SYNOPSIS
    Checks that the Safe Attachments policy that applies first is on, blocks malware and covers every recipient.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.2.1.4.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6010',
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

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.2.1.4'
}

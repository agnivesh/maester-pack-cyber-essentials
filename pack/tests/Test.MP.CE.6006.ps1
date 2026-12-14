function Test-CeCommonAttachmentFilter {
    <#
    .SYNOPSIS
    Checks that the default anti-malware policy turns on the common attachments filter with the CIS file types.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.2.1.2.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6006',
        Title              = 'The default anti-malware policy blocks common executable attachment types',
        Product            = 'defender',
        RelatedProduct     = 'exchange',
        Feature            = 'anti-malware',
        Area               = 'email-protection',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1566.001', 'T1204.002'),
        Control            = 'ncsc-cyber-essentials:A8.1',
        Service            = 'ExchangeOnline',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $failReason = 'Cyber Essentials does not mandate Exchange Online''s common attachment filter if a third-party secure email gateway or endpoint anti-malware blocks malicious attachments (tested in CE+ sub-test 3.1.1).'
    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.2.1.2' -FailedMeansInvestigate $failReason
}

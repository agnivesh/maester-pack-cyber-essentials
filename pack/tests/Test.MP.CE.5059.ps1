function Test-CeSharedMailboxSignIn {
    <#
    .SYNOPSIS
    Checks that nobody can sign in directly to a shared mailbox.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.1.2.2: the account behind every shared mailbox is disabled, so a
    shared mailbox cannot become a shared login.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5059',
        Title              = 'Sign-in to shared mailboxes is blocked',
        Product            = 'microsoft-365',
        RelatedProduct     = 'exchange',
        Feature            = 'teams-and-groups',
        Area               = 'access-control',
        ResourceType       = 'Mailbox',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1078.004'),
        Control            = 'ncsc-cyber-essentials:A7.2',
        Service            = ('ExchangeOnline', 'Graph'),
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.1.2.2'
}

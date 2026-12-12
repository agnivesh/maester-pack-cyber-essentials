function Test-CeGlobalAdministratorCount {
    <#
    .SYNOPSIS
    Checks that the tenant has between two and four Global Administrators.

    .DESCRIPTION
    Runs Maester's built-in test CIS.M365.1.1.3: two to four user accounts hold the Global Administrator role,
    active or eligible, so the most powerful role is limited to the few people who need it. Cyber
    Essentials sets no number; this is good practice that supports least privilege (A7.4).
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5054',
        Title              = 'Between two and four accounts are Global Administrators',
        Product            = 'microsoft-365',
        RelatedProduct     = 'entra',
        Feature            = 'administrative-accounts',
        Area               = 'privileged-access',
        ResourceType       = 'User',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004', 'T1098.003'),
        Control            = 'ncsc-cyber-essentials:A7.4',
        Service            = 'Graph',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return Invoke-CeBuiltInCheck -TestId 'CIS.M365.1.1.3'
}

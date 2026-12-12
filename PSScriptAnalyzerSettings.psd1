@{
    Severity     = @('Error', 'Warning', 'Information')
    ExcludeRules = @(
        # Maester test and helper names follow Maester's own conventions (Test-*, Invoke-Ce*), and tests
        # report through Add-MtTestResultDetail rather than ShouldProcess.
        'PSUseShouldProcessForStateChangingFunctions'
    )
}

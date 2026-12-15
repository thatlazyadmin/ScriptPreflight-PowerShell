@{
    Severity     = @('Error', 'Warning')
    IncludeRules = @('*')
    ExcludeRules = @(
        # The module file list is dot-sourced, so the analyzer cannot see cross-file use of some helpers.
        'PSUseDeclaredVarsMoreThanAssignments'
    )
}

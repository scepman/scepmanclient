<#
.SYNOPSIS
    Wrapper for Connect-AzAccount to make sure we have a valid Azure context

.DESCRIPTION
    Check for existing Azure context and connect to Azure if needed

.PARAMETER DeviceCode
    Use device code authentication to connect to Azure

.PARAMETER Identity
    Use managed identity to connect to Azure

.PARAMETER AppRegistrationSecret
    Use app registration with client secret to connect to Azure

.PARAMETER AppRegistrationCertificate
    Use app registration with certificate to connect to Azure

.PARAMETER IgnoreExistingSession
    Ignore existing Azure context and connect to Azure. An existing context is also replaced when it does not
    match the explicitly requested authentication (e.g. a different ClientId/TenantId, or not a managed identity).

.OUTPUTS
    None

.EXAMPLE
    Connect-SCEPmanAzAccount -DeviceCode
    Connect to Azure using device code

.EXAMPLE
    Connect-SCEPmanAzAccount -IgnoreExistingSession
    Connect to Azure using interactive login and ignore existing session
#>

Function Connect-SCEPmanAzAccount {
    [CmdletBinding(DefaultParameterSetName = 'Interactive')]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSAvoidUsingConvertToSecureStringWithPlainText", "", Justification="No prior conversion to secure string as the client secret is passed in plain text")]
    Param(
        [Parameter(ParameterSetName='DeviceCode')]
        [Switch]$DeviceCode,

        [Parameter(ParameterSetName='Identity')]
        [Switch]$Identity,

        [Parameter(Mandatory, ParameterSetName='AppRegistrationSecret')]
        [Parameter(Mandatory, ParameterSetName='AppRegistrationCertificate')]
        [String]$ClientId,
        [Parameter(Mandatory, ParameterSetName='AppRegistrationSecret')]
        [Parameter(Mandatory, ParameterSetName='AppRegistrationCertificate')]
        [String]$TenantId,
        [Parameter(ParameterSetName='AppRegistrationCertificate')]
        [String]$CertificateThumbprint,
        [Parameter(ParameterSetName='AppRegistrationSecret')]
        [String]$ClientSecret,

        [Switch]$IgnoreExistingSession
    )
    # Disable warning messages
    $WarningPreferenceBackup = $WarningPreference
    $WarningPreference = 'SilentlyContinue'

    $Context = Get-AzContext

    If($Context) {
        # An existing session is only reused if it matches the explicitly requested identity
        $ContextMatches = switch ($PSCmdlet.ParameterSetName) {
            { $_ -in 'AppRegistrationSecret', 'AppRegistrationCertificate' } {
                $Context.Account.Id -eq $ClientId -and $Context.Tenant.Id -eq $TenantId
            }
            'Identity'   { $Context.Account.Type -eq 'ManagedService' }
            'DeviceCode' { $Context.Account.Type -eq 'User' }
            default      { $true }
        }

        If($IgnoreExistingSession) {
            Write-Verbose "$($MyInvocation.MyCommand): Found existing Azure context. Ignoring existing session"
            Disconnect-AzAccount -Scope Process | Out-Null
        } ElseIf (-not $ContextMatches) {
            Write-Verbose "$($MyInvocation.MyCommand): Existing Azure context ($($Context.Account.Id)) does not match the requested authentication ($($PSCmdlet.ParameterSetName)). Reconnecting"
            Disconnect-AzAccount -Scope Process | Out-Null
        } Else {
            Write-Verbose "$($MyInvocation.MyCommand): Found existing Azure context. Using existing session"
            $WarningPreference = $WarningPreferenceBackup
            Return
        }
    }

    If($PSCmdlet.ParameterSetName -eq 'DeviceCode') {
        Write-Verbose "$($MyInvocation.MyCommand): Connecting to Azure using device code"
        Connect-AzAccount -DeviceCode -WarningAction SilentlyContinue | Out-Null

    } ElseIf($PSCmdlet.ParameterSetName -eq 'Identity') {
        Write-Verbose "$($MyInvocation.MyCommand): Connecting to Azure using managed identity"
        Connect-AzAccount -Identity -WarningAction SilentlyContinue | Out-Null

    } ElseIf($PSCmdlet.ParameterSetName -eq 'AppRegistrationSecret') {
        Write-Verbose "$($MyInvocation.MyCommand): Connecting to Azure using app registration and client secret"
        Connect-AzAccount -ServicePrincipal -Tenant $TenantId -Credential (New-Object PSCredential $ClientId, (ConvertTo-SecureString $ClientSecret -AsPlainText -Force)) -WarningAction SilentlyContinue | Out-Null

    } ElseIf ($PSCmdlet.ParameterSetName -eq 'AppRegistrationCertificate') {
        Write-Verbose "$($MyInvocation.MyCommand): Connecting to Azure using app registration and certificate"
        $Certificate = Get-Item -Path Cert:\CurrentUser\My\$CertificateThumbprint
        Connect-AzAccount -ServicePrincipal -Tenant $TenantId -Credential (New-Object PSCredential $ClientId, $Certificate) -WarningAction SilentlyContinue | Out-Null

    } ElseIf ($PSCmdlet.ParameterSetName -eq 'Interactive') {
        Write-Verbose "$($MyInvocation.MyCommand): Connecting to Azure using interactive login"
        Connect-AzAccount -WarningAction SilentlyContinue | Out-Null

    } else {
        throw "$($MyInvocation.MyCommand): Invalid parameter set"
    }

    # Reset warning preference
    $WarningPreference = $WarningPreferenceBackup
}
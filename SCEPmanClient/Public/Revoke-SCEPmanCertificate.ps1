<#
.SYNOPSIS
    Revoke a certificate issued by SCEPman.

.DESCRIPTION
    This function revokes a certificate issued by SCEPman by calling the SCEPman revocation API.

.PARAMETER Url
    The URL of the SCEPman App Service.

.PARAMETER SerialNumber
    One or more serial numbers of the certificates to revoke.

.PARAMETER RevocationReason
    The reason for revoking the certificate.

.PARAMETER Revoker
    The identity of the person or entity revoking the certificate (e.g. admin@contoso.com).

.PARAMETER ResourceUrl
    The resource URL of the SCEPman service. If not provided, the function will try to find the Enterprise Application for the URL.

.PARAMETER IgnoreExistingSession
    Ignore existing Azure session.

.PARAMETER DeviceCode
    Use device code authentication.

.PARAMETER Identity
    Use the managed identity for authentication.

.PARAMETER ClientId
    The client ID for service principal authentication.

.PARAMETER TenantId
    The tenant ID for service principal authentication.

.PARAMETER ClientSecret
    The client secret for service principal authentication.

.PARAMETER AccessToken
    An access token for authentication. If not provided, the function will authenticate using Azure PowerShell

.EXAMPLE
    Revoke-SCEPmanCertificate -Url "https://scepman.contoso.com" -SerialNumber "1A2B3C4D" -RevocationReason KeyCompromise -Revoker "admin@contoso.com"

.EXAMPLE
    Revoke-SCEPmanCertificate -Url "https://scepman.contoso.com" -SerialNumber "1A2B3C4D","5E6F7A8B" -RevocationReason Superseded
#>

Function Revoke-SCEPmanCertificate {
    [CmdletBinding(DefaultParameterSetName='AzAuth')]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSAvoidUsingUsernameAndPasswordParams", "", Justification="Service principal authentication requires username and password.")]
    Param(
        [Parameter(Mandatory, Position=0)]
        [Alias('AppServiceUrl')]
        [String]$Url,

        [Parameter(Mandatory, Position=1, ValueFromPipeline)]
        [String[]]$SerialNumber,

        [Parameter(Mandatory)]
        [RevocationReason]$RevocationReason,

        [String]$Revoker,

        [Parameter(ParameterSetName='AzAuth')]
        [String]$ResourceUrl,

        [Parameter(ParameterSetName='AzAuth')]
        [Switch]$IgnoreExistingSession,
        [Parameter(ParameterSetName='AzAuth')]
        [Switch]$DeviceCode,
        [Parameter(ParameterSetName='AzAuth')]
        [Switch]$Identity,
        [Parameter(ParameterSetName='AzAuth')]
        [String]$ClientId,
        [Parameter(ParameterSetName='AzAuth')]
        [String]$TenantId,
        [Parameter(ParameterSetName='AzAuth')]
        [String]$ClientSecret,

        [Parameter(ParameterSetName='DirectTokenAuth')]
        [String]$AccessToken
    )

    Begin {
        $ErrorActionPreference = 'Stop'

        If($PSCmdlet.ParameterSetName -eq 'DirectTokenAuth') {
            Write-Verbose "$($MyInvocation.MyCommand): Using direct token authentication"

            If (-not $AccessToken) {
                throw "$($MyInvocation.MyCommand): AccessToken is required for direct token authentication"
            }
        } Else {
            Set-AzConfig -Scope Process -LoginExperienceV2 Off -DisplaySurveyMessage $false | Out-Null

            $Connect_Params = @{}

            If ($PSBoundParameters.ContainsKey('IgnoreExistingSession')) { $Connect_Params['IgnoreExistingSession'] = $true }
            If ($PSBoundParameters.ContainsKey('DeviceCode')) { $Connect_Params['DeviceCode'] = $true }
            If ($PSBoundParameters.ContainsKey('Identity')) { $Connect_Params['Identity'] = $true }
            If ($PSBoundParameters.ContainsKey('ClientId')) { $Connect_Params['ClientId'] = $ClientId }
            If ($PSBoundParameters.ContainsKey('TenantId')) { $Connect_Params['TenantId'] = $TenantId }
            If ($PSBoundParameters.ContainsKey('ClientSecret')) { $Connect_Params['ClientSecret'] = $ClientSecret }

            Connect-SCEPmanAzAccount @Connect_Params

            If (-not $PSBoundParameters.ContainsKey('ResourceUrl')) {
                Write-Verbose "$($MyInvocation.MyCommand): No resource URL provided. Trying to find Enterprise Application for URL: $Url"
                $ResourceUrl = Get-SCEPmanResourceUrl -AppServiceUrl $Url
            }

            $AccessToken = Get-SCEPmanAccessToken -ResourceUrl $ResourceUrl
        }

        $Headers = @{
            'Authorization' = "Bearer $AccessToken"
            'Content-Type'  = 'application/json'
        }

    }

    Process {
        foreach ($Serial in $SerialNumber) {
            $RequestUrl = Join-UrlPath -Url $Url -Endpoint "/api/manage/revoke/$Serial"

            $Body = @{
                revocationReason = [int]$RevocationReason
                revoker          = $Revoker
            } | ConvertTo-Json

            Write-Verbose "$($MyInvocation.MyCommand): Sending revocation request to $RequestUrl"

            try {
                $null = Invoke-RestMethod -Uri $RequestUrl -Method Patch -Headers $Headers -Body $Body
                Write-Output "$($MyInvocation.MyCommand): Certificate $Serial revoked successfully."
            } catch {
                $ApiError = Get-SCEPmanApiError -ErrorRecord $_
                $Prefix = "$($MyInvocation.MyCommand): Failed to revoke certificate $Serial."

                Write-Verbose "$($MyInvocation.MyCommand): Revocation failed. Status code: $($ApiError.StatusCode). ApiErrorCode: $($ApiError.ApiErrorCode). ApiErrorMessage: $($ApiError.ApiErrorMessage)"

                If ($ApiError.ApiErrorCode -eq 4711) {
                    throw "$Prefix SCEPman Enterprise is required for the manage revocation API."
                }

                switch ($ApiError.StatusCode) {
                    400 { throw "$Prefix Bad request. $($ApiError.Detail)" }
                    401 { throw "$Prefix Unauthorized. Authentication failed. $($ApiError.Detail)" }
                    403 { throw "$Prefix Forbidden. Access denied or license revoked. Verify the authenticated identity has the required SCEPman API permissions. $($ApiError.Detail)" }
                    404 { throw "$Prefix Not found. Verify the serial number and that the URL points to the issuing SCEPman instance. $($ApiError.Detail)" }
                    default { throw "$Prefix $($ApiError.Detail)" }
                }
            }
        }
    }
}

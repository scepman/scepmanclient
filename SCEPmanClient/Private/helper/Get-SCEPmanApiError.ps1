<#
.SYNOPSIS
    Extracts details from an error raised by Invoke-RestMethod against the SCEPman manage API.

.DESCRIPTION
    Returns the HTTP status code, the SCEPman API error code/message (parsed from the JSON error body) and a
    human readable detail string that is never empty.

.PARAMETER ErrorRecord
    The error record caught from Invoke-RestMethod.

.EXAMPLE
    try { Invoke-RestMethod ... } catch { $ApiError = Get-SCEPmanApiError -ErrorRecord $_ }
#>

Function Get-SCEPmanApiError {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    $StatusCode = $null
    If ($ErrorRecord.Exception.PSObject.Properties['Response'] -and $ErrorRecord.Exception.Response) {
        $StatusCode = [int]$ErrorRecord.Exception.Response.StatusCode
    }

    $RawErrorBody = If ($ErrorRecord.ErrorDetails) { $ErrorRecord.ErrorDetails.Message } Else { $null }

    $ApiErrorCode = $null
    $ApiErrorMessage = $null

    If (-not [string]::IsNullOrWhiteSpace($RawErrorBody)) {
        try {
            $ParsedError = $RawErrorBody | ConvertFrom-Json -ErrorAction Stop
            $ApiErrorCode = $ParsedError.ErrorCode
            $ApiErrorMessage = $ParsedError.ErrorMessage
        } catch {
            $ApiErrorMessage = $RawErrorBody.Trim()
        }
    }

    $Detail = If (-not [string]::IsNullOrWhiteSpace($ApiErrorMessage)) {
        $ApiErrorMessage
    } Else {
        $ErrorRecord.Exception.Message
    }

    If ($StatusCode) {
        $Detail = "HTTP $StatusCode - $Detail"
    }

    [PSCustomObject]@{
        StatusCode      = $StatusCode
        ApiErrorCode    = $ApiErrorCode
        ApiErrorMessage = $ApiErrorMessage
        Detail          = $Detail
    }
}

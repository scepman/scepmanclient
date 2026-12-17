<#
.SYNOPSIS
    Builds a readable error message for a failed SCEP HTTP request.

.DESCRIPTION
    Unwraps the "Exception calling UploadData" wrapper added by PowerShell, extracts the HTTP status code and
    response body from the underlying WebException and adds a hint about the most likely cause.

.PARAMETER ErrorRecord
    The error record caught from WebClient.UploadData.

.PARAMETER Operation
    A short description of the failed operation, e.g. 'SCEP enrollment'.

.PARAMETER Uri
    The URI the request was sent to.

.PARAMETER AuthFailureHint
    The hint appended for HTTP 400/401/403 responses.

.EXAMPLE
    try { $WebClient.UploadData($Uri, $Data) } catch { throw (Get-SCEPRequestErrorMessage -ErrorRecord $_ -Operation 'SCEP enrollment' -Uri $Uri) }
#>

Function Get-SCEPRequestErrorMessage {
    [CmdletBinding()]
    [OutputType([String])]
    Param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord,
        [Parameter(Mandatory)]
        [String]$Operation,
        [Parameter(Mandatory)]
        [String]$Uri,
        [String]$AuthFailureHint = 'Verify the challenge password and that the SCEP endpoint is enabled in SCEPman.'
    )

    $Exception = $ErrorRecord.Exception
    While ($Exception -is [System.Management.Automation.MethodInvocationException] -and $Exception.InnerException) {
        $Exception = $Exception.InnerException
    }

    $StatusCode = $null
    $Body = $null

    If ($Exception -is [System.Net.WebException] -and $Exception.Response) {
        $StatusCode = [int]$Exception.Response.StatusCode
        try {
            $Reader = [System.IO.StreamReader]::new($Exception.Response.GetResponseStream())
            $Body = $Reader.ReadToEnd().Trim()
            $Reader.Dispose()
        } catch {
            $Body = $null
        }
    }

    $Detail = If (-not [string]::IsNullOrWhiteSpace($Body)) {
        If ($Body.Length -gt 500) { $Body.Substring(0, 500) + '...' } Else { $Body }
    } Else {
        $Exception.Message
    }

    If ($StatusCode) {
        $Detail = "HTTP $StatusCode - $Detail"
    }

    $Hint = switch ($StatusCode) {
        { $_ -in 400, 401, 403 } { $AuthFailureHint }
        404 { 'Verify the URL and the SCEP endpoint path.' }
        default { 'Please check the SCEP endpoint configuration.' }
    }

    Return "$Operation failed on Uri $Uri. $Detail. $Hint"
}

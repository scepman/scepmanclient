<#
.SYNOPSIS
    Creates a new Certificate Signing Request (CSR) from a certificate.

.DESCRIPTION
    This function creates a new Certificate Signing Request (CSR) from a certificate. The CSR will have the same subject, Subject Alternative Name and extended key usage as the certificate.

.PARAMETER Certificate
    The certificate to create the CSR from.

.PARAMETER PrivateKey
    The private key to use for the CSR.

.OUTPUTS
    System.Security.Cryptography.Pkcs.Pkcs10CertificationRequest
#>

Function New-CSRFromCertificate {
    [CmdletBinding()]

    Param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(Mandatory)]
        $PrivateKey,
        [Switch]$Raw
    )

    $Subject = $Certificate.Subject

    $EKUExtension = $Certificate.Extensions | Where-Object {$_.Oid.value -eq '2.5.29.37'}

    $Oid = $EKUExtension.EnhancedKeyUsages.Value

    $Parameters = @{
        Subject = $Subject
        PrivateKey = $PrivateKey
        ExtendedKeyUsageOID = $Oid
    }

    # RFC 7030 section 4.2.2: a re-enrollment request must carry the same Subject and Subject Alternative Name as the current certificate.
    # Copy the extension unchanged rather than parsing and rebuilding each name type.
    $SANExtension = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq $constant_SubjectAlternativeNameOid }
    If ($SANExtension) {
        Write-Verbose "$($MyInvocation.MyCommand): Copying Subject Alternative Name extension from certificate"
        $Parameters['Extension'] = $SANExtension
    }

    If($Raw) { $Parameters['Raw'] = $true }

    Return New-CSR @Parameters
}
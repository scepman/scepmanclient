<#
.SYNOPSIS
    Tests whether the private key of a certificate exists only in memory.

.DESCRIPTION
    Returns $true if the certificate's private key is an ephemeral CNG key, i.e. it was created in memory
    (for example the certificate returned by New-SCEPmanCertificate, or one loaded from PEM) and not imported from a
    PFX or the certificate store. Windows SChannel cannot use such keys for TLS client authentication.

.PARAMETER Certificate
    The certificate to test.

.OUTPUTS
    System.Boolean
#>

Function Test-EphemeralPrivateKey {
    [CmdletBinding()]
    [OutputType([Bool])]
    Param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    If (-not $Certificate.HasPrivateKey) {
        Return $false
    }

    $PrivateKey = Get-CertificatePrivateKey -Certificate $Certificate
    Try {
        Return (
            ($PrivateKey -is [System.Security.Cryptography.RSACng] -or $PrivateKey -is [System.Security.Cryptography.ECDsaCng]) -and
            $PrivateKey.Key.IsEphemeral
        )
    } Finally {
        $PrivateKey.Dispose()
    }
}

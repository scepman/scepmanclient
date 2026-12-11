<#
.SYNOPSIS
    Returns the private key of a certificate as an RSA or ECDsa object.

.DESCRIPTION
    X509Certificate2.PrivateKey only supports RSA and DSA keys and returns null (or throws on newer .NET versions) for ECDSA keys.
    This function uses the algorithm-specific accessors, which work on both .NET Framework and .NET.

.PARAMETER Certificate
    The certificate to get the private key from.

.OUTPUTS
    System.Security.Cryptography.RSA or System.Security.Cryptography.ECDsa
#>

Function Get-CertificatePrivateKey {
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    If (-not $Certificate.HasPrivateKey) {
        throw "$($MyInvocation.MyCommand): Certificate $($Certificate.Thumbprint) does not have a private key"
    }

    $PrivateKey = switch ($Certificate.PublicKey.Oid.Value) {
        $constant_RsaOid   { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate) }
        $constant_ECDsaOid { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate) }
        default            { throw "$($MyInvocation.MyCommand): Unsupported key algorithm: $($Certificate.PublicKey.Oid.Value) ($($Certificate.PublicKey.Oid.FriendlyName))" }
    }

    If (-not $PrivateKey) {
        throw "$($MyInvocation.MyCommand): Could not access the private key of certificate $($Certificate.Thumbprint)"
    }

    Return $PrivateKey
}

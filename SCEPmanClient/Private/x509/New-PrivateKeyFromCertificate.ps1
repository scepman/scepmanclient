<#
.SYNOPSIS
    Creates a new private key based on the public key of a certificate.

.DESCRIPTION
    This function creates a new private key based on the public key of a certificate. The function supports RSA and ECDSA keys.
    The new key uses the same algorithm and key size (RSA) or curve (ECDSA) as the certificate's public key.

.PARAMETER Certificate
    The certificate to create the private key from.

.OUTPUTS
    System.Security.Cryptography.RSA or System.Security.Cryptography.ECDsa
#>

Function New-PrivateKeyFromCertificate {
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    # PublicKey.Key is a legacy accessor that is null for ECDSA keys. The extension methods work on .NET Framework and .NET.
    If ($Certificate.PublicKey.Oid.Value -eq $constant_RsaOid) {
        $PublicKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
        $PrivateKey = New-PrivateKey -Algorithm RSA -KeySize (Get-AsymmetricKeySize -Key $PublicKey)

    } ElseIf ($Certificate.PublicKey.Oid.Value -eq $constant_ECDsaOid) {
        $PublicKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
        $PrivateKey = New-PrivateKey -Algorithm ECDSA -ECCurve $PublicKey.ExportParameters($false).Curve

    } Else {
        throw "$($MyInvocation.MyCommand): Unsupported key algorithm: $($Certificate.PublicKey.Oid.Value) ($($Certificate.PublicKey.Oid.FriendlyName))"
    }

    $PublicKey.Dispose()

    Return $PrivateKey
}

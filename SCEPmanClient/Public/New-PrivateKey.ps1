<#
.SYNOPSIS
    Creates a new private key.

.DESCRIPTION
    Creates a new private key using the specified algorithm and key size.

.PARAMETER Algorithm
    The algorithm to use for the private key. Supported values are 'RSA' and 'ECDSA'.

.PARAMETER KeySize
    The size of the key to create. For RSA, supported key sizes are 1024, 2048, 3072, and 4096. For ECDSA, supported key sizes are 256, 384, and 521, which select the curves NIST P-256, P-384 and P-521. The default is 2048 for RSA and 384 (P-384) for ECDSA.
    P-384 is recommended for ECDSA. P-521 is not recommended for certificates that will be renewed over EST (mTLS), as TLS client authentication with P-521 keys fails on some platforms (e.g. Windows Schannel).

.PARAMETER ECCurve
    The curve to use for the ECDSA key as a [System.Security.Cryptography.ECCurve]. Takes precedence over KeySize.

.EXAMPLE
    New-PrivateKey -Algorithm RSA -KeySize 2048
    Creates a new RSA private key with a key size of 2048 bits.

.EXAMPLE
    New-PrivateKey -Algorithm ECDSA -KeySize 384
    Creates a new ECDSA private key on the NIST P-384 curve.
#>

Function New-PrivateKey {
    [CmdletBinding()]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "", Justification="Only creates an ephemeral, in-memory key; no system state is changed.")]
    Param(
        [Parameter()]
        [ValidateSet('RSA', 'ECDSA')]
        [String]$Algorithm = 'RSA',

        [Parameter()]
        [Int]$KeySize,

        $ECCurve
    )

    If ($PSBoundParameters.ContainsKey('KeySize')) {
        If ($Algorithm -eq 'RSA' -and (-not (@(1024, 2048, 3072, 4096) -contains $KeySize))) {
            throw "$($MyInvocation.MyCommand): Invalid key size for RSA. Supported key sizes are 1024, 2048, 3072, 4096"

        } ElseIf ($Algorithm -eq 'ECDSA' -and (-not (@(256, 384, 521) -contains $KeySize))) {
            throw "$($MyInvocation.MyCommand): Invalid key size for ECDSA. Supported key sizes are 256, 384, 521"
        }
    }

    if ($Algorithm -eq 'RSA') {
        If($KeySize) {
            Write-Verbose "$($MyInvocation.MyCommand): Setting key size to $KeySize"
        } Else {
            $KeySize = 2048
        }

        Write-Verbose "$($MyInvocation.MyCommand): Creating RSA key"
        $PrivateKey = [System.Security.Cryptography.RSA]::Create($KeySize)
    } elseif ($Algorithm -eq 'ECDSA') {
        If($ECCurve) {
            Write-Verbose "$($MyInvocation.MyCommand): Creating ECDSA key with given curve"
        } Else {
            # ECDsa.Create() without a curve yields P-521 on Windows. P-521 client certificates cannot be used
            # for TLS client authentication on all platforms (e.g. EST simplereenroll), so default to P-384.
            $ECCurve = switch ($KeySize) {
                256     { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256 }
                521     { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP521 }
                default { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP384 }
            }
            Write-Verbose "$($MyInvocation.MyCommand): Creating ECDSA key on curve $($ECCurve.Oid.FriendlyName)"
        }

        $PrivateKey = [System.Security.Cryptography.ECDsa]::Create($ECCurve)
    }

    Return $PrivateKey
}
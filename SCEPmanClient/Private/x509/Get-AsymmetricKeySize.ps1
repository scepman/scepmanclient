<#
.SYNOPSIS
    Returns the key size of an RSA or ECDsa key.

.DESCRIPTION
    On Linux, keys obtained from a certificate are RSAOpenSsl/ECDsaOpenSsl objects that override only the setter of KeySize.
    PowerShell then treats KeySize as write-only and reading $Key.KeySize throws. Reading through the base class getter works on all platforms.

.PARAMETER Key
    The RSA or ECDsa key.

.OUTPUTS
    System.Int32
#>

Function Get-AsymmetricKeySize {
    [CmdletBinding()]
    [OutputType([Int])]
    Param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.AsymmetricAlgorithm]$Key
    )

    Return [System.Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize').GetValue($Key)
}

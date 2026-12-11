<#
.SYNOPSIS
    Create a new certificate signing request (CSR) using the specified parameters.

.DESCRIPTION
    Create a new certificate signing request (CSR) using the specified parameters.

.PARAMETER Subject
    The subject name of the certificate request.

.PARAMETER ExtendedKeyUsage
    The extended key usage of the certificate request.

.PARAMETER ExtendedKeyUsageOid
    The extended key usage OID of the certificate request.

.PARAMETER KeyUsage
    The key usage of the certificate request.

.PARAMETER KeyUsageOid
    The key usage OID of the certificate request.

.PARAMETER PrivateKey
    The private key to use for the certificate request.

.PARAMETER HashingAlgorithm
    The hashing algorithm to use for the certificate request. Defaults to SHA256 for RSA keys. For ECDSA keys the default matches the curve: SHA256 for P-256, SHA384 for P-384 and SHA512 for P-521.

.PARAMETER IPAddress
    The IP addresses to add to the Subject Alternative Name extension.

.PARAMETER DNSName
    The DNS names to add to the Subject Alternative Name extension.

.PARAMETER Email
    The email addresses to add to the Subject Alternative Name extension.

.PARAMETER URI
    The URIs to add to the Subject Alternative Name extension.

.PARAMETER UPN
    The User Principal Names to add to the Subject Alternative Name extension.

.PARAMETER Extension
    Additional certificate extensions to add to the request unchanged, e.g. the Subject Alternative Name extension of a certificate that is being renewed.
    Do not combine an extension with parameters that create the same extension (e.g. a Subject Alternative Name extension together with -DNSName).

.PARAMETER ValidityPeriod
    The validity period of the certificate request.

.PARAMETER ValidityPeriodUnits
    The units for the validity period of the certificate request.

.PARAMETER Raw
    Return the raw certificate request object instead of the base64 encoded string.

.EXAMPLE
    New-CSR -Subject 'CN=Test' -PrivateKey $PrivateKey
    Create a new certificate signing request for the subject 'CN=Test' using the specified private key.

.EXAMPLE
    New-CSR -Subject 'CN=Test' -PrivateKey $PrivateKey -ExtendedKeyUsage 'ClientAuth', 'ServerAuth' -KeyUsage 'DigitalSignature', 'KeyEncipherment' -IPAddress '10.11.0.11'
    Create a new certificate signing request for the subject 'CN=Test' using the specified private key with the specified extended key usage, key usage and IP address.
#>

Function New-CSR {
    Param(
        [Parameter(Mandatory)]
        [String]$Subject,

        [ValidateSet(
            'ClientAuth',
            'ServerAuth',
            'CodeSigning',
            'EmailProtection',
            'TimeStamping',
            'OCSPSigning',
            'SmartCardLogon',
            'EncryptFileSystem',
            'IPSecIKE',
            'PSecIKEIntermediate',
            'KDCAuth',
            'IpSecurityUser'
        )]
        [String[]]$ExtendedKeyUsage,
        [String[]]$ExtendedKeyUsageOid,

        [KeyUsage[]]$KeyUsage,

        [Parameter(Mandatory)]
        $PrivateKey,

        [ValidateSet(
            'SHA256',
            'SHA384',
            'SHA512'
        )]
        [String]$HashingAlgorithm = 'SHA256',

        [String[]]$IPAddress,
        [String[]]$DNSName,
        [String[]]$Email,
        [String[]]$URI,
        [String[]]$UPN,

        [System.Security.Cryptography.X509Certificates.X509Extension[]]$Extension,

        [ValidityPeriod]$ValidityPeriod = [ValidityPeriod]::Days,
        [Int]$ValidityPeriodUnits,

        [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSAvoidUsingPlainTextForPassword", "", Justification="Meant to be passed as plain text for ease of use; callers are expected to handle it securely.")]
        [String]$ChallengePassword,

        [Switch]$Raw
    )

    Write-Verbose "$($MyInvocation.MyCommand): Creating certificate request for $Subject"

    # For ECDSA, match the hash strength to the curve unless a hash was explicitly requested (RFC 5480 section 4)
    If (-not $PSBoundParameters.ContainsKey('HashingAlgorithm') -and $PrivateKey.SignatureAlgorithm -eq 'ECDSA') {
        $ECKeySize = Get-AsymmetricKeySize -Key $PrivateKey
        $HashingAlgorithm = switch ($ECKeySize) {
            { $_ -gt 384 } { 'SHA512'; break }
            { $_ -gt 256 } { 'SHA384'; break }
            default        { 'SHA256' }
        }
        Write-Verbose "$($MyInvocation.MyCommand): Using $HashingAlgorithm for $ECKeySize-bit ECDSA key"
    }

    If ($PrivateKey.SignatureAlgorithm -in ('RSA', 'http://www.w3.org/2000/09/xmldsig#rsa-sha1')) {
        $UsedAlgorithm = 'RSA'
        $Request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $PrivateKey, [System.Security.Cryptography.HashAlgorithmName]::$HashingAlgorithm, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } ElseIf ($PrivateKey.SignatureAlgorithm -eq 'ECDSA') {
        $UsedAlgorithm = 'ECDSA'
        $Request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $PrivateKey, [System.Security.Cryptography.HashAlgorithmName]::$HashingAlgorithm)
    } Else {
        throw "$($MyInvocation.MyCommand): Unsupported signature algorithm $($PrivateKey.SignatureAlgorithm)"
    }

    If ($KeyUsage) {
        $KeyUsages = $KeyUsage | ForEach-Object {
            $KeyUsageName = $_.ToString()
            # Verify that only compatible key usages are considered
            $KeyUsageDefinition = $constant_KUDefinition[$KeyUsageName]
            If($KeyUsageDefinition.KeyTypes -notcontains $UsedAlgorithm) {
                Write-Verbose "$($MyInvocation.MyCommand): Key usage $_ is not supported for algorithm $UsedAlgorithm"
            } Else {
                Write-Output $KeyUsageName
            }
        }

        Write-Verbose "Adding Key Usage: $KeyUsages"

        $KeyUsageExtension = [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags] $KeyUsages,
            $true # Critical
        )

        $Request.CertificateExtensions.Add($KeyUsageExtension)
    }

    If ($ExtendedKeyUsage -or $ExtendedKeyUsageOid) {
        $OidCollection = New-Object System.Security.Cryptography.OidCollection

        If ($ExtendedKeyUsage) {
            $ExtendedKeyUsage | ForEach-Object {
                Write-Verbose "$($MyInvocation.MyCommand): Adding Extended Key Usage $_"
                $Oid = New-Object System.Security.Cryptography.Oid $constant_EKUDefinition[$_]

                $OidCollection.Add($Oid) | Out-Null
            }
        }

        If ($ExtendedKeyUsageOid) {
            $ExtendedKeyUsageOid | ForEach-Object {
                Write-Verbose "$($MyInvocation.MyCommand): Adding Extended Key Usage OID $_"
                $Oid = New-Object System.Security.Cryptography.Oid $_

                $OidCollection.Add($Oid) | Out-Null
            }
        }

        $EKUExtension = New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension $OidCollection, $true
        $Request.CertificateExtensions.Add($EKUExtension)
    }

    If ($IPAddress -or $DNSName -or $Email -or $URI -or $UPN) {
        $SANBuilder = New-Object System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder

        If($IPAddress) {
            $IPAddress | ForEach-Object {
                Write-Verbose "$($MyInvocation.MyCommand): Adding IP address $_ to Subject Alternative Name extension"
                $SANBuilder.AddIpAddress($_)
            }
        }

        If($DNSName) {
            $DNSName | ForEach-Object {
                Write-Verbose "$($MyInvocation.MyCommand): Adding DNS name $_ to Subject Alternative Name extension"
                $SANBuilder.AddDnsName($_)
            }
        }

        If($Email) {
            $Email | ForEach-Object {
                Write-Verbose "$($MyInvocation.MyCommand): Adding email address $_ to Subject Alternative Name extension"
                $SANBuilder.AddEmailAddress($_)
            }
        }

        If($URI) {
            $URI | ForEach-Object {
                Write-Verbose "$($MyInvocation.MyCommand): Adding URI $_ to Subject Alternative Name extension"
                $SANBuilder.AddUri($_)
            }
        }

        If($UPN) {
            $UPN | ForEach-Object {
                Write-Verbose "$($MyInvocation.MyCommand): Adding User Principal Name $_ to Subject Alternative Name extension"
                $SANBuilder.AddUserPrincipalName($_)
            }
        }

        $SANExtension = $SANBuilder.Build()
        $Request.CertificateExtensions.Add($SANExtension)

    }

    If ($Extension) {
        $Extension | ForEach-Object {
            Write-Verbose "$($MyInvocation.MyCommand): Adding extension $($_.Oid.Value) ($($_.Oid.FriendlyName))"
            $Request.CertificateExtensions.Add($_)
        }
    }

    If (($PSVersionTable.PSEdition -ne 'Core') -and $ValidityPeriodUnits) {
        Write-Error "$($MyInvocation.MyCommand): The certificate validity cannot be defined in Windows PowerShell"
        Return
    }

    If($ValidityPeriodUnits) {
        # Make sure we have the correct case for the ValidityPeriod
        $ValidityPeriod = (Get-Culture).TextInfo.ToTitleCase($ValidityPeriod.ToString())

        $ValidityPeriodObject = New-AsnEncodedEnrollmentKeyValuePair -Name "ValidityPeriod" -Value $ValidityPeriod
        $ValidityPeriodUnitsObject = New-AsnEncodedEnrollmentKeyValuePair -Name "ValidityPeriodUnits" -Value $ValidityPeriodUnits

        $Request.OtherRequestAttributes.Add($ValidityPeriodObject)
        $Request.OtherRequestAttributes.Add($ValidityPeriodUnitsObject)
    }

    If ($ChallengePassword) {
        # CertificateRequest.OtherRequestAttributes is always null under Windows PowerShell's .NET Framework CertificateRequest implementation and cannot be populated
        If ($PSVersionTable.PSEdition -ne 'Core') {
            Throw "$($MyInvocation.MyCommand): ChallengePassword requires PowerShell 7+ (Core edition) and is not supported in Windows PowerShell"
        }

        # UTF8String tag (0x0C); DER length octets computed manually since System.Formats.Asn1 is unavailable in Windows PowerShell
        $ChallengePasswordBody = [System.Text.Encoding]::UTF8.GetBytes($ChallengePassword)
        $ChallengePasswordHeader = [Byte[]]@([Byte]0x0C) + (Get-DerLengthBytes -Length $ChallengePasswordBody.Length)
        $ChallengePasswordData = $ChallengePasswordHeader + $ChallengePasswordBody
        $ChallengePasswordAttribute = [System.Security.Cryptography.AsnEncodedData]::new($constant_ChallengePasswordOid, $ChallengePasswordData)
        $Request.OtherRequestAttributes.Add($ChallengePasswordAttribute)
    }

    If($Raw) {
        Return $Request
    } Else {
        Return [System.Convert]::ToBase64String($Request.CreateSigningRequest())
    }
}
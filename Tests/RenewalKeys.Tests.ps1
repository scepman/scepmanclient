BeforeAll {
    $ModuleRoot = "$PSScriptRoot\..\SCEPmanClient\"

    Import-Module "$ModuleRoot\SCEPmanClient.psm1" -Force

    Function Get-TestCertificate {
        Param([String]$Algorithm, [Int]$KeySize)

        If ($Algorithm -eq 'RSA') {
            $Key = [System.Security.Cryptography.RSA]::Create($KeySize)
            $Request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Renewal Test', $Key, 'SHA256', [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } Else {
            $Curve = @{
                256 = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
                384 = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP384
            }[$KeySize]
            $Key = [System.Security.Cryptography.ECDsa]::Create($Curve)
            $Request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Renewal Test', $Key, 'SHA256')
        }

        $SanBuilder = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $SanBuilder.AddDnsName('renewal.contoso.com')
        $SanBuilder.AddUserPrincipalName('renewal@contoso.com')
        $Request.CertificateExtensions.Add($SanBuilder.Build())
        $EkuOids = [System.Security.Cryptography.OidCollection]::new()
        $null = $EkuOids.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
        $Request.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($EkuOids, $false))
        # Allows the mocked EST server to sign the renewal request with this certificate
        $Request.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $false))

        [pscustomobject]@{
            Key         = $Key
            Certificate = $Request.CreateSelfSigned([DateTimeOffset]::UtcNow, [DateTimeOffset]::UtcNow.AddDays(1))
        }
    }
}

Describe "Renewal key handling" -ForEach @(
    @{ Algorithm = 'RSA';   KeySize = 2048 }
    @{ Algorithm = 'ECDSA'; KeySize = 256 }
    @{ Algorithm = 'ECDSA'; KeySize = 384 }
) {
    BeforeAll {
        $script:Test = Get-TestCertificate -Algorithm $Algorithm -KeySize $KeySize
    }

    It "Get-CertificatePrivateKey returns the <Algorithm> <KeySize> key" {
        $Key = InModuleScope SCEPmanClient -Parameters @{ Cert = $script:Test.Certificate } { Get-CertificatePrivateKey -Certificate $Cert }

        $Key | Should -Not -BeNullOrEmpty
        [System.Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize').GetValue($Key) | Should -Be $KeySize
        $Key.SignatureAlgorithm | Should -Be $(If ($Algorithm -eq 'RSA') { 'RSA' } Else { 'ECDSA' })
    }

    It "New-PrivateKeyFromCertificate creates a new <Algorithm> <KeySize> key" {
        $Key = InModuleScope SCEPmanClient -Parameters @{ Cert = $script:Test.Certificate } { New-PrivateKeyFromCertificate -Certificate $Cert }

        [System.Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize').GetValue($Key) | Should -Be $KeySize
        If ($Algorithm -eq 'ECDSA') {
            $Key.ExportParameters($false).Curve.Oid.Value | Should -Be $script:Test.Key.ExportParameters($false).Curve.Oid.Value
            $Key.ExportParameters($false).Q.X | Should -Not -Be $script:Test.Key.ExportParameters($false).Q.X
        }
    }

    It "New-CSRFromCertificate keeps subject, SAN and EKU for <Algorithm> <KeySize>" {
        $Request = InModuleScope SCEPmanClient -Parameters @{ Cert = $script:Test.Certificate } {
            New-CSRFromCertificate -Certificate $Cert -PrivateKey (New-PrivateKeyFromCertificate -Certificate $Cert) -Raw
        }

        $Request.SubjectName.Name | Should -Be $script:Test.Certificate.Subject

        $OriginalSan = $script:Test.Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        $RequestSan = $Request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        $RequestSan | Should -Not -BeNullOrEmpty
        [System.Convert]::ToBase64String($RequestSan.RawData) | Should -Be ([System.Convert]::ToBase64String($OriginalSan.RawData))


        $RequestEku = $Request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }
        $RequestEku.EnhancedKeyUsages.Value | Should -Be '1.3.6.1.5.5.7.3.2'
    }

    It "renews <Algorithm> <KeySize> from certificate and key files" {
        $CertificatePath = Join-Path $TestDrive "$Algorithm$KeySize.pem"
        $KeyPath = Join-Path $TestDrive "$Algorithm$KeySize.key"
        Set-Content -Path $CertificatePath -Value $script:Test.Certificate.ExportCertificatePem()
        Set-Content -Path $KeyPath -Value $script:Test.Key.ExportPkcs8PrivateKeyPem()

        Mock Get-AppServiceUrlFromCertificate { 'https://scepman.contoso.com' } -ModuleName SCEPmanClient
        Mock Invoke-ESTmTLSRequest {
            $script:mTLSCertificate = $Certificate
            $script:mTLSRequest = $Request
            [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate.RawData)
        } -ModuleName SCEPmanClient

        $Renewed = New-SCEPmanCertificate -CertificateFromFile $CertificatePath -KeyFromFile $KeyPath -NoPassword

        Should -Invoke Invoke-ESTmTLSRequest -Times 1 -ModuleName SCEPmanClient
        $script:mTLSCertificate.HasPrivateKey | Should -BeTrue
        $Renewed.HasPrivateKey | Should -BeTrue

        # File-based renewal reuses the existing key
        $Csr = [System.Security.Cryptography.X509Certificates.CertificateRequest]::LoadSigningRequest(
            [System.Convert]::FromBase64String($script:mTLSRequest), [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        [System.Convert]::ToBase64String($Csr.PublicKey.EncodedKeyValue.RawData) |
            Should -Be ([System.Convert]::ToBase64String($script:Test.Certificate.PublicKey.EncodedKeyValue.RawData))
    }

    It "renews <Algorithm> <KeySize> from files and saves the reused key as PFX" {
        $CertificatePath = Join-Path $TestDrive "$Algorithm$KeySize-pfx.pem"
        $KeyPath = Join-Path $TestDrive "$Algorithm$KeySize-pfx.key"
        $OutputFolder = Join-Path $TestDrive "$Algorithm$KeySize-out"
        $null = New-Item -ItemType Directory -Path $OutputFolder
        Set-Content -Path $CertificatePath -Value $script:Test.Certificate.ExportCertificatePem()
        Set-Content -Path $KeyPath -Value $script:Test.Key.ExportPkcs8PrivateKeyPem()

        Mock Get-AppServiceUrlFromCertificate { 'https://scepman.contoso.com' } -ModuleName SCEPmanClient
        Mock Invoke-ESTmTLSRequest {
            [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate.RawData)
        } -ModuleName SCEPmanClient

        # The key re-imported for mTLS must stay exportable, or writing the PFX fails
        {
            New-SCEPmanCertificate -CertificateFromFile $CertificatePath -KeyFromFile $KeyPath -NoPassword -SaveToFolder $OutputFolder -Format PFX
        } | Should -Not -Throw

        @(Get-ChildItem -Path $OutputFolder -Filter '*.pfx').Count | Should -Be 1
    }

    It "renews <Algorithm> <KeySize> from a certificate object" {
        Mock Get-AppServiceUrlFromCertificate { 'https://scepman.contoso.com' } -ModuleName SCEPmanClient
        Mock Invoke-ESTmTLSRequest {
            # Issue a certificate for the key in the CSR, signed by the old certificate
            $Csr = [System.Security.Cryptography.X509Certificates.CertificateRequest]::LoadSigningRequest(
                [System.Convert]::FromBase64String($Request), [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.X509Certificates.CertificateRequestLoadOptions]::UnsafeLoadCertificateExtensions)
            $Generator = If ($Certificate.PublicKey.Oid.Value -eq '1.2.840.113549.1.1.1') {
                [System.Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA(
                    [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate),
                    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            } Else {
                [System.Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForECDsa(
                    [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate))
            }
            $Csr.Create($Certificate.SubjectName, $Generator, [DateTimeOffset]::UtcNow, [DateTimeOffset]::UtcNow.AddHours(1), [byte[]](1, 2, 3, 4))
        } -ModuleName SCEPmanClient

        $Renewed = New-SCEPmanCertificate -Certificate $script:Test.Certificate

        $Renewed.HasPrivateKey | Should -BeTrue
        $Renewed.Subject | Should -Be $script:Test.Certificate.Subject
        $RenewedSan = $Renewed.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        $RenewedSan | Should -Not -BeNullOrEmpty
        $RenewedSan.Format($false) | Should -BeLike '*renewal.contoso.com*'
    }
}

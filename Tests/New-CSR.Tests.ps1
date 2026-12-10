BeforeAll {
	$ModuleRoot = "$PSScriptRoot\..\SCEPmanClient\"

	Import-Module "$ModuleRoot\SCEPmanClient.psm1"
}

Describe "New-CSR" {
	It "should return a valid CSR" {
		$Key = New-PrivateKey
		New-CSR -PrivateKey $Key -Subject "CN=Test" -Raw | Should -BeOfType [System.Security.Cryptography.X509Certificates.CertificateRequest]
	}

    It "should return a valid CSR with ECDSA key" {
        $Key = New-PrivateKey -Algorithm ECDSA
        New-CSR -PrivateKey $Key -Subject "CN=Test" -Raw | Should -BeOfType [System.Security.Cryptography.X509Certificates.CertificateRequest]
    }

    It "should return a valid CSR with validatable key usages" {
        $Request = New-CSR -PrivateKey (New-PrivateKey) -Subject "CN=Test" -ExtendedKeyUsage ClientAuth, ServerAuth -KeyUsage KeyEncipherment, DigitalSignature -Raw

        $KeyUsageExtension = $Request.CertificateExtensions |
            Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension] }

        $KeyUsageExtension | Should -Not -BeNullOrEmpty
        $KeyUsageExtension.KeyUsages | Should -BeExactly 'KeyEncipherment, DigitalSignature'
    }

    It "should match the hash algorithm to the ECDSA curve (<KeySize> -> <Hash>)" -ForEach @(
        @{ KeySize = 256; Hash = 'SHA256' }
        @{ KeySize = 384; Hash = 'SHA384' }
        @{ KeySize = 521; Hash = 'SHA512' }
    ) {
        $Request = New-CSR -PrivateKey (New-PrivateKey -Algorithm ECDSA -KeySize $KeySize) -Subject "CN=Test" -Raw
        $Request.HashAlgorithm.Name | Should -Be $Hash
    }

    It "should honour an explicit hash algorithm for ECDSA keys" {
        $Request = New-CSR -PrivateKey (New-PrivateKey -Algorithm ECDSA -KeySize 384) -Subject "CN=Test" -HashingAlgorithm SHA256 -Raw
        $Request.HashAlgorithm.Name | Should -Be 'SHA256'
    }
}
BeforeAll {
	$ModuleRoot = "$PSScriptRoot\..\SCEPmanClient\"

	Import-Module "$ModuleRoot\SCEPmanClient.psm1"
}

Describe "New-PrivateKey" {
	It "should return RSA key with default size" {
		$Key = New-PrivateKey
		$Key | Should -BeOfType [System.Security.Cryptography.RSA]
		$Key.KeySize | Should -Be 2048
	}

	It "should return ECDSA key on P-256 by default" {
		$Key = New-PrivateKey -Algorithm ECDSA
		$Key | Should -BeOfType [System.Security.Cryptography.ECDsa]
		$Key.KeySize | Should -Be 256
		$Key.ExportParameters($false).Curve.Oid.Value | Should -Be '1.2.840.10045.3.1.7'
	}

	It "should select the NIST curve matching the ECDSA key size <KeySize>" -ForEach @(
		@{ KeySize = 256; Oid = '1.2.840.10045.3.1.7' }
		@{ KeySize = 384; Oid = '1.3.132.0.34' }
		@{ KeySize = 521; Oid = '1.3.132.0.35' }
	) {
		$Key = New-PrivateKey -Algorithm ECDSA -KeySize $KeySize
		$Key.KeySize | Should -Be $KeySize
		$Key.ExportParameters($false).Curve.Oid.Value | Should -Be $Oid
	}

	It "should return RSA key with custom size" {
		$Key = New-PrivateKey -KeySize 4096
		$Key | Should -BeOfType [System.Security.Cryptography.RSA]
		$Key.KeySize | Should -Be 4096
	}

	It "should return ECDSA key with custom size" {
		$Key = New-PrivateKey -Algorithm ECDSA -KeySize 256
		$Key | Should -BeOfType [System.Security.Cryptography.ECDsa]
		$Key.KeySize | Should -Be 256
	}

	It "should return ECDSA key with custom curve" {
		$Curve = [System.Security.Cryptography.ECCurve]::CreateFromOid('1.3.36.3.3.2.8.1.1.11')
		New-PrivateKey -Algorithm ECDSA -ECCurve $Curve | Should -BeOfType [System.Security.Cryptography.ECDsa]
	}
}
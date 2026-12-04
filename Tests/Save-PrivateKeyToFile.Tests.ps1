BeforeAll {
    $ModuleRoot = "$PSScriptRoot\..\SCEPmanClient\"

    Import-Module "$ModuleRoot\SCEPmanClient.psm1" -Force
}

Describe "Save-PrivateKeyToFile" {
    It "writes an unencrypted key readable only by the owner (<Case>)" -Skip:($IsWindows -or $PSVersionTable.PSVersion.Major -lt 7) -TestCases @(
        @{ Case = 'new file'; PreCreate = $false }
        @{ Case = 'existing world-readable file'; PreCreate = $true }
    ) {
        $FilePath = Join-Path $TestDrive "key-$([guid]::NewGuid()).pem"
        If ($PreCreate) {
            Set-Content -Path $FilePath -Value 'old'
            & chmod 664 $FilePath
        }

        InModuleScope SCEPmanClient -Parameters @{ FilePath = $FilePath } {
            Save-PrivateKeyToFile -PrivateKey ([System.Security.Cryptography.RSA]::Create(2048)) -FilePath $FilePath
        }

        (Get-Content -Path $FilePath -Raw) | Should -Match '-----BEGIN PRIVATE KEY-----'
        (Get-Item -Path $FilePath).UnixMode | Should -Be '-rw-------'
    }
}

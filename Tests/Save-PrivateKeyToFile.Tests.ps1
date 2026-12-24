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

Describe "Write-RestrictedFile" {
    It "replaces an existing destination instead of reusing it and leaves no temporary file" -Skip:($IsWindows -or $PSVersionTable.PSVersion.Major -lt 7) {
        $Folder = Join-Path $TestDrive "restricted-$([guid]::NewGuid())"
        $null = New-Item -ItemType Directory -Path $Folder
        $FilePath = Join-Path $Folder 'bundle.pfx'
        Set-Content -Path $FilePath -Value 'old'
        & chmod 664 $FilePath

        # A descriptor opened on the old file before the write must never see the new content
        $OldStream = [System.IO.File]::Open($FilePath, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            InModuleScope SCEPmanClient -Parameters @{ FilePath = $FilePath } {
                Write-RestrictedFile -FilePath $FilePath -Content ([byte[]](1, 2, 3))
            }

            $Reader = [System.IO.StreamReader]::new($OldStream)
            $Reader.ReadToEnd().Trim() | Should -Be 'old'
        } finally {
            $OldStream.Dispose()
        }

        [System.IO.File]::ReadAllBytes($FilePath) | Should -Be @(1, 2, 3)
        (Get-Item -Path $FilePath).UnixMode | Should -Be '-rw-------'
        @(Get-ChildItem -Path $Folder -Force).Count | Should -Be 1
    }

    It "writes the content on Windows" -Skip:(-not $IsWindows) {
        $FilePath = Join-Path $TestDrive "bundle-$([guid]::NewGuid()).pfx"

        InModuleScope SCEPmanClient -Parameters @{ FilePath = $FilePath } {
            Write-RestrictedFile -FilePath $FilePath -Content ([byte[]](1, 2, 3))
        }

        [System.IO.File]::ReadAllBytes($FilePath) | Should -Be @(1, 2, 3)
    }
}

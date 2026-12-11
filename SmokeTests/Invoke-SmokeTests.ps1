#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [String[]]$ConfigPath,

    [String[]]$Scenario,

    [Switch]$ValidateOnly,

    [Switch]$StopOnFailure
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-JsonProperty {
    param(
        [AllowNull()]
        [Object]$InputObject,

        [Parameter(Mandatory)]
        [String]$Name
    )

    return $null -ne $InputObject -and $InputObject.PSObject.Properties.Name -contains $Name
}

function Get-RequiredJsonValue {
    param(
        [Parameter(Mandatory)]
        [Object]$InputObject,

        [Parameter(Mandatory)]
        [String]$Name,

        [Parameter(Mandatory)]
        [String]$Location
    )

    if (-not (Test-JsonProperty -InputObject $InputObject -Name $Name) -or [String]::IsNullOrWhiteSpace([String]$InputObject.$Name)) {
        throw "Missing required '$Name' in $Location."
    }

    return $InputObject.$Name
}

function Invoke-AzureCli {
    param(
        [Parameter(Mandatory)]
        [String[]]$Arguments,

        [Parameter(Mandatory)]
        [String]$Purpose
    )

    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        throw "Azure CLI is required for $Purpose, but 'az' was not found."
    }

    $Output = & az @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Azure CLI failed while $Purpose`: $($Output -join [Environment]::NewLine)"
    }

    return ($Output -join [Environment]::NewLine).Trim()
}

function Get-ScenarioValue {
    param(
        [Parameter(Mandatory)]
        [Object]$Configuration,

        [Parameter(Mandatory)]
        [Object]$TestScenario,

        [Parameter(Mandatory)]
        [String]$Name
    )

    if (Test-JsonProperty -InputObject $TestScenario -Name $Name) {
        return $TestScenario.$Name
    }

    if (Test-JsonProperty -InputObject $Configuration -Name $Name) {
        return $Configuration.$Name
    }

    return $null
}

function Add-RequestParameter {
    param(
        [Parameter(Mandatory)]
        [Hashtable]$Parameters,

        [AllowNull()]
        [Object]$Request
    )

    if ($null -eq $Request) {
        return
    }

    $SwitchParameters = @('SubjectFromUserContext', 'SubjectFromHostname')
    foreach ($Name in $SwitchParameters) {
        if ((Test-JsonProperty -InputObject $Request -Name $Name) -and $Request.$Name) {
            $Parameters[$Name] = $true
        }
    }

    $ValueParameters = @(
        'Subject',
        'UPN',
        'Email',
        'DNSName',
        'URI',
        'IP',
        'SignatureAlgorithm',
        'KeySize',
        'ExtendedKeyUsage',
        'ExtendedKeyUsageOID',
        'KeyUsage',
        'ValidityPeriod',
        'ValidityPeriodUnits'
    )

    foreach ($Name in $ValueParameters) {
        if (Test-JsonProperty -InputObject $Request -Name $Name) {
            $Parameters[$Name] = $Request.$Name
        }
    }
}

function Add-EndpointParameter {
    param(
        [Parameter(Mandatory)]
        [Hashtable]$Parameters,

        [Parameter(Mandatory)]
        [Object]$Configuration,

        [Parameter(Mandatory)]
        [Object]$TestScenario
    )

    $Endpoint = Get-ScenarioValue -Configuration $Configuration -TestScenario $TestScenario -Name 'Endpoint'
    if (-not [String]::IsNullOrWhiteSpace([String]$Endpoint)) {
        $Parameters.Endpoint = $Endpoint
    }
}

function Add-BearerAuthentication {
    param(
        [Parameter(Mandatory)]
        [Hashtable]$Parameters,

        [Parameter(Mandatory)]
        [Object]$Configuration,

        [Parameter(Mandatory)]
        [Object]$TestScenario
    )

    $Authentication = Get-RequiredJsonValue -InputObject $TestScenario -Name 'Authentication' -Location "scenario '$($TestScenario.Name)'"
    $AuthenticationType = Get-RequiredJsonValue -InputObject $Authentication -Name 'Type' -Location "authentication for scenario '$($TestScenario.Name)'"

    switch ($AuthenticationType) {
        'AzContext' {
            if (-not (Get-AzContext -ErrorAction SilentlyContinue)) {
                throw "Scenario '$($TestScenario.Name)' requires an Az PowerShell context. Run Connect-AzAccount first."
            }
        }
        'AzureCli' {
            $ResourceUrl = Get-ScenarioValue -Configuration $Configuration -TestScenario $TestScenario -Name 'ResourceUrl'
            if ([String]::IsNullOrWhiteSpace([String]$ResourceUrl)) {
                throw "Scenario '$($TestScenario.Name)' requires ResourceUrl when Authentication.Type is AzureCli."
            }

            $Parameters.AccessToken = Invoke-AzureCli -Arguments @(
                'account', 'get-access-token',
                '--resource', $ResourceUrl,
                '--query', 'accessToken',
                '--output', 'tsv',
                '--only-show-errors'
            ) -Purpose "acquiring the token for scenario '$($TestScenario.Name)'"

            if ($Parameters.ContainsKey('SubjectFromUserContext')) {
                $AccountName = Invoke-AzureCli -Arguments @(
                    'account', 'show',
                    '--query', 'user.name',
                    '--output', 'tsv',
                    '--only-show-errors'
                ) -Purpose "reading the signed-in account for scenario '$($TestScenario.Name)'"

                $Parameters.Remove('SubjectFromUserContext')
                $Parameters.Subject = "CN=$AccountName"
                $Parameters.UPN = $AccountName
            }
        }
        'ServicePrincipal' {
            $Parameters.ClientId = Get-RequiredJsonValue -InputObject $Authentication -Name 'ClientId' -Location "authentication for scenario '$($TestScenario.Name)'"
            $Parameters.TenantId = Get-RequiredJsonValue -InputObject $Authentication -Name 'TenantId' -Location "authentication for scenario '$($TestScenario.Name)'"
            $Parameters.ClientSecret = Get-RequiredJsonValue -InputObject $Authentication -Name 'ClientSecret' -Location "authentication for scenario '$($TestScenario.Name)'"
            $Parameters.IgnoreExistingSession = $true
        }
        'AccessToken' {
            $Parameters.AccessToken = Get-RequiredJsonValue -InputObject $Authentication -Name 'AccessToken' -Location "authentication for scenario '$($TestScenario.Name)'"
        }
        default {
            throw "Unsupported authentication type '$AuthenticationType' in scenario '$($TestScenario.Name)'."
        }
    }

    if ($AuthenticationType -in @('AzContext', 'ServicePrincipal')) {
        $ResourceUrl = Get-ScenarioValue -Configuration $Configuration -TestScenario $TestScenario -Name 'ResourceUrl'
        if (-not [String]::IsNullOrWhiteSpace([String]$ResourceUrl)) {
            $Parameters.ResourceUrl = $ResourceUrl
        }
    }
}

function Assert-SmokeCertificate {
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,

        [Parameter(Mandatory)]
        [Object]$TestScenario,

        [System.Security.Cryptography.X509Certificates.X509Certificate2]$SourceCertificate
    )

    if (-not $Certificate.HasPrivateKey) {
        throw "Scenario '$($TestScenario.Name)' returned a certificate without its private key."
    }

    if ($Certificate.NotAfter -le [DateTime]::Now) {
        throw "Scenario '$($TestScenario.Name)' returned an expired certificate."
    }

    if (-not (Test-JsonProperty -InputObject $TestScenario -Name 'Expected')) {
        return
    }

    $Expected = $TestScenario.Expected
    if ((Test-JsonProperty -InputObject $Expected -Name 'SubjectRegex') -and $Certificate.Subject -notmatch $Expected.SubjectRegex) {
        throw "Certificate subject '$($Certificate.Subject)' does not match '$($Expected.SubjectRegex)'."
    }

    if ((Test-JsonProperty -InputObject $Expected -Name 'IssuerRegex') -and $Certificate.Issuer -notmatch $Expected.IssuerRegex) {
        throw "Certificate issuer '$($Certificate.Issuer)' does not match '$($Expected.IssuerRegex)'."
    }

    if (Test-JsonProperty -InputObject $Expected -Name 'MinimumRemainingDays') {
        $MinimumExpiration = [DateTime]::Now.AddDays([Double]$Expected.MinimumRemainingDays)
        if ($Certificate.NotAfter -lt $MinimumExpiration) {
            throw "Certificate expires at '$($Certificate.NotAfter)' and has fewer than $($Expected.MinimumRemainingDays) remaining days."
        }
    }

    $KeyAlgorithm = switch ($Certificate.PublicKey.Oid.Value) {
        '1.2.840.113549.1.1.1' { 'RSA' }
        '1.2.840.10045.2.1' { 'ECDSA' }
        default { $Certificate.PublicKey.Oid.Value }
    }

    if ((Test-JsonProperty -InputObject $Expected -Name 'KeyAlgorithm') -and $KeyAlgorithm -ne $Expected.KeyAlgorithm) {
        throw "Certificate key algorithm is '$KeyAlgorithm', expected '$($Expected.KeyAlgorithm)'."
    }

    if (Test-JsonProperty -InputObject $Expected -Name 'KeySize') {
        $PublicKey = if ($KeyAlgorithm -eq 'RSA') {
            [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
        } else {
            [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
        }
        try {
            # Read through the base class: on Linux RSAOpenSsl overrides only the KeySize setter, which PowerShell treats as write-only
            $ActualKeySize = [System.Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize').GetValue($PublicKey)
            if ($ActualKeySize -ne [Int]$Expected.KeySize) {
                throw "Certificate key size is $ActualKeySize, expected $($Expected.KeySize)."
            }
        } finally {
            $PublicKey.Dispose()
        }
    }

    $SanExtension = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
    $SanText = if ($SanExtension) { $SanExtension.Format($false) } else { '' }

    if (Test-JsonProperty -InputObject $Expected -Name 'SANContains') {
        foreach ($Name in @($Expected.SANContains)) {
            if ($SanText -notlike "*$Name*") {
                throw "Certificate Subject Alternative Name '$SanText' does not contain '$Name'."
            }
        }
    }

    if ((Test-JsonProperty -InputObject $Expected -Name 'SameSANAsSource') -and $Expected.SameSANAsSource) {
        if ($null -eq $SourceCertificate) {
            throw "Expected.SameSANAsSource is only valid for renewal scenarios."
        }
        $SourceSan = $SourceCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        $SourceSanText = if ($SourceSan) { $SourceSan.Format($false) } else { '' }
        if ($SanText -ne $SourceSanText) {
            throw "Renewed certificate Subject Alternative Name '$SanText' differs from the source certificate's '$SourceSanText'."
        }
    }

    if (Test-JsonProperty -InputObject $Expected -Name 'KeyReused') {
        if ($null -eq $SourceCertificate) {
            throw "Expected.KeyReused is only valid for renewal scenarios."
        }
        $IsReused = [System.Linq.Enumerable]::SequenceEqual(
            [byte[]]$Certificate.PublicKey.EncodedKeyValue.RawData,
            [byte[]]$SourceCertificate.PublicKey.EncodedKeyValue.RawData
        )
        if ($IsReused -ne [bool]$Expected.KeyReused) {
            throw "Renewed certificate $(if ($IsReused) { 'reuses' } else { 'does not reuse' }) the source key, expected KeyReused = $($Expected.KeyReused)."
        }
    }
}

function Get-PrivateKeyOfCertificate {
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    if ($Certificate.PublicKey.Oid.Value -eq '1.2.840.113549.1.1.1') {
        return [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    }
    return [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
}

function Export-SmokeCertificateToFile {
    # Writes the certificate and its unencrypted PKCS#8 key as PEM files for -CertificateFromFile/-KeyFromFile renewals.
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,

        [Parameter(Mandatory)]
        [String]$Directory
    )

    if (Test-Path -Path $Directory) {
        throw "Temporary directory '$Directory' already exists."
    }

    # The key is written unencrypted, so the folder must be private before any file is written to it.
    # On Windows the user's temp folder is already private; elsewhere the default umask would make it world-readable.
    $UnixFileModeType = 'System.IO.UnixFileMode' -as [Type]
    if ($IsWindows) {
        $null = New-Item -ItemType Directory -Path $Directory
    } elseif ($null -ne $UnixFileModeType) {
        $OwnerOnly = [Enum]::Parse($UnixFileModeType, 'UserRead, UserWrite, UserExecute')
        $null = [System.IO.Directory]::CreateDirectory($Directory, $OwnerOnly)
    } else {
        $null = New-Item -ItemType Directory -Path $Directory
        & chmod 700 $Directory
        if ($LASTEXITCODE -ne 0) {
            Remove-Item -Path $Directory -Recurse -Force
            throw "Could not restrict permissions of temporary directory '$Directory'."
        }
    }

    $CertificatePath = Join-Path $Directory 'certificate.pem'
    $KeyPath = Join-Path $Directory 'private-key.pem'

    # The caller only cleans up after this function returns, so remove a partially written key here if the export fails
    try {
        $PrivateKey = Get-PrivateKeyOfCertificate -Certificate $Certificate
        try {
            Set-Content -Path $CertificatePath -Value $Certificate.ExportCertificatePem() -NoNewline
            Set-Content -Path $KeyPath -Value $PrivateKey.ExportPkcs8PrivateKeyPem() -NoNewline
        } finally {
            $PrivateKey.Dispose()
        }
    } catch {
        Remove-Item -Path $Directory -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }

    return [PSCustomObject]@{ CertificatePath = $CertificatePath; KeyPath = $KeyPath }
}

function Add-SmokeCertificateToStore {
    # Imports the certificate with a persisted key into CurrentUser\My for -CertificateBySubject renewals.
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $Existing = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My | Where-Object Subject -eq $Certificate.Subject)
    if ($Existing.Count -gt 0) {
        throw "The certificate store already contains $($Existing.Count) certificate(s) with subject '$($Certificate.Subject)'. Remove them before running a store renewal scenario."
    }

    $TemporaryPassword = [Guid]::NewGuid().ToString('N')
    $Pkcs12 = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, $TemporaryPassword)
    try {
        $StoreCertificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $Pkcs12,
            $TemporaryPassword,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
        )
    } finally {
        [Array]::Clear($Pkcs12, 0, $Pkcs12.Length)
    }

    # The PFX import has already persisted the key. If adding to the store fails, the caller never receives the
    # certificate and cannot clean up, so delete the key container here before rethrowing.
    $Store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
    try {
        $Store.Open('ReadWrite')
        $Store.Add($StoreCertificate)
    } catch {
        Remove-SmokePersistedKey -Certificate $StoreCertificate
        throw
    } finally {
        $Store.Dispose()
    }

    return $StoreCertificate
}

function Remove-SmokePersistedKey {
    # Deletes the persisted key container of a certificate imported by this script and disposes the certificate.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only deletes the temporary key this script imported.')]
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    try {
        $PrivateKey = Get-PrivateKeyOfCertificate -Certificate $Certificate
        if ($PrivateKey -is [System.Security.Cryptography.RSACng] -or $PrivateKey -is [System.Security.Cryptography.ECDsaCng]) {
            $PrivateKey.Key.Delete()
        }
    } finally {
        $Certificate.Dispose()
    }
}

function Remove-SmokeCertificateFromStore {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only removes the temporary certificate this script added.')]
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $Store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
    try {
        $Store.Open('ReadWrite')
        $Store.Remove($Certificate)
    } finally {
        $Store.Dispose()
        # Removing the certificate does not delete its persisted key container
        Remove-SmokePersistedKey -Certificate $Certificate
    }
}

function ConvertTo-WindowsMtlsCertificate {
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    if (-not $IsWindows) {
        return $Certificate
    }

    $PrivateKey = if ($Certificate.PublicKey.Oid.Value -eq '1.2.840.113549.1.1.1') {
        [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    } elseif ($Certificate.PublicKey.Oid.Value -eq '1.2.840.10045.2.1') {
        [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
    }

    try {
        $IsEphemeralCngKey = (
            ($PrivateKey -is [System.Security.Cryptography.RSACng] -or $PrivateKey -is [System.Security.Cryptography.ECDsaCng]) -and
            $PrivateKey.Key.IsEphemeral
        )
    } finally {
        if ($null -ne $PrivateKey) {
            $PrivateKey.Dispose()
        }
    }

    if (-not $IsEphemeralCngKey) {
        return $Certificate
    }

    $TemporaryPassword = [Guid]::NewGuid().ToString('N')
    $Pkcs12 = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, $TemporaryPassword)
    try {
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $Pkcs12,
            $TemporaryPassword,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet
        )
    } finally {
        [Array]::Clear($Pkcs12, 0, $Pkcs12.Length)
    }
}

function Invoke-SmokeScenario {
    param(
        [Parameter(Mandatory)]
        [Object]$Configuration,

        [Parameter(Mandatory)]
        [Object]$TestScenario,

        [Parameter(Mandatory)]
        [Collections.Generic.Dictionary[String, System.Security.Cryptography.X509Certificates.X509Certificate2]]$Certificates
    )

    $Protocol = Get-RequiredJsonValue -InputObject $TestScenario -Name 'Protocol' -Location "scenario '$($TestScenario.Name)'"
    $Parameters = @{}
    $TemporaryCertificate = $null
    $TemporaryDirectory = $null
    $StoreCertificate = $null
    $SourceCertificate = $null

    # ExpectedError: { "Regex": "...", "OnlyOn": "Windows" } marks a scenario that must fail with a matching message
    $ExpectedError = $null
    if (Test-JsonProperty -InputObject $TestScenario -Name 'ExpectedError') {
        $OnlyOn = if (Test-JsonProperty -InputObject $TestScenario.ExpectedError -Name 'OnlyOn') { $TestScenario.ExpectedError.OnlyOn } else { $null }
        if (-not $OnlyOn -or ($OnlyOn -eq 'Windows' -and $IsWindows) -or ($OnlyOn -eq 'Linux' -and $IsLinux) -or ($OnlyOn -eq 'MacOS' -and $IsMacOS)) {
            $ExpectedError = Get-RequiredJsonValue -InputObject $TestScenario.ExpectedError -Name 'Regex' -Location "ExpectedError of scenario '$($TestScenario.Name)'"
        }
    }

    switch ($Protocol) {
        'EST' {
            $Url = Get-ScenarioValue -Configuration $Configuration -TestScenario $TestScenario -Name 'Url'
            if ([String]::IsNullOrWhiteSpace([String]$Url)) {
                throw "Scenario '$($TestScenario.Name)' requires Url."
            }

            $Parameters.Url = $Url
            Add-RequestParameter -Parameters $Parameters -Request $TestScenario.Request
            Add-EndpointParameter -Parameters $Parameters -Configuration $Configuration -TestScenario $TestScenario
            Add-BearerAuthentication -Parameters $Parameters -Configuration $Configuration -TestScenario $TestScenario
        }
        'ManagementSearch' {
            $Url = Get-ScenarioValue -Configuration $Configuration -TestScenario $TestScenario -Name 'Url'
            if ([String]::IsNullOrWhiteSpace([String]$Url)) {
                throw "Scenario '$($TestScenario.Name)' requires Url."
            }

            $Parameters.Url = $Url
            Add-BearerAuthentication -Parameters $Parameters -Configuration $Configuration -TestScenario $TestScenario

            if (Test-JsonProperty -InputObject $TestScenario -Name 'Search') {
                foreach ($Name in @('SearchText', 'PageSize', 'CertValidity', 'CertType')) {
                    if (Test-JsonProperty -InputObject $TestScenario.Search -Name $Name) {
                        $Parameters[$Name] = $TestScenario.Search.$Name
                    }
                }
            }
        }
        'SCEP' {
            $Url = Get-ScenarioValue -Configuration $Configuration -TestScenario $TestScenario -Name 'Url'
            if ([String]::IsNullOrWhiteSpace([String]$Url)) {
                throw "Scenario '$($TestScenario.Name)' requires Url."
            }

            $Parameters.Url = $Url
            $Parameters.UseSCEPEnrollment = $true
            $Parameters.ChallengePassword = Get-RequiredJsonValue -InputObject $TestScenario -Name 'ChallengePassword' -Location "scenario '$($TestScenario.Name)'"
            Add-RequestParameter -Parameters $Parameters -Request $TestScenario.Request
            Add-EndpointParameter -Parameters $Parameters -Configuration $Configuration -TestScenario $TestScenario
        }
        { $_ -in @('ESTRenewal', 'SCEPRenewal') } {
            $SourceScenario = Get-RequiredJsonValue -InputObject $TestScenario -Name 'SourceScenario' -Location "scenario '$($TestScenario.Name)'"
            if (-not $Certificates.ContainsKey($SourceScenario)) {
                throw "Scenario '$($TestScenario.Name)' requires successful source scenario '$SourceScenario' earlier in the same config."
            }

            $SourceCertificate = $Certificates[$SourceScenario]
            $RenewFrom = if (Test-JsonProperty -InputObject $TestScenario -Name 'RenewFrom') { $TestScenario.RenewFrom } else { 'Object' }

            switch ($RenewFrom) {
                'Object' {
                    $KeepInMemoryKey = (Test-JsonProperty -InputObject $TestScenario -Name 'KeepInMemoryKey') -and $TestScenario.KeepInMemoryKey
                    if ($Protocol -eq 'ESTRenewal' -and -not $KeepInMemoryKey) {
                        # The preceding in-process enrollment returns an ephemeral CNG key that Windows Schannel cannot use directly.
                        $Parameters.Certificate = ConvertTo-WindowsMtlsCertificate -Certificate $SourceCertificate
                        if (-not [Object]::ReferenceEquals($Parameters.Certificate, $SourceCertificate)) {
                            $TemporaryCertificate = $Parameters.Certificate
                        }
                    } else {
                        $Parameters.Certificate = $SourceCertificate
                    }
                }
                'File' {
                    $TemporaryDirectory = Join-Path ([IO.Path]::GetTempPath()) "scepman-smoke-$([Guid]::NewGuid().ToString('N'))"
                    $Files = Export-SmokeCertificateToFile -Certificate $SourceCertificate -Directory $TemporaryDirectory
                    $Parameters.CertificateFromFile = $Files.CertificatePath
                    $Parameters.KeyFromFile = $Files.KeyPath
                    $Parameters.NoPassword = $true
                }
                'Store' {
                    if (-not $IsWindows) {
                        return [PSCustomObject]@{ Skipped = 'Store renewal requires Windows' }
                    }
                    $StoreCertificate = Add-SmokeCertificateToStore -Certificate $SourceCertificate
                    $Parameters.CertificateBySubject = "^$([Regex]::Escape($SourceCertificate.Subject))$"
                }
                default {
                    throw "Unsupported RenewFrom '$RenewFrom' in scenario '$($TestScenario.Name)'. Use Object, File or Store."
                }
            }

            if ($Protocol -eq 'SCEPRenewal') {
                $Parameters.UseSCEPRenewal = $true
            }
            Add-EndpointParameter -Parameters $Parameters -Configuration $Configuration -TestScenario $TestScenario
        }
        default {
            throw "Unsupported protocol '$Protocol' in scenario '$($TestScenario.Name)'."
        }
    }

    $UsesServicePrincipal = (
        $Protocol -in @('EST', 'ManagementSearch') -and
        (Test-JsonProperty -InputObject $TestScenario -Name 'Authentication') -and
        $TestScenario.Authentication.Type -eq 'ServicePrincipal'
    )
    $OriginalContext = if ($UsesServicePrincipal) {
        Get-AzContext -ErrorAction SilentlyContinue
    }

    try {
        if ($Protocol -eq 'ManagementSearch') {
            $Response = Find-SCEPmanCertificate @Parameters
        } else {
            $Certificate = New-SCEPmanCertificate @Parameters
        }
    }
    catch {
        if ($null -eq $ExpectedError) {
            throw
        }
        if ($_.Exception.Message -notmatch $ExpectedError) {
            throw "Scenario failed as expected, but the error does not match '$ExpectedError': $($_.Exception.Message)"
        }
        return [PSCustomObject]@{
            Certificate = $null
            Subject     = "Expected failure: $($_.Exception.Message)"
            Thumbprint  = $null
        }
    }
    finally {
        if ($null -ne $StoreCertificate) {
            Remove-SmokeCertificateFromStore -Certificate $StoreCertificate
        }
        if ($null -ne $TemporaryDirectory -and (Test-Path $TemporaryDirectory)) {
            Remove-Item -Path $TemporaryDirectory -Recurse -Force
        }
        if ($UsesServicePrincipal -and $null -ne $OriginalContext) {
            Set-AzContext -Context $OriginalContext -Scope Process | Out-Null
        } elseif ($UsesServicePrincipal) {
            Disconnect-AzAccount -Scope Process -ErrorAction SilentlyContinue | Out-Null
        }
        if ($null -ne $TemporaryCertificate) {
            $TemporaryCertificate.Dispose()
        }
    }

    # Checked before any protocol-specific handling, so expected failures apply to every protocol
    if ($null -ne $ExpectedError) {
        throw "Scenario '$($TestScenario.Name)' was expected to fail with '$ExpectedError', but it succeeded."
    }

    if ($Protocol -eq 'ManagementSearch') {
        if (-not (Test-JsonProperty -InputObject $Response -Name 'items')) {
            throw "Scenario '$($TestScenario.Name)' returned a management response without an items collection."
        }

        return [PSCustomObject]@{
            Certificate = $null
            Subject     = "$(@($Response.items).Count) item(s)"
            Thumbprint  = $null
        }
    }

    if ($Certificate -isnot [System.Security.Cryptography.X509Certificates.X509Certificate2]) {
        throw "Scenario '$($TestScenario.Name)' returned '$($Certificate.GetType().FullName)' instead of an X509Certificate2."
    }

    Assert-SmokeCertificate -Certificate $Certificate -TestScenario $TestScenario -SourceCertificate $SourceCertificate
    return [PSCustomObject]@{
        Certificate = $Certificate
        Subject     = $Certificate.Subject
        Thumbprint  = $Certificate.Thumbprint
    }
}

$ModulePath = [IO.Path]::Combine($PSScriptRoot, '..', 'SCEPmanClient', 'SCEPmanClient.psm1')
Import-Module $ModulePath -Force

$ResolvedConfigPaths = $ConfigPath | ForEach-Object {
    Resolve-Path -Path $_ -ErrorAction Stop
} | Select-Object -ExpandProperty Path -Unique

$Results = [Collections.Generic.List[Object]]::new()
$FailureCount = 0

foreach ($Path in $ResolvedConfigPaths) {
    $Configuration = Get-Content -Path $Path -Raw | ConvertFrom-Json -Depth 20
    $ConfigurationName = if (Test-JsonProperty -InputObject $Configuration -Name 'Name') {
        $Configuration.Name
    } else {
        [IO.Path]::GetFileNameWithoutExtension($Path)
    }

if (-not (Test-JsonProperty -InputObject $Configuration -Name 'Scenarios') -or $null -eq $Configuration.Scenarios -or @($Configuration.Scenarios).Count -eq 0) {
        throw "Configuration '$Path' does not contain a non-empty Scenarios array."
    }

    $Certificates = [Collections.Generic.Dictionary[String, System.Security.Cryptography.X509Certificates.X509Certificate2]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($TestScenario in $Configuration.Scenarios) {
        $ScenarioName = Get-RequiredJsonValue -InputObject $TestScenario -Name 'Name' -Location "configuration '$ConfigurationName'"
        if ((Test-JsonProperty -InputObject $TestScenario -Name 'Enabled') -and -not $TestScenario.Enabled) {
            continue
        }
        if ($Scenario -and $ScenarioName -notin $Scenario) {
            continue
        }
        if ($ValidateOnly) {
            continue
        }

        Write-Information "[$ConfigurationName] RUN  $ScenarioName" -InformationAction Continue
        $StartedAt = [DateTime]::UtcNow

        try {
            $Outcome = Invoke-SmokeScenario -Configuration $Configuration -TestScenario $TestScenario -Certificates $Certificates
            if (Test-JsonProperty -InputObject $Outcome -Name 'Skipped') {
                $Results.Add([PSCustomObject]@{
                    Configuration = $ConfigurationName
                    Scenario      = $ScenarioName
                    Status        = 'Skipped'
                    Duration      = [DateTime]::UtcNow - $StartedAt
                    Subject       = $Outcome.Skipped
                    Thumbprint    = $null
                    Error         = $null
                })
                Write-Information "[$ConfigurationName] SKIP $ScenarioName`: $($Outcome.Skipped)" -InformationAction Continue
                continue
            }
            if ($null -ne $Outcome.Certificate) {
                $Certificates[$ScenarioName] = $Outcome.Certificate
            }
            $Results.Add([PSCustomObject]@{
                Configuration = $ConfigurationName
                Scenario      = $ScenarioName
                Status        = 'Passed'
                Duration      = [DateTime]::UtcNow - $StartedAt
                Subject       = $Outcome.Subject
                Thumbprint    = $Outcome.Thumbprint
                Error         = $null
            })
            Write-Information "[$ConfigurationName] PASS $ScenarioName" -InformationAction Continue
        }
        catch {
            $FailureCount++
            $Results.Add([PSCustomObject]@{
                Configuration = $ConfigurationName
                Scenario      = $ScenarioName
                Status        = 'Failed'
                Duration      = [DateTime]::UtcNow - $StartedAt
                Subject       = $null
                Thumbprint    = $null
                Error         = $_.Exception.Message
            })
            Write-Information "[$ConfigurationName] FAIL $ScenarioName`: $($_.Exception.Message)" -InformationAction Continue

            if ($StopOnFailure) {
                break
            }
        }
    }

    if ($StopOnFailure -and $FailureCount -gt 0) {
        break
    }
}

if ($ValidateOnly) {
    Write-Information "$(@($ResolvedConfigPaths).Count) smoke test configuration(s) passed JSON and structure validation." -InformationAction Continue
    return
}

if ($Scenario -and $Results.Count -eq 0) {
    throw "No enabled scenarios matched: $($Scenario -join ', ')."
}

$Results | Format-Table Configuration, Scenario, Status, Duration, Subject -AutoSize

if ($FailureCount -gt 0) {
    $Results | Where-Object Status -eq 'Failed' | ForEach-Object {
        Write-Error "[$($_.Configuration)] $($_.Scenario): $($_.Error)" -ErrorAction Continue
    }
    throw "$FailureCount smoke test scenario(s) failed."
}

$SkippedCount = @($Results | Where-Object Status -eq 'Skipped').Count
Write-Information "$($Results.Count - $SkippedCount) smoke test scenario(s) passed, $SkippedCount skipped." -InformationAction Continue
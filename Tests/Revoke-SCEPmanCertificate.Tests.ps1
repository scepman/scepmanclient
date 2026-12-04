BeforeAll {
    $ModuleRoot = "$PSScriptRoot\..\SCEPmanClient\"

    Import-Module "$ModuleRoot\SCEPmanClient.psm1"
}

Describe "Revoke-SCEPmanCertificate" {
    BeforeEach {
        $script:InvokeCalls = @()

        Mock Set-AzConfig {} -ModuleName SCEPmanClient
        Mock Connect-SCEPmanAzAccount {} -ModuleName SCEPmanClient
        Mock Get-SCEPmanResourceUrl { 'api://resource-id' } -ModuleName SCEPmanClient
        Mock Get-SCEPmanAccessToken { 'test-token' } -ModuleName SCEPmanClient
        Mock Get-AzContext { [pscustomobject]@{ Account = [pscustomobject]@{ Id = 'context-user@contoso.com' } } } -ModuleName SCEPmanClient

        Mock Invoke-RestMethod {
            param($Uri, $Method, $Headers, $Body)

            $script:InvokeCalls += [pscustomobject]@{
                Uri    = $Uri
                Method = $Method
                Auth   = $Headers.Authorization
                CType  = $Headers.'Content-Type'
                Body   = $Body | ConvertFrom-Json
            }

            [pscustomobject]@{ status = 'ok' }
        } -ModuleName SCEPmanClient
    }

    It "sends a PATCH request with revocation reason and explicit revoker" {
        Revoke-SCEPmanCertificate -Url "scepman.contoso.com" -SerialNumber "1A2B3C4D" -RevocationReason KeyCompromise -Revoker "admin@contoso.com" -ResourceUrl "api://given-resource" | Out-Null

        Should -Invoke Get-SCEPmanResourceUrl -Times 0 -ModuleName SCEPmanClient
        Should -Invoke Get-SCEPmanAccessToken -Times 1 -ModuleName SCEPmanClient -ParameterFilter {
            $ResourceUrl -eq 'api://given-resource'
        }
        Should -Invoke Invoke-RestMethod -Times 1 -ModuleName SCEPmanClient

        $script:InvokeCalls[0].Method | Should -Be 'Patch'
        $script:InvokeCalls[0].Auth | Should -Be 'Bearer test-token'
        $script:InvokeCalls[0].CType | Should -Be 'application/json'
        $script:InvokeCalls[0].Uri | Should -Be 'https://scepman.contoso.com/api/manage/revoke/1A2B3C4D'
        $script:InvokeCalls[0].Body.revocationReason | Should -Be 1
        $script:InvokeCalls[0].Body.revoker | Should -Be 'admin@contoso.com'
    }

    It "preserves an explicit HTTP scheme" {
        Revoke-SCEPmanCertificate -Url "http://scepman.contoso.com" -SerialNumber "1A2B3C4D" -RevocationReason Unspecified -Revoker "admin@contoso.com" | Out-Null

        $script:InvokeCalls[0].Uri | Should -Be 'http://scepman.contoso.com/api/manage/revoke/1A2B3C4D'
    }

    It "sends one request per serial number" {
        Revoke-SCEPmanCertificate -Url "https://scepman.contoso.com" -SerialNumber "1111", "2222" -RevocationReason Unspecified -Revoker "admin@contoso.com" | Out-Null

        Should -Invoke Invoke-RestMethod -Times 2 -ModuleName SCEPmanClient
        $script:InvokeCalls.Count | Should -Be 2
        $script:InvokeCalls[0].Uri | Should -Be 'https://scepman.contoso.com/api/manage/revoke/1111'
        $script:InvokeCalls[1].Uri | Should -Be 'https://scepman.contoso.com/api/manage/revoke/2222'
        $script:InvokeCalls[0].Body.revocationReason | Should -Be 0
        $script:InvokeCalls[1].Body.revocationReason | Should -Be 0
    }

    It "reports status code and reason when the API returns an empty error body" {
        Mock Invoke-RestMethod {
            $Response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Forbidden)
            $Exception = [Microsoft.PowerShell.Commands.HttpResponseException]::new('Response status code does not indicate success: 403 (Forbidden).', $Response)
            $ErrorRecord = [System.Management.Automation.ErrorRecord]::new($Exception, 'WebCmdletWebResponseException', 'InvalidOperation', $null)
            $ErrorRecord.ErrorDetails = [System.Management.Automation.ErrorDetails]::new(' ')
            throw $ErrorRecord
        } -ModuleName SCEPmanClient

        { Revoke-SCEPmanCertificate -Url "https://scepman.contoso.com" -SerialNumber "1A2B" -RevocationReason Unspecified } |
            Should -Throw -ExpectedMessage '*Failed to revoke certificate 1A2B. Forbidden.*HTTP 403 - Response status code does not indicate success: 403 (Forbidden).'
    }
}

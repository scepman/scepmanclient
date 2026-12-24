BeforeAll {
    $ModuleRoot = "$PSScriptRoot\..\SCEPmanClient\"

    Import-Module "$ModuleRoot\SCEPmanClient.psm1" -Force
}

Describe "Connect-SCEPmanAzAccount" {
    BeforeEach {
        Mock Disconnect-AzAccount {} -ModuleName SCEPmanClient
        Mock Connect-AzAccount {} -ModuleName SCEPmanClient
    }

    Context "existing service principal context" {
        BeforeEach {
            Mock Get-AzContext {
                [pscustomobject]@{
                    Account = [pscustomobject]@{ Id = 'existing-client-id'; Type = 'ServicePrincipal' }
                    Tenant  = [pscustomobject]@{ Id = 'tenant-id' }
                }
            } -ModuleName SCEPmanClient
        }

        It "reuses the session when ClientId and TenantId match" {
            InModuleScope SCEPmanClient {
                Connect-SCEPmanAzAccount -ClientId 'existing-client-id' -TenantId 'tenant-id' -ClientSecret 'secret'
            }

            Should -Invoke Disconnect-AzAccount -Times 0 -ModuleName SCEPmanClient
            Should -Invoke Connect-AzAccount -Times 0 -ModuleName SCEPmanClient
        }

        It "reconnects with the requested principal when ClientId differs" {
            InModuleScope SCEPmanClient {
                Connect-SCEPmanAzAccount -ClientId 'other-client-id' -TenantId 'tenant-id' -ClientSecret 'secret'
            }

            Should -Invoke Disconnect-AzAccount -Times 1 -ModuleName SCEPmanClient
            Should -Invoke Connect-AzAccount -Times 1 -ModuleName SCEPmanClient -ParameterFilter {
                $ServicePrincipal -and $Credential.UserName -eq 'other-client-id' -and $Tenant -eq 'tenant-id'
            }
        }

        It "reconnects when TenantId differs" {
            InModuleScope SCEPmanClient {
                Connect-SCEPmanAzAccount -ClientId 'existing-client-id' -TenantId 'other-tenant' -ClientSecret 'secret'
            }

            Should -Invoke Connect-AzAccount -Times 1 -ModuleName SCEPmanClient
        }

        It "reconnects when a managed identity is requested" {
            InModuleScope SCEPmanClient { Connect-SCEPmanAzAccount -Identity }

            Should -Invoke Connect-AzAccount -Times 1 -ModuleName SCEPmanClient -ParameterFilter { $Identity }
        }

        It "reuses the session when no explicit authentication is requested" {
            InModuleScope SCEPmanClient { Connect-SCEPmanAzAccount }

            Should -Invoke Connect-AzAccount -Times 0 -ModuleName SCEPmanClient
        }
    }
}

BeforeAll {
    $ModuleRoot = "$PSScriptRoot\..\SCEPmanClient\"

    Import-Module "$ModuleRoot\SCEPmanClient.psm1" -Force

    $Key = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $Request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=mTLS Test', $Key, 'SHA256')
    $script:Certificate = $Request.CreateSelfSigned([DateTimeOffset]::UtcNow, [DateTimeOffset]::UtcNow.AddDays(1))

    Function Get-FreeTcpPort {
        $Listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $Listener.Start()
        $Port = $Listener.LocalEndpoint.Port
        $Listener.Stop()
        $Port
    }
}

Describe "Invoke-ESTmTLSRequest" {
    It "reports the exception chain when no HTTP response is received" {
        $Port = Get-FreeTcpPort

        {
            Invoke-ESTmTLSRequest -Url "http://127.0.0.1:$Port" -Certificate $script:Certificate -Request 'csr'
        } | Should -Throw "*EST request to http://127.0.0.1:$Port/.well-known/est/simplereenroll failed without an HTTP response.*HttpRequestException*->*"
    }

    It "includes status code and response body for non-success responses" {
        $Port = Get-FreeTcpPort
        $Prefix = "http://127.0.0.1:$Port/"

        $Server = Start-ThreadJob -ScriptBlock {
            $Listener = [System.Net.HttpListener]::new()
            $Listener.Prefixes.Add($using:Prefix)
            $Listener.Start()
            try {
                $Context = $Listener.GetContext()
                $Body = [System.Text.Encoding]::UTF8.GetBytes('Renewal is not allowed for this certificate type')
                $Context.Response.StatusCode = 403
                $Context.Response.OutputStream.Write($Body, 0, $Body.Length)
                $Context.Response.Close()
            } finally {
                $Listener.Stop()
            }
        }

        try {
            # Give the listener a moment to start
            $Deadline = [DateTime]::UtcNow.AddSeconds(10)
            do {
                Start-Sleep -Milliseconds 100
                $Client = [System.Net.Sockets.TcpClient]::new()
                $Ready = $Client.ConnectAsync('127.0.0.1', $Port).Wait(200)
                $Client.Dispose()
            } until ($Ready -or [DateTime]::UtcNow -gt $Deadline)

            {
                Invoke-ESTmTLSRequest -Url $Prefix -Certificate $script:Certificate -Request 'csr'
            } | Should -Throw '*Status code: 403 (Forbidden)*Response: Renewal is not allowed for this certificate type*'
        } finally {
            $Server | Wait-Job -Timeout 10 | Out-Null
            $Server | Remove-Job -Force
        }
    }
}

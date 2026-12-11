BeforeAll {
    $ModuleRoot = "$PSScriptRoot\..\SCEPmanClient\"

    Import-Module "$ModuleRoot\SCEPmanClient.psm1" -Force

    $Key = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $Request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=mTLS Test', $Key, 'SHA256')
    $script:InMemoryCertificate = $Request.CreateSelfSigned([DateTimeOffset]::UtcNow, [DateTimeOffset]::UtcNow.AddDays(1))

    # Windows rejects in-memory keys for mTLS, so load the certificate through a PFX there, like a certificate from a file or the store
    $script:Certificate = If ($IsWindows) {
        [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($script:InMemoryCertificate.Export('Pfx'))
    } Else {
        $script:InMemoryCertificate
    }

    # Minimal one-shot HTTP server. Written in C# so it runs on a thread-pool thread without a PowerShell runspace,
    # and with socket timeouts so a failing test cannot hang the run.
    If (-not ('FakeEstServer' -as [Type])) {
        Add-Type -TypeDefinition @'
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

public static class FakeEstServer
{
    public static Task<string> RespondOnce(TcpListener listener, string statusLine, string body)
    {
        return Task.Run(() =>
        {
            using (TcpClient client = listener.AcceptTcpClient())
            {
                client.ReceiveTimeout = 10000;
                client.SendTimeout = 10000;
                NetworkStream stream = client.GetStream();
                StreamReader reader = new StreamReader(stream, Encoding.ASCII);

                string requestLine = reader.ReadLine();
                int contentLength = 0;
                string header;
                while (!string.IsNullOrEmpty(header = reader.ReadLine()))
                {
                    if (header.StartsWith("Content-Length:", System.StringComparison.OrdinalIgnoreCase))
                    {
                        contentLength = int.Parse(header.Substring(15).Trim());
                    }
                }
                char[] content = new char[contentLength];
                int read = 0;
                while (read < contentLength)
                {
                    int count = reader.Read(content, read, contentLength - read);
                    if (count <= 0) { break; }
                    read += count;
                }

                byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
                byte[] head = Encoding.ASCII.GetBytes(statusLine + "\r\nContent-Type: text/plain\r\nContent-Length: " + bodyBytes.Length + "\r\nConnection: close\r\n\r\n");
                stream.Write(head, 0, head.Length);
                stream.Write(bodyBytes, 0, bodyBytes.Length);
                stream.Flush();
                return requestLine;
            }
        });
    }
}
'@
    }

    Function Get-FreeTcpPort {
        $Listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $Listener.Start()
        $Port = $Listener.LocalEndpoint.Port
        $Listener.Stop()
        $Port
    }
}

Describe "Invoke-ESTmTLSRequest" {
    It "rejects a certificate whose private key exists only in memory on Windows" -Skip:(-not $IsWindows) {
        {
            Invoke-ESTmTLSRequest -Url "http://127.0.0.1:1" -Certificate $script:InMemoryCertificate -Request 'csr'
        } | Should -Throw "*private key of certificate $($script:InMemoryCertificate.Thumbprint) exists only in memory*-SaveToStore*"
    }

    It "reports the exception chain when no HTTP response is received" {
        $Port = Get-FreeTcpPort

        {
            Invoke-ESTmTLSRequest -Url "http://127.0.0.1:$Port" -Certificate $script:Certificate -Request 'csr'
        } | Should -Throw "*EST request to http://127.0.0.1:$Port/.well-known/est/simplereenroll failed without an HTTP response.*HttpRequestException*->*"
    }

    It "includes status code and response body for non-success responses" {
        $Listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $Listener.Start()
        $Port = $Listener.LocalEndpoint.Port

        try {
            $Server = [FakeEstServer]::RespondOnce($Listener, 'HTTP/1.1 403 Forbidden', 'Renewal is not allowed for this certificate type')

            {
                Invoke-ESTmTLSRequest -Url "http://127.0.0.1:$Port" -Certificate $script:Certificate -Request 'csr'
            } | Should -Throw '*Status code: 403 (Forbidden)*Response: Renewal is not allowed for this certificate type*'

            $Server.Wait(10000) | Should -BeTrue
            $Server.Result | Should -BeLike 'POST /.well-known/est/simplereenroll *'
        } finally {
            $Listener.Stop()
        }
    }
}

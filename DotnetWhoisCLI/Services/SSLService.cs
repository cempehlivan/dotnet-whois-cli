using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

public static class SSLService
{
    private static List<(string Key, string Value)> _rows = new List<(string Key, string Value)>();
   
    public static async Task GetSSLInfo(string domain, int port = 443, int timeoutMs = 5000)
    {
        try
        {
            var rows = new List<(string Key, string Value)>();

            using var client = new TcpClient();
            var cts = new CancellationTokenSource(timeoutMs);
            
            await (client.ConnectAsync(domain, port, cts.Token));
            

            using var ssl = new SslStream(client.GetStream(), false, (sender, cert, chain, errors) => true);
            ssl.AuthenticateAsClient(domain);

            var cert2 = new X509Certificate2(ssl.RemoteCertificate!);

            rows.Add(("Host", domain));
            rows.Add(("TLS", ssl.SslProtocol.ToString()));
            rows.Add(("Cipher", $"{ssl.CipherAlgorithm} ({ssl.CipherStrength} bit)"));

            rows.Add(("Subject", cert2.Subject));
            rows.Add(("Issuer", cert2.Issuer));
            rows.Add(("NotBefore", cert2.NotBefore.ToString("yyyy-MM-dd HH:mm:ss")));
            rows.Add(("NotAfter", cert2.NotAfter.ToString("yyyy-MM-dd HH:mm:ss")));
            rows.Add(("Thumbprint", cert2.Thumbprint ?? "-"));

            var san = GetSubjectAltNames(cert2);
            if (san.Count > 0)
                rows.Add(("SANs", string.Join(", ", san)));

            rows.Add(("ChainStatus", ssl.IsAuthenticated && ssl.IsEncrypted ? "OK" : "NotEncrypted/AuthFailed?"));


            _rows = rows;
        }
        catch
        {
        }
    }
    private static List<string> GetSubjectAltNames(X509Certificate2 cert)
    {
        var list = new List<string>();
        foreach (var ext in cert.Extensions)
        {
            if (ext.Oid?.Value == "2.5.29.17")
            {
                try
                {
                    string formatted = ext.Format(true);
                    foreach (var line in formatted.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        var s = line.Trim();
                        if (s.Contains("DNS Name=", StringComparison.OrdinalIgnoreCase))
                        {
                            var idx = s.IndexOf("DNS Name=", StringComparison.OrdinalIgnoreCase);
                            if (idx >= 0) list.Add(s[(idx + 9)..].Trim());
                        }
                        else if (s.StartsWith("DNS:", StringComparison.OrdinalIgnoreCase))
                        {
                            list.Add(s[4..].Trim());
                        }
                    }
                }
                catch
                {
                }
            }
        }
        return list;
    }
    public static void RenderTable()
    {
        if(_rows?.Any() == true)
        {
            Console.WriteLine("----- SSL/TLS Certificate -----");
            int keyWidth = Math.Max(6, _rows.Any() ? _rows.Max(r => r.Key.Length) : 6);
            int valWidth = Math.Max(10, _rows.Any() ? _rows.Max(r => (r.Value ?? "-").Length) : 10);
            int total = Math.Min(140, keyWidth + 3 + valWidth);
            string sep = new string('─', total);

            Console.WriteLine(sep);
            foreach (var (k, v) in _rows)
            {
                Console.WriteLine($"{k.PadRight(keyWidth)} │ {v}");
            }
            Console.WriteLine(sep);
        }
    }
}

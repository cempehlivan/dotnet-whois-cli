using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Services;

/// <summary>Connects with TLS and reports the certificate, negotiated parameters and real validation result.</summary>
public sealed class SslService
{
    private readonly TimeSpan _timeout;

    public SslService(TimeSpan timeout)
    {
        _timeout = timeout;
    }

    public Task<SslInfo> LookupAsync(string host, CancellationToken ct, int port = 443) =>
        AppInfo.WithTimeout(_timeout, ct, async token =>
        {
            using var client = new TcpClient();
            await client.ConnectAsync(host, port, token).ConfigureAwait(false);

            var policyErrors = SslPolicyErrors.None;
            var chainStatus = new List<string>();
            var chainSubjects = new List<string>();

            await using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = host,
                // Never reject here: the point is to *report* problems. Capture what the platform validator found.
                RemoteCertificateValidationCallback = (_, _, chain, errors) =>
                {
                    policyErrors = errors;
                    if (chain is not null)
                    {
                        chainStatus.AddRange(chain.ChainStatus
                            .Where(s => s.Status != X509ChainStatusFlags.NoError)
                            .Select(s => $"{s.Status}: {s.StatusInformation.Trim()}"));
                        chainSubjects.AddRange(chain.ChainElements.Select(e => e.Certificate.Subject));
                    }
                    return true;
                },
            };

            await ssl.AuthenticateAsClientAsync(options, token).ConfigureAwait(false);

            using var cert = ssl.RemoteCertificate is null
                ? throw new InvalidOperationException("Server did not present a certificate.")
                : new X509Certificate2(ssl.RemoteCertificate);

            var notAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            var info = new SslInfo
            {
                Host = host,
                Port = port,
                Protocol = FormatProtocol(ssl.SslProtocol),
                CipherSuite = SafeCipherSuite(ssl),
                Subject = cert.Subject,
                Issuer = cert.Issuer,
                NotBefore = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero),
                NotAfter = notAfter,
                DaysUntilExpiry = (int)Math.Floor((notAfter - DateTimeOffset.UtcNow).TotalDays),
                SerialNumber = cert.SerialNumber,
                Sha256Fingerprint = cert.GetCertHashString(HashAlgorithmName.SHA256),
                KeyAlgorithm = KeyAlgorithmName(cert),
                KeySize = KeySize(cert),
                SignatureAlgorithm = cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value,
                SubjectAltNames = GetSubjectAltNames(cert),
                Chain = chainSubjects,
                Valid = policyErrors == SslPolicyErrors.None,
            };

            if (policyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
                info.ValidationErrors.Add($"Certificate does not match host name '{host}'.");
            if (policyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
                info.ValidationErrors.Add("Certificate not available.");
            if (policyErrors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors))
                info.ValidationErrors.AddRange(chainStatus.Count > 0 ? chainStatus : ["Certificate chain could not be validated."]);

            return info;
        });

    /// <summary>Uses the typed SAN extension instead of parsing localized Format() output.</summary>
    internal static List<string> GetSubjectAltNames(X509Certificate2 cert)
    {
        var names = new List<string>();
        foreach (var ext in cert.Extensions.OfType<X509SubjectAlternativeNameExtension>())
        {
            names.AddRange(ext.EnumerateDnsNames());
            names.AddRange(ext.EnumerateIPAddresses().Select(ip => ip.ToString()));
        }
        return names.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string FormatProtocol(System.Security.Authentication.SslProtocols protocol) => protocol.ToString() switch
    {
        "Tls13" => "TLS 1.3",
        "Tls12" => "TLS 1.2",
        "Tls11" => "TLS 1.1",
        "Tls" => "TLS 1.0",
        var other => other,
    };

    private static string? SafeCipherSuite(SslStream ssl)
    {
        try { return ssl.NegotiatedCipherSuite.ToString(); }
        catch (NotSupportedException) { return null; }
    }

    private static string? KeyAlgorithmName(X509Certificate2 cert)
    {
        if (cert.GetRSAPublicKey() is { } rsa) { rsa.Dispose(); return "RSA"; }
        if (cert.GetECDsaPublicKey() is { } ec) { ec.Dispose(); return "ECDSA"; }
        return cert.PublicKey.Oid.FriendlyName ?? cert.PublicKey.Oid.Value;
    }

    private static int? KeySize(X509Certificate2 cert)
    {
        using var rsa = cert.GetRSAPublicKey();
        if (rsa is not null) return rsa.KeySize;
        using var ec = cert.GetECDsaPublicKey();
        return ec?.KeySize;
    }
}

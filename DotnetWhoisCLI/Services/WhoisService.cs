using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Services;

/// <summary>Sends a single query to a WHOIS server (port 43) and returns the response text.</summary>
public interface IWhoisTransport
{
    Task<string> QueryAsync(string server, string query, CancellationToken ct);
}

public sealed class TcpWhoisTransport : IWhoisTransport
{
    private const int MaxResponseBytes = 1024 * 1024;
    private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, throwOnInvalidBytes: true);

    public async Task<string> QueryAsync(string server, string query, CancellationToken ct)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(server, 43, ct).ConfigureAwait(false);
        await using var stream = client.GetStream();

        var request = Encoding.UTF8.GetBytes(query + "\r\n");
        await stream.WriteAsync(request, ct).ConfigureAwait(false);

        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaxResponseBytes)
                break;
        }

        return Decode(buffer.ToArray());
    }

    /// <summary>Most servers answer in UTF-8; some still use Latin-1.</summary>
    internal static string Decode(byte[] bytes)
    {
        try { return StrictUtf8.GetString(bytes); }
        catch (DecoderFallbackException) { return Encoding.Latin1.GetString(bytes); }
    }
}

/// <summary>
/// Port-43 WHOIS client. Finds the TLD's WHOIS server via IANA, queries the registry and then follows the
/// "Registrar WHOIS Server" referral for thin registries such as .com/.net.
/// </summary>
public sealed class WhoisService
{
    public const string IanaServer = "whois.iana.org";

    private static readonly Regex ReferRegex = new(@"^\s*(?:refer|whois):\s*(\S+)", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex RegistrarReferralRegex = new(@"^\s*(?:Registrar WHOIS Server|Whois Server|ReferralServer):\s*(\S+)", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private readonly IWhoisTransport _transport;
    private readonly FileCache _cache;
    private readonly TimeSpan _timeout;

    public WhoisService(IWhoisTransport transport, FileCache cache, TimeSpan timeout)
    {
        _transport = transport;
        _cache = cache;
        _timeout = timeout;
    }

    /// <summary>
    /// Queries WHOIS for a registrable domain. Returns the registry response first and, when available, the registrar's.
    /// Throws when not even the registry could be queried.
    /// </summary>
    public async Task<List<WhoisResponse>> LookupAsync(string domain, CancellationToken ct)
    {
        var tld = domain[(domain.LastIndexOf('.') + 1)..];
        var registryServer = await GetTldServerAsync(tld, ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"No WHOIS server is published for .{tld}.");

        var responses = new List<WhoisResponse>();
        var registryQuery = FormatQuery(registryServer, domain);
        var registryText = await QueryAsync(registryServer, registryQuery, ct).ConfigureAwait(false);
        responses.Add(new WhoisResponse(registryServer, registryQuery, registryText));

        var referral = ExtractRegistrarServer(registryText);
        if (referral is not null && !string.Equals(referral, registryServer, StringComparison.OrdinalIgnoreCase)
            && !WhoisParser.IsNotFound(registryText))
        {
            try
            {
                var registrarQuery = FormatQuery(referral, domain);
                var registrarText = await QueryAsync(referral, registrarQuery, ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(registrarText))
                    responses.Add(new WhoisResponse(referral, registrarQuery, registrarText));
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                responses.Add(new WhoisResponse(referral, domain, $"(registrar WHOIS query failed: {AppInfo.Describe(ex)})"));
            }
        }

        return responses;
    }

    private async Task<string?> GetTldServerAsync(string tld, CancellationToken ct)
    {
        var cached = await _cache.GetOrFetchAsync($"whois-server-{tld}", TimeSpan.FromDays(7), async token =>
        {
            var text = await QueryAsync(IanaServer, tld, token).ConfigureAwait(false);
            var server = ExtractIanaServer(text);
            // Cache "none" too, but as an explicit marker so an empty file is not mistaken for a failure.
            return server ?? "-";
        }, ct).ConfigureAwait(false);

        return cached is "-" or "" ? null : cached.Trim();
    }

    private Task<string> QueryAsync(string server, string query, CancellationToken ct) =>
        AppInfo.WithTimeout(_timeout, ct, token => _transport.QueryAsync(server, query, token));

    /// <summary>Some registries need a special query syntax to return full, English, punycode-aware output.</summary>
    internal static string FormatQuery(string server, string domain) => server.ToLowerInvariant() switch
    {
        "whois.denic.de" => $"-T dn,ace {domain}",
        "whois.jprs.jp" => $"{domain}/e",
        "whois.verisign-grs.com" or "whois.crsnic.net" => $"domain {domain}",
        _ => domain,
    };

    internal static string? ExtractIanaServer(string ianaResponse)
    {
        var match = ReferRegex.Match(ianaResponse);
        return match.Success ? CleanServer(match.Groups[1].Value) : null;
    }

    internal static string? ExtractRegistrarServer(string registryResponse)
    {
        foreach (Match match in RegistrarReferralRegex.Matches(registryResponse))
        {
            var server = CleanServer(match.Groups[1].Value);
            if (server is not null)
                return server;
        }
        return null;
    }

    private static string? CleanServer(string value)
    {
        var server = value.Trim();
        var scheme = server.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0) server = server[(scheme + 3)..];
        server = server.Split('/', ':')[0].Trim().TrimEnd('.').ToLowerInvariant();
        return server.Contains('.') ? server : null;
    }
}

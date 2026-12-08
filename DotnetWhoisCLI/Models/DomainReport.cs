namespace DotnetWhoisCLI.Models;

/// <summary>Everything collected for a single input domain.</summary>
public sealed class DomainReport
{
    /// <summary>The value the user typed.</summary>
    public required string Input { get; init; }

    /// <summary>Normalized host in ASCII (punycode) form, e.g. "www.example.com".</summary>
    public string? Host { get; set; }

    /// <summary>Unicode form of <see cref="Host"/> when it is an IDN.</summary>
    public string? HostUnicode { get; set; }

    /// <summary>Registrable domain (public suffix + one label) in ASCII form, e.g. "example.com".</summary>
    public string? Domain { get; set; }

    public RegistrationInfo? Registration { get; set; }

    /// <summary>WHOIS responses in query order (registry first, then registrar).</summary>
    public List<WhoisResponse>? Whois { get; set; }

    public DnsInfo? Dns { get; set; }
    public EmailSecurityInfo? Mail { get; set; }
    public List<IpInfo>? Ip { get; set; }
    public SslInfo? Ssl { get; set; }
    public HttpInfo? Http { get; set; }

    public List<Finding> Warnings { get; } = new();

    /// <summary>Section name → error message for sections that could not be completed.</summary>
    public Dictionary<string, string> Errors { get; } = new(StringComparer.Ordinal);

    public void AddError(string section, string message)
    {
        lock (Errors)
            Errors[section] = message;
    }
}

public enum Severity
{
    Info,
    Warning,
    Critical,
}

public sealed record Finding(string Section, Severity Severity, string Message);

public sealed class RegistrationInfo
{
    /// <summary>"rdap" or "whois".</summary>
    public required string Source { get; init; }
    public bool Registered { get; set; } = true;
    public string? Domain { get; set; }
    public string? Registrar { get; set; }
    public string? RegistrarIanaId { get; set; }
    public string? RegistrarUrl { get; set; }
    public string? AbuseEmail { get; set; }
    public List<string> Status { get; set; } = new();
    public DateTimeOffset? Created { get; set; }
    public DateTimeOffset? Updated { get; set; }
    public DateTimeOffset? Expires { get; set; }
    public int? DaysUntilExpiry { get; set; }
    public List<string> Nameservers { get; set; } = new();
    public bool? DnssecSigned { get; set; }

    /// <summary>Role (registrant, administrative, technical, ...) → display name.</summary>
    public Dictionary<string, string> Contacts { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>URLs that were queried to build this record.</summary>
    public List<string> Sources { get; set; } = new();
}

public sealed record WhoisResponse(string Server, string Query, string Text);

public sealed class DnsInfo
{
    public required string Resolver { get; init; }
    public List<DnsRecord> Records { get; set; } = new();

    /// <summary>Record type → error (e.g. "SERVFAIL", "timeout").</summary>
    public Dictionary<string, string> Errors { get; set; } = new(StringComparer.Ordinal);
}

public sealed record DnsRecord(string Name, string Type, uint Ttl, string Value);

public sealed class EmailSecurityInfo
{
    public List<string> Mx { get; set; } = new();
    public bool NullMx { get; set; }
    public string? Spf { get; set; }
    public string? SpfAll { get; set; }
    public int SpfRecordCount { get; set; }
    public string? Dmarc { get; set; }
    public string? DmarcPolicy { get; set; }
    public string? DmarcSubdomainPolicy { get; set; }
    public List<string> DmarcReportUris { get; set; } = new();

    /// <summary>DKIM selectors found among the commonly used ones that were probed.</summary>
    public List<string> DkimSelectors { get; set; } = new();
    public List<string> DkimSelectorsProbed { get; set; } = new();
}

public sealed class IpInfo
{
    public required string Address { get; init; }
    public string? ReverseDns { get; set; }
    public string? Asn { get; set; }
    public string? AsName { get; set; }
    public string? Prefix { get; set; }
    public string? Country { get; set; }
    public string? Registry { get; set; }
}

public sealed class SslInfo
{
    public required string Host { get; init; }
    public int Port { get; init; }
    public string? Protocol { get; set; }
    public string? CipherSuite { get; set; }
    public string? Subject { get; set; }
    public string? Issuer { get; set; }
    public DateTimeOffset NotBefore { get; set; }
    public DateTimeOffset NotAfter { get; set; }
    public int DaysUntilExpiry { get; set; }
    public string? SerialNumber { get; set; }
    public string? Sha256Fingerprint { get; set; }
    public string? KeyAlgorithm { get; set; }
    public int? KeySize { get; set; }
    public string? SignatureAlgorithm { get; set; }
    public List<string> SubjectAltNames { get; set; } = new();
    public List<string> Chain { get; set; } = new();

    /// <summary>True when the certificate validated against the OS trust store and matched the host.</summary>
    public bool Valid { get; set; }
    public List<string> ValidationErrors { get; set; } = new();
}

public sealed class HttpInfo
{
    public List<HttpHop> Redirects { get; set; } = new();
    public string? FinalUrl { get; set; }
    public int? FinalStatus { get; set; }
    public string? Server { get; set; }

    /// <summary>Set when https:// could not be fetched at all.</summary>
    public string? HttpsError { get; set; }

    /// <summary>Whether plain http:// redirects to https://. Null when it could not be determined.</summary>
    public bool? HttpRedirectsToHttps { get; set; }
    public string? HttpError { get; set; }

    /// <summary>Security header name → value (null when missing).</summary>
    public Dictionary<string, string?> SecurityHeaders { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed record HttpHop(string Url, int Status, string? Location);

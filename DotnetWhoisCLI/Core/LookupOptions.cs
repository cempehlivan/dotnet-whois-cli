using System.Net;

namespace DotnetWhoisCLI.Core;

[Flags]
public enum Sections
{
    None = 0,
    Whois = 1,
    Dns = 2,
    Mail = 4,
    Ip = 8,
    Ssl = 16,
    Http = 32,
    All = Whois | Dns | Mail | Ip | Ssl | Http,
}

public sealed record LookupOptions
{
    public Sections Sections { get; init; } = Sections.All;

    /// <summary>Always fetch and keep the raw WHOIS text (otherwise WHOIS is only used when RDAP is unavailable).</summary>
    public bool Raw { get; init; }

    /// <summary>Timeout for each individual network operation.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Warn when a domain or certificate expires within this many days.</summary>
    public int WarnDays { get; init; } = 30;

    /// <summary>DNS resolver to use; null means the system's configured resolver.</summary>
    public IPEndPoint? DnsServer { get; init; }

    public bool Has(Sections section) => (Sections & section) != 0;

    public static readonly IReadOnlyDictionary<string, Sections> SectionNames =
        new Dictionary<string, Sections>(StringComparer.OrdinalIgnoreCase)
        {
            ["whois"] = Sections.Whois,
            ["rdap"] = Sections.Whois,
            ["dns"] = Sections.Dns,
            ["mail"] = Sections.Mail,
            ["email"] = Sections.Mail,
            ["ip"] = Sections.Ip,
            ["ssl"] = Sections.Ssl,
            ["tls"] = Sections.Ssl,
            ["http"] = Sections.Http,
        };
}

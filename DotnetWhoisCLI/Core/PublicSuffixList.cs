using System.Globalization;

namespace DotnetWhoisCLI.Core;

/// <summary>
/// Finds the registrable domain of a host ("mail.google.com" → "google.com", "www.turkiye.gov.tr" → "turkiye.gov.tr")
/// using the ICANN section of the Public Suffix List (https://publicsuffix.org). Private-section entries such as
/// "github.io" are deliberately ignored: their "registrable domains" are not what a registry knows about.
/// </summary>
public sealed class PublicSuffixList
{
    public const string SourceUrl = "https://publicsuffix.org/list/public_suffix_list.dat";

    // Common second-level labels under ccTLDs, used only when the list itself cannot be loaded.
    private static readonly HashSet<string> FallbackSecondLevels = new(StringComparer.Ordinal)
    {
        "ac", "co", "com", "edu", "gen", "gov", "info", "int", "k12", "ltd", "me", "mil", "net", "nhs", "nom",
        "or", "org", "plc", "sch", "web", "biz", "bel", "av", "dr", "pol", "tv", "tel", "bbs", "ne", "go", "gob",
        "kep", "res", "per",
    };

    private readonly HashSet<string> _rules = new(StringComparer.Ordinal);
    private readonly HashSet<string> _wildcards = new(StringComparer.Ordinal);
    private readonly HashSet<string> _exceptions = new(StringComparer.Ordinal);

    /// <summary>True when built from real list data rather than the built-in heuristic.</summary>
    public bool IsLoaded { get; }

    private PublicSuffixList(bool loaded)
    {
        IsLoaded = loaded;
    }

    /// <summary>A list that only knows the built-in heuristic (used when the real list is unavailable).</summary>
    public static PublicSuffixList Fallback { get; } = new(false);

    public static PublicSuffixList Parse(string data)
    {
        var list = new PublicSuffixList(true);
        var idn = new IdnMapping();
        var inIcann = !data.Contains("===BEGIN ICANN DOMAINS===", StringComparison.Ordinal);

        foreach (var raw in data.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Contains("===BEGIN ICANN DOMAINS===", StringComparison.Ordinal)) { inIcann = true; continue; }
            if (line.Contains("===END ICANN DOMAINS===", StringComparison.Ordinal)) { inIcann = false; continue; }
            if (!inIcann || line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal))
                continue;

            var rule = line.Split(' ', '\t')[0];
            string ascii;
            try
            {
                ascii = rule.StartsWith('!') ? "!" + idn.GetAscii(rule[1..]) :
                        rule.StartsWith("*.", StringComparison.Ordinal) ? "*." + idn.GetAscii(rule[2..]) :
                        idn.GetAscii(rule);
            }
            catch (ArgumentException)
            {
                continue;
            }
            ascii = ascii.ToLowerInvariant();

            if (ascii.StartsWith('!')) list._exceptions.Add(ascii[1..]);
            else if (ascii.StartsWith("*.", StringComparison.Ordinal)) list._wildcards.Add(ascii[2..]);
            else list._rules.Add(ascii);
        }

        return list;
    }

    /// <summary>
    /// Returns the public suffix of an ASCII host. Hosts are expected to be lower-case punycode.
    /// </summary>
    public string GetPublicSuffix(string host)
    {
        var labels = host.Split('.');

        if (!IsLoaded)
        {
            if (labels.Length >= 3 && labels[^1].Length == 2 && FallbackSecondLevels.Contains(labels[^2]))
                return labels[^2] + "." + labels[^1];
            return labels[^1];
        }

        // Walk from the longest candidate to the shortest; the first match is the longest matching rule.
        for (var i = 0; i < labels.Length; i++)
        {
            var candidate = string.Join('.', labels, i, labels.Length - i);

            if (_exceptions.Contains(candidate))
                return string.Join('.', labels, i + 1, labels.Length - i - 1);

            if (_rules.Contains(candidate))
                return candidate;

            if (i + 1 < labels.Length)
            {
                var parent = string.Join('.', labels, i + 1, labels.Length - i - 1);
                if (_wildcards.Contains(parent))
                    return candidate;
            }
        }

        // Unlisted TLDs are treated as a single-label public suffix ("*" default rule).
        return labels[^1];
    }

    /// <summary>
    /// Returns the registrable domain (public suffix plus one label), or null when the host itself is a public suffix.
    /// </summary>
    public string? GetRegistrableDomain(string host)
    {
        var suffix = GetPublicSuffix(host);
        if (host.Length <= suffix.Length)
            return null;

        var rest = host[..^(suffix.Length + 1)];
        var lastDot = rest.LastIndexOf('.');
        return (lastDot < 0 ? rest : rest[(lastDot + 1)..]) + "." + suffix;
    }

    public static async Task<PublicSuffixList> LoadAsync(FileCache cache, HttpClient http, CancellationToken ct)
    {
        try
        {
            var data = await cache.GetOrFetchAsync("public_suffix_list.dat", TimeSpan.FromDays(7),
                token => http.GetStringAsync(SourceUrl, token), ct).ConfigureAwait(false);
            var list = Parse(data);
            return list._rules.Count > 100 ? list : Fallback;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return Fallback;
        }
    }
}

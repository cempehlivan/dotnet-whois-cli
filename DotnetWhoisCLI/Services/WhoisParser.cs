using System.Globalization;
using System.Text.RegularExpressions;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Services;

/// <summary>
/// Best-effort extraction of registration data from free-form WHOIS text. Used when a TLD has no RDAP service
/// (e.g. .tr). Handles the common "Key: value" layouts, dotted keys ("Created on....: x") and "** Section:" blocks.
/// </summary>
public static class WhoisParser
{
    private static readonly Regex KeyValue = new(@"^\s*([A-Za-z][A-Za-z0-9 /()_\-]*?)[\s.]*:\s*(.*?)\s*$", RegexOptions.CultureInvariant);

    private static readonly string[] NotFoundMarkers =
    [
        "no match for", "not found", "no data found", "no entries found", "no matching record", "status: free",
        "status: available", "is available for registration", "no such domain", "domain not found", "object does not exist",
        "the queried object does not exist", "no information available",
    ];

    private static readonly HashSet<string> RegistrarKeys = Keys("registrar", "registrar name", "sponsoring registrar", "registrar organization");
    private static readonly HashSet<string> CreatedKeys = Keys("creation date", "created", "created on", "created date", "registered on", "registered", "registration time", "registration date", "domain registration date", "domain create date", "record created");
    private static readonly HashSet<string> ExpiresKeys = Keys("registry expiry date", "registrar registration expiration date", "expiry date", "expiration date", "expires on", "expires", "expire date", "expiration time", "paid-till", "renewal date", "domain expiration date", "record expires on");
    private static readonly HashSet<string> UpdatedKeys = Keys("updated date", "last updated", "last updated on", "last modified", "changed", "last update", "modified", "domain last updated date");
    private static readonly HashSet<string> StatusKeys = Keys("domain status", "status", "state");
    private static readonly HashSet<string> NameserverKeys = Keys("name server", "name servers", "nameserver", "nameservers", "nserver", "dns", "host name");
    private static readonly HashSet<string> NameserverSections = Keys("domain servers", "name servers", "nameservers", "domain nameservers", "dns servers");
    private static readonly HashSet<string> RegistrarSections = Keys("registrar");
    private static readonly HashSet<string> RegistrantSections = Keys("registrant");

    private static readonly string[] DateFormats =
    [
        "yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", "yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd HH:mm:ss",
        "yyyy-MM-dd", "yyyy-MMM-dd", "dd-MMM-yyyy", "yyyy.MM.dd", "dd.MM.yyyy", "yyyy/MM/dd", "dd/MM/yyyy", "yyyyMMdd",
        "yyyy.MM.dd HH:mm:ss", "dd.MM.yyyy HH:mm:ss", "dd-MMM-yyyy HH:mm:ss", "yyyy-MM-dd HH:mm:ss 'CLST'",
    ];

    public static bool IsNotFound(string text)
    {
        // Only look at the first meaningful lines: legal footers often contain phrases like "not found".
        var head = string.Join('\n', text.Split('\n')
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith('%') && !l.StartsWith('#'))
            .Take(6)).ToLowerInvariant();
        return NotFoundMarkers.Any(m => head.Contains(m, StringComparison.Ordinal));
    }

    /// <summary>Parses one or more WHOIS responses (registry, then registrar) into a single record.</summary>
    public static RegistrationInfo Parse(string domain, IReadOnlyList<WhoisResponse> responses)
    {
        var info = new RegistrationInfo { Source = "whois", Domain = domain };
        var registryText = responses.Count > 0 ? responses[0].Text : "";

        if (IsNotFound(registryText))
        {
            info.Registered = false;
            return info;
        }

        foreach (var response in responses)
        {
            info.Sources.Add($"whois://{response.Server}");
            ParseInto(info, response.Text);
        }

        info.Status = info.Status.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        info.Nameservers = info.Nameservers.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return info;
    }

    private static void ParseInto(RegistrationInfo info, string text)
    {
        var section = "";
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('%') || trimmed.StartsWith('#') || trimmed.StartsWith(">>>", StringComparison.Ordinal))
                continue;

            // "** Domain Servers:" (nic.tr) or "[Registrar]" style headings.
            if (trimmed.StartsWith("**", StringComparison.Ordinal) || (trimmed.StartsWith('[') && trimmed.EndsWith(']')))
            {
                section = Normalize(trimmed.Trim('*', '[', ']', ':', ' '));
                continue;
            }

            var match = KeyValue.Match(line);
            if (!match.Success || trimmed.Contains("://", StringComparison.Ordinal) && match.Groups[1].Value.Length > 40)
            {
                // Lines inside a name server block are often just "ns1.example.com 1.2.3.4".
                if (NameserverSections.Contains(section))
                    AddNameserver(info, trimmed);
                continue;
            }

            var key = Normalize(match.Groups[1].Value);
            var value = match.Groups[2].Value.Trim();

            if (value.Length == 0)
            {
                // A "Name Servers:" line followed by indented values starts a block.
                if (NameserverKeys.Contains(key) || NameserverSections.Contains(key))
                    section = "name servers";
                else if (RegistrarSections.Contains(key) || RegistrantSections.Contains(key))
                    section = key;
                continue;
            }

            if (RegistrarKeys.Contains(key) || (RegistrarSections.Contains(section) && key is "organization name" or "name"))
                info.Registrar ??= value;
            else if (key is "registrar iana id")
                info.RegistrarIanaId ??= value;
            else if (key is "registrar url" or "referral url")
                info.RegistrarUrl ??= value;
            else if (key is "registrar abuse contact email")
                info.AbuseEmail ??= value;
            else if (CreatedKeys.Contains(key))
                info.Created ??= ParseDate(value);
            else if (ExpiresKeys.Contains(key))
                info.Expires ??= ParseDate(value);
            else if (UpdatedKeys.Contains(key))
                info.Updated ??= ParseDate(value);
            else if (StatusKeys.Contains(key))
                info.Status.Add(value.Split(' ')[0]);
            else if (NameserverKeys.Contains(key))
                AddNameserver(info, value);
            else if (key is "dnssec")
                info.DnssecSigned ??= !value.StartsWith("unsigned", StringComparison.OrdinalIgnoreCase) && !value.Equals("no", StringComparison.OrdinalIgnoreCase);
            else if (key is "registrant organization" or "registrant name" or "registrant" || (RegistrantSections.Contains(section) && key is "organization" or "name"))
                info.Contacts.TryAdd("registrant", value);
        }

        // nic.tr lists the registrant organisation on the first line after "** Registrant:".
        if (!info.Contacts.ContainsKey("registrant"))
        {
            var m = Regex.Match(text, @"\*\*\s*Registrant:\s*\r?\n\s*(.+)", RegexOptions.CultureInvariant);
            if (m.Success && !m.Groups[1].Value.Contains(':'))
                info.Contacts["registrant"] = m.Groups[1].Value.Trim();
        }
    }

    private static void AddNameserver(RegistrationInfo info, string value)
    {
        var host = value.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.TrimEnd('.');
        if (host is not null && host.Contains('.') && !System.Net.IPAddress.TryParse(host, out _))
            info.Nameservers.Add(host.ToLowerInvariant());
    }

    internal static DateTimeOffset? ParseDate(string value)
    {
        var text = value.Trim().TrimEnd('.').Trim();
        // Drop trailing annotations such as "2027-06-06 (YYYY-MM-DD)" or "2027-01-01T00:00:00Z UTC".
        var paren = text.IndexOf(" (", StringComparison.Ordinal);
        if (paren > 0) text = text[..paren];
        if (text.EndsWith(" UTC", StringComparison.OrdinalIgnoreCase)) text = text[..^4];

        const DateTimeStyles styles = DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal | DateTimeStyles.AllowWhiteSpaces;
        if (DateTimeOffset.TryParseExact(text, DateFormats, CultureInfo.InvariantCulture, styles, out var exact))
            return exact;
        if (DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, styles, out var loose))
            return loose;
        return null;
    }

    private static string Normalize(string key) =>
        Regex.Replace(key.Trim().Trim('.').ToLowerInvariant(), @"\s+", " ");

    private static HashSet<string> Keys(params string[] keys) => new(keys, StringComparer.Ordinal);
}

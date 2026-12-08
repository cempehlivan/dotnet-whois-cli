using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Services;

/// <summary>Thrown when the TLD has no RDAP service in the IANA bootstrap registry.</summary>
public sealed class RdapNotSupportedException(string tld) : Exception($"No RDAP service is published for .{tld}.");

/// <summary>
/// RDAP (RFC 9082/9083) client. Uses the IANA bootstrap file (cached for a day) to find the registry's RDAP base URL,
/// then follows the registry's "related" link to the registrar's RDAP server for richer contact data.
/// </summary>
public sealed class RdapService
{
    public const string BootstrapUrl = "https://data.iana.org/rdap/dns.json";

    private readonly HttpClient _http;
    private readonly FileCache _cache;
    private readonly TimeSpan _timeout;

    public RdapService(HttpClient http, FileCache cache, TimeSpan timeout)
    {
        _http = http;
        _cache = cache;
        _timeout = timeout;
    }

    public async Task<RegistrationInfo> LookupAsync(string domain, CancellationToken ct)
    {
        var baseUrl = await FindBaseUrlAsync(domain, ct).ConfigureAwait(false);
        var registryUrl = baseUrl.TrimEnd('/') + "/domain/" + domain;

        var (status, registry) = await GetDomainAsync(registryUrl, ct).ConfigureAwait(false);
        if (status == HttpStatusCode.NotFound)
            return new RegistrationInfo { Source = "rdap", Domain = domain, Registered = false, Sources = { registryUrl } };
        if (registry is null)
            throw new HttpRequestException($"RDAP server returned {(int)status} {status} for {registryUrl}.");

        var info = ToRegistration(registry, domain);
        info.Sources.Add(registryUrl);

        var registrarUrl = registry.Links?
            .FirstOrDefault(l => string.Equals(l.Rel, "related", StringComparison.OrdinalIgnoreCase)
                && l.Href is not null
                && l.Href.Contains("/domain/", StringComparison.OrdinalIgnoreCase)
                && (l.Type is null || l.Type.Contains("rdap", StringComparison.OrdinalIgnoreCase))
                && !string.Equals(l.Href.TrimEnd('/'), registryUrl, StringComparison.OrdinalIgnoreCase))
            ?.Href;

        if (registrarUrl is not null)
        {
            try
            {
                var (_, registrar) = await GetDomainAsync(registrarUrl, ct).ConfigureAwait(false);
                if (registrar is not null)
                {
                    Merge(info, ToRegistration(registrar, domain));
                    info.Sources.Add(registrarUrl);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                // The registry data is still useful on its own; registrar RDAP servers are often slow or rate-limited.
            }
        }

        return info;
    }

    internal async Task<string> FindBaseUrlAsync(string domain, CancellationToken ct)
    {
        var json = await _cache.GetOrFetchAsync("rdap-dns.json", TimeSpan.FromDays(1),
            token => AppInfo.WithTimeout(_timeout, token, t => _http.GetStringAsync(BootstrapUrl, t)), ct).ConfigureAwait(false);

        var bootstrap = JsonSerializer.Deserialize(json, RdapJsonContext.Default.IanaBootstrap);
        var labels = domain.Split('.');

        // RFC 9224: use the longest matching label sequence ("com.tr" before "tr").
        for (var i = 1; i < labels.Length; i++)
        {
            var suffix = string.Join('.', labels, i, labels.Length - i);
            foreach (var service in bootstrap?.Services ?? [])
            {
                if (service.Count >= 2 && service[0].Any(s => string.Equals(s, suffix, StringComparison.OrdinalIgnoreCase)))
                {
                    var url = service[1].FirstOrDefault(u => u.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) ?? service[1].FirstOrDefault();
                    if (url is not null)
                        return url;
                }
            }
        }

        throw new RdapNotSupportedException(labels[^1]);
    }

    private Task<(HttpStatusCode, RdapDomain?)> GetDomainAsync(string url, CancellationToken ct) =>
        AppInfo.WithTimeout(_timeout, ct, async token =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Accept.ParseAdd("application/rdap+json");
            request.Headers.Accept.ParseAdd("application/json;q=0.9");
            using var response = await _http.SendAsync(request, token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return (response.StatusCode, (RdapDomain?)null);

            await using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
            var domain = await JsonSerializer.DeserializeAsync(stream, RdapJsonContext.Default.RdapDomain, token).ConfigureAwait(false);
            return (response.StatusCode, domain);
        });

    internal static RegistrationInfo ToRegistration(RdapDomain rdap, string domain)
    {
        var info = new RegistrationInfo
        {
            Source = "rdap",
            Domain = rdap.LdhName?.ToLowerInvariant() ?? domain,
            Status = rdap.Status?.ToList() ?? [],
            Created = FindEvent(rdap.Events, "registration"),
            Expires = FindEvent(rdap.Events, "expiration"),
            Updated = FindEvent(rdap.Events, "last changed", "last-changed", "last update"),
            Nameservers = rdap.Nameservers?
                .Select(ns => ns.LdhName ?? ns.UnicodeName)
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .Select(s => s!.ToLowerInvariant())
                .Distinct()
                .ToList() ?? [],
            DnssecSigned = rdap.SecureDns?.DelegationSigned,
        };

        var registrar = FindEntity(rdap.Entities, "registrar");
        if (registrar is not null)
        {
            info.Registrar = Vcard.Get(registrar.VcardArray, "fn") ?? Vcard.Get(registrar.VcardArray, "org");
            info.RegistrarIanaId = registrar.PublicIds?.FirstOrDefault(p => p.Type?.Contains("IANA", StringComparison.OrdinalIgnoreCase) == true)?.Identifier;
            info.RegistrarUrl = registrar.Links?.FirstOrDefault(l => l.Rel is "about" or "self" && l.Href?.StartsWith("http", StringComparison.Ordinal) == true
                && !l.Href.Contains("rdap", StringComparison.OrdinalIgnoreCase))?.Href;
            info.AbuseEmail = Vcard.Get(FindEntity(registrar.Entities, "abuse")?.VcardArray, "email");
        }

        foreach (var role in new[] { "registrant", "administrative", "technical", "billing" })
        {
            var entity = FindEntity(rdap.Entities, role);
            if (entity is null) continue;
            var name = Vcard.Get(entity.VcardArray, "org") ?? Vcard.Get(entity.VcardArray, "fn");
            if (!string.IsNullOrWhiteSpace(name))
                info.Contacts[role] = name;
            else if (!string.IsNullOrWhiteSpace(entity.Handle))
                info.Contacts[role] = entity.Handle;
        }

        return info;
    }

    /// <summary>Fills gaps in the registry record with registrar data; registry values win when both exist.</summary>
    internal static void Merge(RegistrationInfo target, RegistrationInfo registrar)
    {
        target.Registrar ??= registrar.Registrar;
        target.RegistrarIanaId ??= registrar.RegistrarIanaId;
        target.RegistrarUrl ??= registrar.RegistrarUrl;
        target.AbuseEmail ??= registrar.AbuseEmail;
        target.Created ??= registrar.Created;
        target.Updated ??= registrar.Updated;
        target.Expires ??= registrar.Expires;
        target.DnssecSigned ??= registrar.DnssecSigned;
        if (target.Nameservers.Count == 0) target.Nameservers = registrar.Nameservers;
        foreach (var (role, name) in registrar.Contacts)
        {
            // Registrars usually hold the real (often redacted) contact data; prefer it over registry handles.
            if (!target.Contacts.TryGetValue(role, out var existing) || IsRedacted(existing))
                target.Contacts[role] = name;
        }
    }

    private static bool IsRedacted(string value) => value.Contains("REDACTED", StringComparison.OrdinalIgnoreCase);

    private static DateTimeOffset? FindEvent(List<RdapEvent>? events, params string[] actions)
    {
        var date = events?.FirstOrDefault(e => actions.Any(a => string.Equals(e.EventAction, a, StringComparison.OrdinalIgnoreCase)))?.EventDate;
        return date is not null && DateTimeOffset.TryParse(date, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed)
            ? parsed
            : null;
    }

    private static RdapEntity? FindEntity(List<RdapEntity>? entities, string role) =>
        entities?.FirstOrDefault(e => e.Roles?.Any(r => string.Equals(r, role, StringComparison.OrdinalIgnoreCase)) == true);
}

internal static class Vcard
{
    /// <summary>Reads a property (fn, org, email, ...) from a jCard array: ["vcard", [["fn", {}, "text", "Name"], ...]].</summary>
    public static string? Get(JsonElement? vcardArray, string property)
    {
        if (vcardArray is not { ValueKind: JsonValueKind.Array } card || card.GetArrayLength() < 2)
            return null;
        var props = card[1];
        if (props.ValueKind != JsonValueKind.Array)
            return null;

        foreach (var prop in props.EnumerateArray())
        {
            if (prop.ValueKind != JsonValueKind.Array || prop.GetArrayLength() < 4)
                continue;
            if (!string.Equals(prop[0].GetString(), property, StringComparison.OrdinalIgnoreCase))
                continue;

            var value = prop[3];
            var text = value.ValueKind switch
            {
                JsonValueKind.String => value.GetString(),
                JsonValueKind.Array => string.Join(", ", value.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()).Where(s => !string.IsNullOrWhiteSpace(s))),
                _ => null,
            };
            if (!string.IsNullOrWhiteSpace(text))
                return text.Trim();
        }
        return null;
    }
}

/// <summary>Source-generated metadata so RDAP parsing works under Native AOT / trimming (no reflection).</summary>
[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true, ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true)]
[JsonSerializable(typeof(IanaBootstrap))]
[JsonSerializable(typeof(RdapDomain))]
internal sealed partial class RdapJsonContext : JsonSerializerContext
{
}

internal sealed class IanaBootstrap
{
    [JsonPropertyName("services")] public List<List<List<string>>>? Services { get; set; }
}

internal sealed class RdapDomain
{
    public string? LdhName { get; set; }
    public string? UnicodeName { get; set; }
    public string? Handle { get; set; }
    public List<string>? Status { get; set; }
    public List<RdapEvent>? Events { get; set; }
    public List<RdapEntity>? Entities { get; set; }
    public List<RdapNameserver>? Nameservers { get; set; }
    public RdapSecureDns? SecureDns { get; set; }
    public List<RdapLink>? Links { get; set; }
}

internal sealed class RdapEvent
{
    public string? EventAction { get; set; }
    public string? EventDate { get; set; }
}

internal sealed class RdapEntity
{
    public string? Handle { get; set; }
    public List<string>? Roles { get; set; }
    public JsonElement? VcardArray { get; set; }
    public List<RdapEntity>? Entities { get; set; }
    public List<RdapPublicId>? PublicIds { get; set; }
    public List<RdapLink>? Links { get; set; }
}

internal sealed class RdapPublicId
{
    public string? Type { get; set; }
    public string? Identifier { get; set; }
}

internal sealed class RdapNameserver
{
    public string? LdhName { get; set; }
    public string? UnicodeName { get; set; }
}

internal sealed class RdapSecureDns
{
    public bool? DelegationSigned { get; set; }
}

internal sealed class RdapLink
{
    public string? Rel { get; set; }
    public string? Href { get; set; }
    public string? Type { get; set; }
}

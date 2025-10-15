using System.Globalization;
using System.Net.Http.Json;
using System.Text.Json;

namespace DotnetWhoisCLI.Services
{
    public class RDAPService
    {
        public static async Task<RdapDomain> GetDomainRDAPInfo(string domain)
        {
            try
            {
                var idn = new IdnMapping();

                string? domainAscii = idn.GetAscii(domain);

                if (string.IsNullOrWhiteSpace(domainAscii))
                    return null;

                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
                http.DefaultRequestHeaders.UserAgent.ParseAdd("DotnetWhoisCLI");

                string tld = GetTld(domainAscii);

                if (tld is null)
                    return null;

                string? rdapBase = await TryGetRdapBaseForTldAsync(http, tld, cts.Token);

                if (rdapBase is null)
                    return null;

                RdapDomain rdap = await TryGetDomainRdapAsync(http, rdapBase, domainAscii, cts.Token);

                if (rdap is null)
                    return null;

                return rdap;
            }
            catch
            {
                return null;
            }
        }

        static string? GetTld(string domain)
        {
            var lastDot = domain.LastIndexOf('.');
            return lastDot < 0 ? null : domain[(lastDot + 1)..].ToLowerInvariant();
        }

        static async Task<string?> TryGetRdapBaseForTldAsync(HttpClient http, string tld, CancellationToken ct)
        {
            try
            {
                var bootstrap = await http.GetFromJsonAsync<IanaDnsBootstrap>("https://data.iana.org/rdap/dns.json", ct);
                if (bootstrap?.services is null) return null;

                foreach (var service in bootstrap.services)
                {
                    if (service.Count >= 2)
                    {
                        var tlds = service[0];
                        var urls = service[1];
                        if (tlds.Any(s => string.Equals(s, tld, StringComparison.OrdinalIgnoreCase)))
                        {
                            return urls.FirstOrDefault();
                        }
                    }
                }
            }
            catch
            {
            }
            return null;
        }

        static async Task<RdapDomain?> TryGetDomainRdapAsync(HttpClient http, string rdapBase, string domain, CancellationToken ct)
        {
            try
            {
                var url = rdapBase.TrimEnd('/') + "/domain/" + domain;
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Accept.ParseAdd("application/rdap+json, application/json;q=0.9, */*;q=0.1");
                var resp = await http.SendAsync(req, ct);
                if (!resp.IsSuccessStatusCode) return null;

                var json = await resp.Content.ReadAsStringAsync(ct);

                var obj = JsonSerializer.Deserialize<RdapDomain>(json, new JsonSerializerOptions
                {
                    ReadCommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true
                });
                return obj;
            }
            catch
            {
                return null;
            }
        }

        public static void PrintRdapSummary(RdapDomain rdap)
        {

            var rows = new List<(string, string?)>
            {
                ("Domain", rdap.ldhName ?? rdap.handle ?? "-"),
                ("Status", rdap.status is { Count: > 0 } ? string.Join(", ", rdap.status) : "-")
            };

            var registrarName = rdap.entities?
                .FirstOrDefault(e => e.roles?.Any(r => r.Equals("registrar", StringComparison.OrdinalIgnoreCase)) == true)?
                .vcardArray?.ExtractOrgOrFn();

            if (!string.IsNullOrWhiteSpace(registrarName))
                rows.Add(("Registrar", registrarName));

            string? created = rdap.events?.FirstOrDefault(e => string.Equals(e.eventAction, "registration", StringComparison.OrdinalIgnoreCase))?.eventDate;
            string? expires = rdap.events?.FirstOrDefault(e => string.Equals(e.eventAction, "expiration", StringComparison.OrdinalIgnoreCase))?.eventDate;

            string? updated = rdap.events?
                .FirstOrDefault(e =>
                    string.Equals(e.eventAction, "last changed", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.eventAction, "last-changed", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.eventAction, "last update of RDAP database", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.eventAction, "last update", StringComparison.OrdinalIgnoreCase))
                ?.eventDate;

            rows.Add(("Created", created ?? "-"));
            rows.Add(("Expires", expires ?? "-"));
            rows.Add(("Updated", updated ?? "-"));

            if (rdap.nameservers is { Count: > 0 })
                foreach (var ns in rdap.nameservers.Select(ns => ns.ldhName ?? ns.handle).Where(s => !string.IsNullOrWhiteSpace(s)))
                {
                    rows.Add(("Nameservers", ns));
                }
            else
                rows.Add(("Nameservers", "-"));

            if (rdap.secureDNS is not null)
                rows.Add(("DNSSEC", (rdap.secureDNS.delegationSigned ?? false) ? "signed" : "unsigned"));

            foreach (var roleKey in new[] { "registrant", "administrative", "technical" })
            {
                var ent = rdap.entities?.FirstOrDefault(e => e.roles?.Any(r => r.Equals(roleKey, StringComparison.OrdinalIgnoreCase)) == true);
                if (ent is not null)
                {
                    var display = ent.vcardArray?.ExtractOrgOrFn();
                    rows.Add((CultureInfo.InvariantCulture.TextInfo.ToTitleCase(roleKey), string.IsNullOrWhiteSpace(display) ? ent.handle : display));
                }
            }

            Console.WriteLine("----- Whois Information -----");
            RenderTable(rows);
        }

        static void RenderTable(List<(string Key, string? Value)> rows)
        {
            int keyWidth = Math.Max(8, rows.Max(r => r.Key.Length));
            int valWidth = Math.Max(10, rows.Max(r => (r.Value ?? "-").Length));
            string sep = new string('─', Math.Min(120, keyWidth + 3 + valWidth));

            Console.WriteLine(sep);
            foreach (var (k, v) in rows)
            {
                Console.WriteLine($"{k.PadRight(keyWidth)} │ {(v ?? "-")}");
            }
            Console.WriteLine(sep);
        }
    }

    public sealed class IanaDnsBootstrap
    {
        public List<List<List<string>>> services { get; set; } = new();
        public string? publication { get; set; }
    }

    public sealed class RdapDomain
    {
        public string? objectClassName { get; set; }
        public string? handle { get; set; }
        public string? ldhName { get; set; }
        public List<string>? status { get; set; }
        public List<RdapEvent>? events { get; set; }
        public List<RdapEntity>? entities { get; set; }
        public List<RdapNameserver>? nameservers { get; set; }
        public RdapSecureDNS? secureDNS { get; set; }
    }

    public sealed class RdapEvent
    {
        public string? eventAction { get; set; }
        public string? eventDate { get; set; }
    }

    public sealed class RdapEntity
    {
        public string? objectClassName { get; set; }
        public string? handle { get; set; }
        public List<string>? roles { get; set; }
        public object? vcardArray { get; set; }
    }

    public sealed class RdapNameserver
    {
        public string? ldhName { get; set; }
        public string? handle { get; set; }
    }

    public sealed class RdapSecureDNS
    {
        public bool? delegationSigned { get; set; }
    }

    public static class VcardHelper
    {
        public static string? ExtractOrgOrFn(this object? vcardArray)
        {
            try
            {
                if (vcardArray is not JsonElement el) return null;
                if (el.ValueKind != JsonValueKind.Array) return null;
                if (el.GetArrayLength() < 2) return null;
                var arr = el[1]; 
                if (arr.ValueKind != JsonValueKind.Array) return null;

                string? fn = null;
                string? org = null;

                foreach (var item in arr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Array) continue;
                    if (item.GetArrayLength() < 4) continue;
                    var key = item[0].GetString();
                    var val = item[3].ToString();
                    if (string.Equals(key, "org", StringComparison.OrdinalIgnoreCase))
                        org = val;
                    else if (string.Equals(key, "fn", StringComparison.OrdinalIgnoreCase))
                        fn = val;
                }
                return org ?? fn;
            }
            catch
            {
                return null;
            }
        }
    }

}

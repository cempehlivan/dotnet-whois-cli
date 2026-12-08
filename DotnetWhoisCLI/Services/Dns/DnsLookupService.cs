using System.Net;
using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Services.Dns;

/// <summary>Collects the DNS records shown in the report, plus e-mail security and IP/ASN information.</summary>
public sealed class DnsLookupService
{
    private static readonly DnsType[] DomainTypes = [DnsType.A, DnsType.AAAA, DnsType.CNAME, DnsType.MX, DnsType.NS, DnsType.SOA, DnsType.TXT, DnsType.CAA, DnsType.DS];
    private static readonly DnsType[] HostTypes = [DnsType.A, DnsType.AAAA, DnsType.CNAME];
    private static readonly string[] TypeOrder = ["CNAME", "A", "AAAA", "NS", "SOA", "MX", "TXT", "CAA", "DS"];

    internal static readonly string[] CommonDkimSelectors = ["default", "google", "selector1", "selector2", "k1", "s1", "s2", "dkim", "mail"];

    private readonly DnsResolver _resolver;

    public DnsLookupService(DnsResolver resolver)
    {
        _resolver = resolver;
    }

    public string ResolverName => _resolver.Server.ToString();

    /// <summary>Records for the registrable domain, plus A/AAAA/CNAME for the host when it is a sub-domain (e.g. www).</summary>
    public async Task<DnsInfo> LookupAsync(string domain, string host, CancellationToken ct)
    {
        var info = new DnsInfo { Resolver = ResolverName };

        var queries = DomainTypes.Select(t => (Name: domain, Type: t)).ToList();
        if (!string.Equals(domain, host, StringComparison.Ordinal))
            queries.AddRange(HostTypes.Select(t => (Name: host, Type: t)));

        var results = await Task.WhenAll(queries.Select(async q =>
        {
            try
            {
                return (q, Records: await _resolver.QueryAsync(q.Name, q.Type, ct).ConfigureAwait(false), Error: (string?)null);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                return (q, Records: (IReadOnlyList<DnsRecord>)[], Error: AppInfo.Describe(ex));
            }
        })).ConfigureAwait(false);

        foreach (var (q, _, error) in results.Where(r => r.Error is not null))
            info.Errors[q.Name == domain ? q.Type.ToString() : $"{q.Type} ({q.Name})"] = error!;

        // An A query for a CNAME'd name also returns the CNAME chain; de-duplicate across queries.
        info.Records = results
            .SelectMany(r => r.Records)
            .DistinctBy(r => (r.Name.ToLowerInvariant(), r.Type, r.Value))
            .OrderBy(r => r.Name == domain ? 0 : 1)
            .ThenBy(r => Array.IndexOf(TypeOrder, r.Type) is var i && i >= 0 ? i : TypeOrder.Length)
            .ThenBy(r => r.Value, StringComparer.Ordinal)
            .ToList();

        return info;
    }

    public async Task<EmailSecurityInfo> LookupMailAsync(string domain, CancellationToken ct)
    {
        var mxTask = _resolver.QueryAsync(domain, DnsType.MX, ct);
        var txtTask = _resolver.QueryAsync(domain, DnsType.TXT, ct);
        var dmarcTask = SafeTxtAsync($"_dmarc.{domain}", ct);
        var dkimTasks = CommonDkimSelectors.Select(async s => (Selector: s, Records: await SafeTxtAsync($"{s}._domainkey.{domain}", ct).ConfigureAwait(false))).ToList();

        var mx = await mxTask.ConfigureAwait(false);
        var txt = await txtTask.ConfigureAwait(false);
        var dmarc = await dmarcTask.ConfigureAwait(false);
        var dkim = await Task.WhenAll(dkimTasks).ConfigureAwait(false);

        return EmailSecurityAnalyzer.Analyze(
            mx.Where(r => r.Type == "MX").Select(r => r.Value),
            txt.Where(r => r.Type == "TXT").Select(r => r.Value),
            dmarc,
            dkim.Where(d => d.Records.Any(v => v.Contains("p=", StringComparison.OrdinalIgnoreCase))).Select(d => d.Selector),
            CommonDkimSelectors);
    }

    public async Task<List<IpInfo>> LookupIpsAsync(string host, int max, CancellationToken ct)
    {
        var a = _resolver.QueryAsync(host, DnsType.A, ct);
        var aaaa = _resolver.QueryAsync(host, DnsType.AAAA, ct);
        var records = (await a.ConfigureAwait(false)).Concat(await aaaa.ConfigureAwait(false));

        var addresses = records
            .Where(r => r.Type is "A" or "AAAA")
            .Select(r => IPAddress.Parse(r.Value))
            .Distinct()
            .Take(max)
            .ToList();

        return (await Task.WhenAll(addresses.Select(ip => LookupIpAsync(ip, ct))).ConfigureAwait(false)).ToList();
    }

    /// <summary>Reverse DNS plus origin ASN data from Team Cymru's DNS interface (origin.asn.cymru.com).</summary>
    private async Task<IpInfo> LookupIpAsync(IPAddress ip, CancellationToken ct)
    {
        var info = new IpInfo { Address = ip.ToString() };
        var reverse = DnsResolver.ReverseName(ip);
        var cymruZone = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "origin.asn.cymru.com" : "origin6.asn.cymru.com";
        var cymruName = reverse[..reverse.LastIndexOf('.', reverse.LastIndexOf('.') - 1)] + "." + cymruZone;

        var ptrTask = SafeQueryAsync(reverse, DnsType.PTR, ct);
        var originTask = SafeTxtAsync(cymruName, ct);

        info.ReverseDns = (await ptrTask.ConfigureAwait(false)).FirstOrDefault(r => r.Type == "PTR")?.Value;

        // "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"
        var origin = (await originTask.ConfigureAwait(false)).FirstOrDefault();
        if (origin is not null)
        {
            var parts = origin.Split('|').Select(p => p.Trim()).ToArray();
            info.Asn = parts.ElementAtOrDefault(0)?.Split(' ')[0];
            info.Prefix = parts.ElementAtOrDefault(1);
            info.Country = parts.ElementAtOrDefault(2);
            info.Registry = parts.ElementAtOrDefault(3)?.ToUpperInvariant();

            if (!string.IsNullOrEmpty(info.Asn))
            {
                // "15169 | US | arin | 2000-03-30 | GOOGLE, US"
                var asText = (await SafeTxtAsync($"AS{info.Asn}.asn.cymru.com", ct).ConfigureAwait(false)).FirstOrDefault();
                info.AsName = asText?.Split('|').LastOrDefault()?.Trim();
            }
        }

        return info;
    }

    private async Task<IReadOnlyList<string>> SafeTxtAsync(string name, CancellationToken ct) =>
        (await SafeQueryAsync(name, DnsType.TXT, ct).ConfigureAwait(false))
            .Where(r => r.Type == "TXT")
            .Select(r => r.Value)
            .ToList();

    private async Task<IReadOnlyList<DnsRecord>> SafeQueryAsync(string name, DnsType type, CancellationToken ct)
    {
        try
        {
            return await _resolver.QueryAsync(name, type, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return [];
        }
    }
}

public static class EmailSecurityAnalyzer
{
    public static EmailSecurityInfo Analyze(
        IEnumerable<string> mx, IEnumerable<string> txt, IEnumerable<string> dmarcTxt,
        IEnumerable<string> dkimSelectorsFound, IEnumerable<string> dkimSelectorsProbed)
    {
        var info = new EmailSecurityInfo
        {
            Mx = mx.OrderBy(m => int.TryParse(m.Split(' ')[0], out var p) ? p : int.MaxValue).ToList(),
            DkimSelectors = dkimSelectorsFound.ToList(),
            DkimSelectorsProbed = dkimSelectorsProbed.ToList(),
        };

        // RFC 7505 "null MX": a single "0 ." record means the domain accepts no mail.
        info.NullMx = info.Mx.Count == 1 && info.Mx[0].Split(' ').ElementAtOrDefault(1) is "." or "";

        var spf = txt.Where(t => t.Trim().StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase)
                                 && (t.Trim().Length == 6 || t.Trim()[6] == ' ')).ToList();
        info.SpfRecordCount = spf.Count;
        info.Spf = spf.FirstOrDefault()?.Trim();
        if (info.Spf is not null)
        {
            info.SpfAll = info.Spf.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .LastOrDefault(t => t.TrimStart('+', '-', '~', '?').Equals("all", StringComparison.OrdinalIgnoreCase));
            if (info.SpfAll is not null && !"+-~?".Contains(info.SpfAll[0]))
                info.SpfAll = "+" + info.SpfAll;
        }

        info.Dmarc = dmarcTxt.FirstOrDefault(t => t.Trim().StartsWith("v=DMARC1", StringComparison.OrdinalIgnoreCase))?.Trim();
        if (info.Dmarc is not null)
        {
            var tags = info.Dmarc.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(t => t.Split('=', 2))
                .Where(p => p.Length == 2)
                .GroupBy(p => p[0].Trim().ToLowerInvariant())
                .ToDictionary(g => g.Key, g => g.First()[1].Trim());

            info.DmarcPolicy = tags.GetValueOrDefault("p")?.ToLowerInvariant();
            info.DmarcSubdomainPolicy = tags.GetValueOrDefault("sp")?.ToLowerInvariant();
            if (tags.TryGetValue("rua", out var rua))
                info.DmarcReportUris = rua.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        }

        return info;
    }
}

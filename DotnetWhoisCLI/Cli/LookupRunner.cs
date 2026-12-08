using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;
using DotnetWhoisCLI.Services;
using DotnetWhoisCLI.Services.Dns;

namespace DotnetWhoisCLI.Cli;

/// <summary>Runs every requested section for a domain and assembles a <see cref="DomainReport"/>.</summary>
public sealed class LookupRunner
{
    private const int MaxIpLookups = 4;

    private readonly LookupOptions _options;
    private readonly Func<CancellationToken, Task<PublicSuffixList>> _pslLoader;
    private readonly RdapService _rdap;
    private readonly WhoisService _whois;
    private readonly DnsLookupService _dns;
    private readonly SslService _ssl;
    private readonly HttpCheckService _httpCheck;
    private readonly Lazy<Task<PublicSuffixList>> _psl;

    public LookupRunner(
        LookupOptions options,
        Func<CancellationToken, Task<PublicSuffixList>> pslLoader,
        RdapService rdap,
        WhoisService whois,
        DnsLookupService dns,
        SslService ssl,
        HttpCheckService httpCheck)
    {
        _options = options;
        _pslLoader = pslLoader;
        // Loaded once and shared by all domains (the list is ~250 KB); CancellationToken.None so that one
        // cancelled caller does not poison the shared task.
        _psl = new Lazy<Task<PublicSuffixList>>(() => _pslLoader(CancellationToken.None));
        _rdap = rdap;
        _whois = whois;
        _dns = dns;
        _ssl = ssl;
        _httpCheck = httpCheck;
    }

    public async Task<DomainReport> RunAsync(string input, CancellationToken ct)
    {
        var report = new DomainReport { Input = input };

        if (!DomainInput.TryParse(input, out var parsed, out var error))
        {
            report.AddError("input", error!);
            return report;
        }

        report.Host = parsed!.Host;
        report.HostUnicode = parsed.HostUnicode != parsed.Host ? parsed.HostUnicode : null;

        var psl = await _psl.Value.WaitAsync(ct).ConfigureAwait(false);
        report.Domain = psl.GetRegistrableDomain(parsed.Host);
        if (report.Domain is null)
        {
            report.AddError("input", $"'{parsed.Host}' is a public suffix (like 'com.tr'), not a registrable domain.");
            return report;
        }

        var tasks = new List<Task>();
        if (_options.Has(Sections.Whois)) tasks.Add(Section(report, "whois", () => RegistrationAsync(report, ct), ct));
        if (_options.Has(Sections.Dns)) tasks.Add(Section(report, "dns", async () => report.Dns = await _dns.LookupAsync(report.Domain, report.Host, ct), ct));
        if (_options.Has(Sections.Mail)) tasks.Add(Section(report, "mail", async () => report.Mail = await _dns.LookupMailAsync(report.Domain, ct), ct));
        if (_options.Has(Sections.Ip)) tasks.Add(Section(report, "ip", async () => report.Ip = await _dns.LookupIpsAsync(report.Host, MaxIpLookups, ct), ct));
        if (_options.Has(Sections.Ssl)) tasks.Add(Section(report, "ssl", async () => report.Ssl = await _ssl.LookupAsync(report.Host, ct), ct));
        if (_options.Has(Sections.Http)) tasks.Add(Section(report, "http", async () => report.Http = await _httpCheck.LookupAsync(report.Host, ct), ct));

        await Task.WhenAll(tasks).ConfigureAwait(false);

        WarningAnalyzer.Analyze(report, _options.WarnDays, DateTimeOffset.UtcNow);
        return report;
    }

    /// <summary>RDAP first; WHOIS as fallback (or always with --raw), with referral to the registrar.</summary>
    private async Task RegistrationAsync(DomainReport report, CancellationToken ct)
    {
        var domain = report.Domain!;
        var whoisTask = _options.Raw ? TryWhoisAsync(domain, ct) : null;

        Exception? rdapError = null;
        try
        {
            report.Registration = await _rdap.LookupAsync(domain, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            rdapError = ex;
        }

        if (report.Registration is null)
            whoisTask ??= TryWhoisAsync(domain, ct);

        if (whoisTask is not null)
        {
            var (responses, whoisError) = await whoisTask.ConfigureAwait(false);
            report.Whois = responses;

            if (report.Registration is null && responses is not null)
                report.Registration = WhoisParser.Parse(domain, responses);

            if (report.Registration is null)
            {
                var reasons = new[] { rdapError is null ? null : "RDAP: " + AppInfo.Describe(rdapError), whoisError is null ? null : "WHOIS: " + whoisError };
                throw new InvalidOperationException(string.Join(" | ", reasons.Where(r => r is not null)));
            }
        }
    }

    private async Task<(List<WhoisResponse>? Responses, string? Error)> TryWhoisAsync(string domain, CancellationToken ct)
    {
        try
        {
            return (await _whois.LookupAsync(domain, ct).ConfigureAwait(false), null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return (null, AppInfo.Describe(ex));
        }
    }

    private static async Task Section(DomainReport report, string name, Func<Task> action, CancellationToken ct)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            report.AddError(name, AppInfo.Describe(ex));
        }
    }
}

public static class WarningAnalyzer
{
    public static void Analyze(DomainReport report, int warnDays, DateTimeOffset now)
    {
        void Add(string section, Severity severity, string message) => report.Warnings.Add(new Finding(section, severity, message));

        if (report.Registration is { } reg)
        {
            if (!reg.Registered)
            {
                Add("whois", Severity.Info, "Domain is not registered (it may be available).");
            }
            else if (reg.Expires is { } expires)
            {
                var days = (int)Math.Floor((expires - now).TotalDays);
                reg.DaysUntilExpiry = days;
                if (days < 0)
                    Add("whois", Severity.Critical, $"Domain registration expired {-days} day(s) ago.");
                else if (days <= warnDays)
                    Add("whois", Severity.Warning, $"Domain registration expires in {days} day(s).");
            }
        }

        if (report.Ssl is { } ssl)
        {
            if (ssl.DaysUntilExpiry < 0)
                Add("ssl", Severity.Critical, $"Certificate expired {-ssl.DaysUntilExpiry} day(s) ago.");
            else if (ssl.DaysUntilExpiry <= warnDays)
                Add("ssl", Severity.Warning, $"Certificate expires in {ssl.DaysUntilExpiry} day(s).");

            foreach (var error in ssl.ValidationErrors.Where(e => !e.StartsWith("NotTimeValid", StringComparison.Ordinal) || ssl.DaysUntilExpiry >= 0))
                Add("ssl", Severity.Critical, error);
        }

        if (report.Mail is { } mail && !mail.NullMx)
        {
            if (mail.SpfRecordCount == 0)
                Add("mail", Severity.Warning, "No SPF record.");
            else if (mail.SpfRecordCount > 1)
                Add("mail", Severity.Warning, $"{mail.SpfRecordCount} SPF records found; only one is allowed (RFC 7208).");
            if (mail.SpfAll == "+all")
                Add("mail", Severity.Critical, "SPF ends with '+all': anyone may send mail as this domain.");

            if (mail.Dmarc is null)
                Add("mail", Severity.Warning, "No DMARC record (_dmarc).");
            else if (mail.DmarcPolicy == "none")
                Add("mail", Severity.Info, "DMARC policy is 'none' (monitoring only).");
        }

        if (report.Http is { } http)
        {
            if (http.HttpsError is not null)
                Add("http", Severity.Warning, $"HTTPS request failed: {http.HttpsError}");
            else if (http.SecurityHeaders.GetValueOrDefault("Strict-Transport-Security") is null
                     && http.FinalUrl?.StartsWith("https://", StringComparison.OrdinalIgnoreCase) == true)
                Add("http", Severity.Warning, "No Strict-Transport-Security (HSTS) header.");

            if (http.HttpRedirectsToHttps == false)
                Add("http", Severity.Warning, "Plain HTTP does not redirect to HTTPS.");
        }
    }
}

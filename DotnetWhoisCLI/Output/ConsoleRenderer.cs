using System.Globalization;
using DotnetWhoisCLI.Models;
using Spectre.Console;
using Spectre.Console.Rendering;

namespace DotnetWhoisCLI.Output;

/// <summary>Human-readable output with Spectre.Console. All remote data is escaped before rendering as markup.</summary>
public sealed class ConsoleRenderer
{
    private readonly IAnsiConsole _console;
    private readonly int _warnDays;
    private readonly bool _raw;

    public ConsoleRenderer(IAnsiConsole console, int warnDays, bool raw)
    {
        _console = console;
        _warnDays = warnDays;
        _raw = raw;
    }

    public void Render(DomainReport report)
    {
        var title = report.HostUnicode is not null ? $"{report.HostUnicode} ({report.Host})" : report.Host ?? report.Input;
        _console.Write(new Rule($"[bold]{Esc(title)}[/]").LeftJustified().RuleStyle("grey"));

        if (report.Errors.TryGetValue("input", out var inputError))
        {
            _console.MarkupLine($"[red]{Esc(inputError)}[/]");
            _console.WriteLine();
            return;
        }

        RenderRegistration(report);
        RenderRawWhois(report);
        RenderDns(report);
        RenderMail(report);
        RenderIp(report);
        RenderSsl(report);
        RenderHttp(report);
        RenderFindings(report);
        _console.WriteLine();
    }

    private void RenderRegistration(DomainReport report)
    {
        var reg = report.Registration;
        if (reg is null)
        {
            SectionError(report, "whois", "Registration");
            return;
        }

        var table = KeyValueTable($"Registration [grey]({Esc(reg.Source.ToUpperInvariant())})[/]");
        if (!reg.Registered)
        {
            Row(table, "Domain", Esc(reg.Domain ?? report.Domain ?? ""));
            Row(table, "Status", "[yellow]Not registered (may be available)[/]");
            _console.Write(table);
            return;
        }

        Row(table, "Domain", Esc(reg.Domain ?? report.Domain ?? ""));
        Row(table, "Registrar", Esc(Join(reg.Registrar, reg.RegistrarIanaId is null ? null : $"IANA {reg.RegistrarIanaId}")));
        RowIf(table, "Registrar URL", reg.RegistrarUrl);
        RowIf(table, "Abuse Contact", reg.AbuseEmail);
        Row(table, "Created", Esc(FormatDate(reg.Created)));
        Row(table, "Updated", Esc(FormatDate(reg.Updated)));
        Row(table, "Expires", ExpiryMarkup(reg.Expires, reg.DaysUntilExpiry));
        Row(table, "Status", reg.Status.Count > 0 ? Esc(string.Join("\n", reg.Status)) : "-");
        Row(table, "Nameservers", reg.Nameservers.Count > 0 ? Esc(string.Join("\n", reg.Nameservers)) : "-");
        Row(table, "DNSSEC", reg.DnssecSigned switch { true => "[green]signed[/]", false => "unsigned", null => "-" });
        foreach (var (role, name) in reg.Contacts)
            Row(table, CultureInfo.InvariantCulture.TextInfo.ToTitleCase(role), Esc(name));

        _console.Write(table);
    }

    private void RenderRawWhois(DomainReport report)
    {
        if (report.Whois is null || report.Whois.Count == 0)
            return;

        // Without --raw, raw text is only shown when nothing useful could be parsed from it.
        var parsedUsefully = report.Registration is { } r && (r.Source == "rdap" || !r.Registered || r.Expires is not null || r.Registrar is not null);
        if (!_raw && parsedUsefully)
            return;

        foreach (var response in report.Whois)
        {
            _console.Write(new Rule($"[grey]WHOIS {Esc(response.Server)}[/]").LeftJustified().RuleStyle("grey"));
            // Text is written verbatim: never interpret WHOIS content as markup.
            _console.Write(new Text(response.Text.TrimEnd() + "\n"));
        }
    }

    private void RenderDns(DomainReport report)
    {
        var dns = report.Dns;
        if (dns is null)
        {
            SectionError(report, "dns", "DNS");
            return;
        }

        var table = new Table().Border(TableBorder.Rounded).BorderColor(Color.Grey)
            .Title($"[bold]DNS Records[/] [grey](resolver {Esc(dns.Resolver)})[/]")
            .AddColumn("Type").AddColumn("Name").AddColumn("Value").AddColumn(new TableColumn("TTL (s)").RightAligned());

        foreach (var record in dns.Records)
            table.AddRow(new Markup($"[cyan]{Esc(record.Type)}[/]"), new Text(record.Name), new Text(record.Value), new Text(FormatTtl(record.Ttl)));

        foreach (var (type, error) in dns.Errors)
            table.AddRow(new Markup($"[cyan]{Esc(type)}[/]"), new Text(""), new Markup($"[red]{Esc(error)}[/]"), new Text(""));

        if (dns.Records.Count == 0 && dns.Errors.Count == 0)
            table.AddRow(new Text("-"), new Text(""), new Markup("[grey]No records found[/]"), new Text(""));

        _console.Write(table);
    }

    private void RenderMail(DomainReport report)
    {
        var mail = report.Mail;
        if (mail is null)
        {
            SectionError(report, "mail", "E-mail Security");
            return;
        }

        var table = KeyValueTable("E-mail Security");
        if (mail.NullMx)
        {
            Row(table, "MX", "[grey]Null MX: domain does not accept mail (RFC 7505)[/]");
        }
        else
        {
            Row(table, "MX", mail.Mx.Count > 0 ? Esc(string.Join("\n", mail.Mx)) : "[yellow]none[/]");
        }

        Row(table, "SPF", mail.Spf is null ? "[yellow]missing[/]" : $"{SpfBadge(mail.SpfAll)} {Esc(mail.Spf)}");
        Row(table, "DMARC", mail.Dmarc is null ? "[yellow]missing[/]" : $"{DmarcBadge(mail.DmarcPolicy)} {Esc(mail.Dmarc)}");
        Row(table, "DKIM", mail.DkimSelectors.Count > 0
            ? $"[green]found[/] selector(s): {Esc(string.Join(", ", mail.DkimSelectors))}"
            : "[grey]not found among common selectors (the real selector may differ)[/]");

        _console.Write(table);
    }

    private void RenderIp(DomainReport report)
    {
        if (report.Ip is null)
        {
            SectionError(report, "ip", "IP / ASN");
            return;
        }
        if (report.Ip.Count == 0)
            return;

        var table = new Table().Border(TableBorder.Rounded).BorderColor(Color.Grey).Title("[bold]IP / ASN[/]")
            .AddColumn("IP").AddColumn("Reverse DNS").AddColumn("ASN").AddColumn("Network").AddColumn("Prefix").AddColumn("Country");

        foreach (var ip in report.Ip)
            table.AddRow(ip.Address, Esc(ip.ReverseDns ?? "-"), Esc(ip.Asn is null ? "-" : "AS" + ip.Asn), Esc(ip.AsName ?? "-"), Esc(ip.Prefix ?? "-"),
                Esc(ip.Country is null ? "-" : $"{ip.Country} ({ip.Registry})"));

        _console.Write(table);
    }

    private void RenderSsl(DomainReport report)
    {
        var ssl = report.Ssl;
        if (ssl is null)
        {
            SectionError(report, "ssl", "SSL/TLS Certificate");
            return;
        }

        var table = KeyValueTable($"SSL/TLS Certificate [grey]({Esc(ssl.Host)}:{ssl.Port})[/]");
        Row(table, "Valid", ssl.Valid ? "[green]yes[/]" : "[red]NO[/]");
        foreach (var error in ssl.ValidationErrors)
            Row(table, "", $"[red]{Esc(error)}[/]");
        Row(table, "Protocol", Esc(Join(ssl.Protocol, ssl.CipherSuite)));
        Row(table, "Subject", Esc(ssl.Subject ?? "-"));
        Row(table, "Issuer", Esc(ssl.Issuer ?? "-"));
        Row(table, "Valid From", Esc(FormatDate(ssl.NotBefore)));
        Row(table, "Valid Until", ExpiryMarkup(ssl.NotAfter, ssl.DaysUntilExpiry));
        Row(table, "Key", Esc(Join(ssl.KeyAlgorithm, ssl.KeySize is null ? null : $"{ssl.KeySize} bit")));
        RowIf(table, "Signature", ssl.SignatureAlgorithm);
        RowIf(table, "Serial", ssl.SerialNumber);
        RowIf(table, "SHA-256", ssl.Sha256Fingerprint);
        if (ssl.SubjectAltNames.Count > 0)
            Row(table, $"SANs ({ssl.SubjectAltNames.Count})", Esc(string.Join(", ", ssl.SubjectAltNames)));
        if (ssl.Chain.Count > 1)
            Row(table, "Chain", Esc(string.Join("\n", ssl.Chain.Select((s, i) => new string(' ', i * 2) + (i > 0 ? "└ " : "") + s))));

        _console.Write(table);
    }

    private void RenderHttp(DomainReport report)
    {
        var http = report.Http;
        if (http is null)
        {
            SectionError(report, "http", "HTTP");
            return;
        }

        var table = KeyValueTable("HTTP");
        if (http.HttpsError is not null)
            Row(table, "HTTPS", $"[red]{Esc(http.HttpsError)}[/]");

        if (http.Redirects.Count > 0)
            Row(table, "Redirects", Esc(string.Join("\n", http.Redirects.Select(h => $"{h.Status} {h.Url}"))));

        Row(table, "HTTP → HTTPS", http.HttpRedirectsToHttps switch
        {
            true => "[green]yes[/]",
            false => "[yellow]no[/]",
            null => $"[grey]unknown{(http.HttpError is null ? "" : " (" + Esc(http.HttpError) + ")")}[/]",
        });
        RowIf(table, "Server", http.Server);

        foreach (var (name, value) in http.SecurityHeaders)
            Row(table, name, value is null ? "[yellow]missing[/]" : Esc(Truncate(value, 160)));

        _console.Write(table);
    }

    private void RenderFindings(DomainReport report)
    {
        // Section errors are already printed in place of their section; this panel lists findings only.
        if (report.Warnings.Count == 0)
            return;

        var lines = new List<IRenderable>();
        foreach (var finding in report.Warnings.OrderByDescending(w => w.Severity))
        {
            var (icon, color) = finding.Severity switch
            {
                Severity.Critical => ("✖", "red"),
                Severity.Warning => ("!", "yellow"),
                _ => ("i", "blue"),
            };
            lines.Add(new Markup($"[{color}]{icon}[/] [grey]{Esc(finding.Section)}:[/] {Esc(finding.Message)}"));
        }

        _console.Write(new Panel(new Rows(lines))
            .Header("[bold]Findings[/]")
            .Border(BoxBorder.Rounded)
            .BorderColor(report.Warnings.Any(w => w.Severity == Severity.Critical) ? Color.Red : Color.Yellow));
    }

    private void SectionError(DomainReport report, string section, string title)
    {
        if (report.Errors.TryGetValue(section, out var error))
            _console.MarkupLine($"[bold]{Esc(title)}:[/] [red]{Esc(error)}[/]");
    }

    private string ExpiryMarkup(DateTimeOffset? date, int? days)
    {
        if (date is null)
            return "-";
        var text = Esc(FormatDate(date));
        if (days is null)
            return text;
        if (days < 0)
            return $"[red]{text} (expired {-days} day(s) ago)[/]";
        if (days <= _warnDays)
            return $"[yellow]{text} ({days} day(s) left)[/]";
        return $"{text} [green]({days} days left)[/]";
    }

    private static string SpfBadge(string? all) => all switch
    {
        "-all" => "[green]-all[/]",
        "~all" => "[green]~all[/]",
        "?all" => "[yellow]?all[/]",
        "+all" => "[red]+all[/]",
        _ => "[yellow]no all[/]",
    };

    private static string DmarcBadge(string? policy) => policy switch
    {
        "reject" => "[green]p=reject[/]",
        "quarantine" => "[green]p=quarantine[/]",
        "none" => "[yellow]p=none[/]",
        _ => "[yellow]p=?[/]",
    };

    private static Table KeyValueTable(string title) =>
        new Table().Border(TableBorder.Rounded).BorderColor(Color.Grey).HideHeaders()
            .Title($"[bold]{title}[/]")
            .AddColumn(new TableColumn("Key").NoWrap())
            .AddColumn("Value");

    private static void Row(Table table, string key, string valueMarkup) =>
        table.AddRow(new Markup($"[grey]{Esc(key)}[/]"), new Markup(valueMarkup));

    private static void RowIf(Table table, string key, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
            Row(table, key, Esc(value));
    }

    private static string FormatDate(DateTimeOffset? date) =>
        date?.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture) ?? "-";

    private static string FormatTtl(uint ttl) => ttl.ToString(CultureInfo.InvariantCulture);

    private static string Join(params string?[] parts)
    {
        var present = parts.Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
        return present.Count == 0 ? "-" : present.Count == 1 ? present[0]! : $"{present[0]} ({string.Join(", ", present.Skip(1))})";
    }

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..(max - 1)] + "…";

    private static string Esc(string value) => Markup.Escape(value);
}

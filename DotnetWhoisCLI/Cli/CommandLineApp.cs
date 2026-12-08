using System.CommandLine;
using System.Net;
using System.Text;
using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;
using DotnetWhoisCLI.Output;
using DotnetWhoisCLI.Services;
using DotnetWhoisCLI.Services.Dns;
using Spectre.Console;

namespace DotnetWhoisCLI.Cli;

public static class ExitCodes
{
    public const int Success = 0;
    /// <summary>At least one requested section failed for at least one domain.</summary>
    public const int LookupFailed = 1;
    /// <summary>Invalid command line or input.</summary>
    public const int UsageError = 2;
}

/// <summary>The command-line grammar. A new instance per root command keeps symbols from being shared between parsers.</summary>
internal sealed class CliSymbols
{
    public Argument<string[]> Domains { get; } = new("domains")
    {
        Description = "Domain(s) or URL(s) to look up, e.g. github.com or https://www.example.com/path",
        Arity = ArgumentArity.ZeroOrMore,
    };

    public Option<string?> File { get; } = new("--file", "-f")
    {
        Description = "Read domains from a file (one per line, '#' for comments). Use '-' for standard input.",
    };

    public Option<bool> Json { get; } = new("--json")
    {
        Description = "Write the results as JSON (always an array) instead of tables.",
    };

    public Option<bool> Raw { get; } = new("--raw")
    {
        Description = "Also query port-43 WHOIS and print the raw registry/registrar responses.",
    };

    public Option<string[]> Only { get; } = new("--only")
    {
        // One value per token ("--only dns,ssl" or "--only dns --only ssl"), so "--only dns github.com" keeps the domain.
        Description = "Only run these sections: whois, dns, mail, ip, ssl, http (comma separated or repeated).",
        AllowMultipleArgumentsPerToken = false,
    };

    public Option<string?> DnsServer { get; } = new("--dns-server")
    {
        Description = "DNS resolver to use (IP, IP:port or host name). Defaults to the system resolver.",
    };

    public Option<int> Timeout { get; } = new("--timeout")
    {
        Description = "Timeout in seconds for each network operation.",
        DefaultValueFactory = _ => 10,
    };

    public Option<int> WarnDays { get; } = new("--warn-days")
    {
        Description = "Warn when the domain or certificate expires within this many days.",
        DefaultValueFactory = _ => 30,
    };

    public RootCommand Root { get; }

    public CliSymbols()
    {
        Timeout.Validators.Add(r =>
        {
            if (r.GetValueOrDefault<int>() is < 1 or > 300)
                r.AddError("--timeout must be between 1 and 300 seconds.");
        });
        WarnDays.Validators.Add(r =>
        {
            if (r.GetValueOrDefault<int>() < 0)
                r.AddError("--warn-days cannot be negative.");
        });
        Only.Validators.Add(r =>
        {
            var unknown = CommandLineApp.SplitList(r.GetValueOrDefault<string[]>() ?? []).Where(s => !LookupOptions.SectionNames.ContainsKey(s)).ToList();
            if (unknown.Count > 0)
                r.AddError($"Unknown section(s) for --only: {string.Join(", ", unknown)}. Valid: whois, dns, mail, ip, ssl, http.");
        });

        Root = new RootCommand(
            "Domain lookup: RDAP/WHOIS registration data, DNS records, e-mail security (SPF/DMARC/DKIM), IP/ASN, SSL/TLS certificate and HTTP security headers.\n\n" +
            "Exit codes: 0 = success, 1 = a lookup section failed, 2 = invalid usage or input.")
        {
            Domains, File, Json, Raw, Only, DnsServer, Timeout, WarnDays,
        };
    }
}

public static class CommandLineApp
{
    private const int MaxParallelDomains = 4;

    internal static CliSymbols BuildCommand()
    {
        var cli = new CliSymbols();
        cli.Root.SetAction((parseResult, ct) => RunAsync(cli, parseResult, ct));
        return cli;
    }

    public static async Task<int> InvokeAsync(string[] args)
    {
        var parseResult = BuildCommand().Root.Parse(args);

        if (parseResult.Errors.Count > 0)
        {
            foreach (var error in parseResult.Errors)
                Console.Error.WriteLine(error.Message);
            Console.Error.WriteLine("Run 'whois --help' for usage.");
            return ExitCodes.UsageError;
        }

        return await parseResult.InvokeAsync().ConfigureAwait(false);
    }

    /// <summary>Turns parsed arguments into lookup options and the list of domains to query.</summary>
    internal static (LookupOptions Options, List<string> Domains) BuildOptions(CliSymbols cli, ParseResult parseResult, TextReader? stdin = null)
    {
        var domains = new List<string>(parseResult.GetValue(cli.Domains) ?? []);

        var file = parseResult.GetValue(cli.File);
        if (!string.IsNullOrWhiteSpace(file))
        {
            var text = file == "-" ? (stdin ?? Console.In).ReadToEnd() : File.ReadAllText(file);
            domains.AddRange(text.Split('\n')
                .Select(l => l.Split('#')[0].Trim())
                .Where(l => l.Length > 0));
        }

        var only = SplitList(parseResult.GetValue(cli.Only) ?? []);
        var sections = only.Count == 0
            ? Sections.All
            : only.Aggregate(Sections.None, (acc, name) => acc | LookupOptions.SectionNames[name]);

        var dnsServer = parseResult.GetValue(cli.DnsServer);
        var options = new LookupOptions
        {
            Sections = sections,
            Raw = parseResult.GetValue(cli.Raw),
            Timeout = TimeSpan.FromSeconds(parseResult.GetValue(cli.Timeout)),
            WarnDays = parseResult.GetValue(cli.WarnDays),
            DnsServer = string.IsNullOrWhiteSpace(dnsServer) ? null : DnsResolver.ParseServer(dnsServer),
        };

        // --raw only makes sense with the WHOIS section.
        if (options.Raw)
            options = options with { Sections = options.Sections | Sections.Whois };

        return (options, domains.Distinct(StringComparer.OrdinalIgnoreCase).ToList());
    }

    internal static List<string> SplitList(IEnumerable<string> values) =>
        values.SelectMany(v => v.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList();

    private static async Task<int> RunAsync(CliSymbols cli, ParseResult parseResult, CancellationToken ct)
    {
        LookupOptions options;
        List<string> domains;
        try
        {
            (options, domains) = BuildOptions(cli, parseResult);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or System.Net.Sockets.SocketException)
        {
            Console.Error.WriteLine(ex.Message);
            return ExitCodes.UsageError;
        }

        if (domains.Count == 0)
        {
            Console.Error.WriteLine("Please enter a domain, e.g. whois github.com (see 'whois --help').");
            return ExitCodes.UsageError;
        }

        var json = parseResult.GetValue(cli.Json);
        using var http = CreateHttpClient(options.Timeout);
        using var httpCheckClient = new HttpClient(HttpCheckService.CreateHandler()) { Timeout = Timeout.InfiniteTimeSpan };
        httpCheckClient.DefaultRequestHeaders.UserAgent.ParseAdd(AppInfo.UserAgent);

        var cache = new FileCache(FileCache.DefaultDirectory);
        var resolver = new DnsResolver(new SocketDnsTransport(), options.DnsServer ?? DnsResolver.GetSystemResolver(), options.Timeout);
        var runner = new LookupRunner(
            options,
            token => PublicSuffixList.LoadAsync(cache, http, token),
            new RdapService(http, cache, options.Timeout),
            new WhoisService(new TcpWhoisTransport(), cache, options.Timeout),
            new DnsLookupService(resolver),
            new SslService(options.Timeout),
            new HttpCheckService(httpCheckClient, options.Timeout));

        using var throttle = new SemaphoreSlim(MaxParallelDomains);
        var tasks = domains.Select(async domain =>
        {
            await throttle.WaitAsync(ct).ConfigureAwait(false);
            try { return await runner.RunAsync(domain, ct).ConfigureAwait(false); }
            finally { throttle.Release(); }
        }).ToList();

        var progress = Console.IsErrorRedirected
            ? null
            : AnsiConsole.Create(new AnsiConsoleSettings { Out = new AnsiConsoleOutput(Console.Error) });
        var renderer = json ? null : new ConsoleRenderer(AnsiConsole.Console, options.WarnDays, options.Raw);
        var reports = new List<DomainReport>();

        for (var i = 0; i < tasks.Count; i++)
        {
            var task = tasks[i];
            if (!task.IsCompleted && progress is not null)
            {
                var label = domains.Count == 1 ? $"Looking up {domains[i]}..." : $"Looking up {domains[i]} ({i + 1}/{domains.Count})...";
                await progress.Status().Spinner(Spinner.Known.Dots).StartAsync(Markup.Escape(label), _ => task).ConfigureAwait(false);
            }

            var report = await task.ConfigureAwait(false);
            reports.Add(report);
            renderer?.Render(report);
        }

        if (json)
            Console.Out.WriteLine(JsonRenderer.Render(reports));

        return ExitCodeFor(reports);
    }

    internal static int ExitCodeFor(IReadOnlyCollection<DomainReport> reports)
    {
        if (reports.Any(r => r.Errors.ContainsKey("input")))
            return ExitCodes.UsageError;
        if (reports.Any(r => r.Errors.Count > 0))
            return ExitCodes.LookupFailed;
        return ExitCodes.Success;
    }

    private static HttpClient CreateHttpClient(TimeSpan timeout)
    {
        var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectTimeout = timeout,
        };
        var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(AppInfo.UserAgent);
        return client;
    }

    internal static void ConfigureConsoleEncoding()
    {
        try { Console.OutputEncoding = Encoding.UTF8; }
        catch (IOException) { }
    }
}

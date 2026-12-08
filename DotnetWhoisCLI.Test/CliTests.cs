using System.Text.Json;
using DotnetWhoisCLI.Cli;
using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;
using DotnetWhoisCLI.Output;

namespace DotnetWhoisCLI.Test;

[TestClass]
public class CliTests
{
    private static (LookupOptions Options, List<string> Domains) Parse(string args, string? stdin = null)
    {
        var cli = CommandLineApp.BuildCommand();
        var result = cli.Root.Parse(args);
        Assert.AreEqual(0, result.Errors.Count, string.Join("; ", result.Errors.Select(e => e.Message)));
        return CommandLineApp.BuildOptions(cli, result, stdin is null ? null : new StringReader(stdin));
    }

    [TestMethod]
    public void Defaults_run_all_sections()
    {
        var (options, domains) = Parse("github.com");
        Assert.AreEqual(Sections.All, options.Sections);
        Assert.AreEqual(TimeSpan.FromSeconds(10), options.Timeout);
        Assert.AreEqual(30, options.WarnDays);
        Assert.IsNull(options.DnsServer);
        CollectionAssert.AreEqual(new[] { "github.com" }, domains);
    }

    [TestMethod]
    public void Only_accepts_comma_lists_and_repeats_without_swallowing_domains()
    {
        var (options, domains) = Parse("--only dns,ssl --only mail github.com example.org");
        Assert.AreEqual(Sections.Dns | Sections.Ssl | Sections.Mail, options.Sections);
        CollectionAssert.AreEqual(new[] { "github.com", "example.org" }, domains);
    }

    [TestMethod]
    public void Raw_implies_whois_section()
    {
        var (options, _) = Parse("--only dns --raw github.com");
        Assert.IsTrue(options.Raw);
        Assert.IsTrue(options.Has(Sections.Whois));
    }

    [TestMethod]
    public void Reads_domains_from_stdin_file_and_dedupes()
    {
        var (_, domains) = Parse("-f - GitHub.com", "# list\ngithub.com\n\nexample.org  # comment\n");
        CollectionAssert.AreEqual(new[] { "GitHub.com", "example.org" }, domains);
    }

    [TestMethod]
    public void Options_are_validated()
    {
        foreach (var args in new[] { "--only nope x.com", "--timeout 0 x.com", "--warn-days -1 x.com" })
            Assert.IsTrue(CommandLineApp.BuildCommand().Root.Parse(args).Errors.Count > 0, args);
    }

    [TestMethod]
    public void Dns_server_option_is_parsed()
    {
        var (options, _) = Parse("--dns-server 9.9.9.9:5353 x.com");
        Assert.AreEqual("9.9.9.9:5353", options.DnsServer!.ToString());
    }

    [TestMethod]
    public void Exit_codes_reflect_errors()
    {
        var ok = new DomainReport { Input = "a.com" };
        var failed = new DomainReport { Input = "b.com" };
        failed.AddError("ssl", "boom");
        var invalid = new DomainReport { Input = "x" };
        invalid.AddError("input", "bad");

        Assert.AreEqual(ExitCodes.Success, CommandLineApp.ExitCodeFor([ok]));
        Assert.AreEqual(ExitCodes.LookupFailed, CommandLineApp.ExitCodeFor([ok, failed]));
        Assert.AreEqual(ExitCodes.UsageError, CommandLineApp.ExitCodeFor([ok, invalid]));
    }

    [TestMethod]
    public void Json_is_an_array_with_camel_case_and_string_enums()
    {
        var report = new DomainReport { Input = "a.com", Host = "a.com", Domain = "a.com" };
        report.Warnings.Add(new Finding("ssl", Severity.Critical, "x"));

        using var doc = JsonDocument.Parse(JsonRenderer.Render([report]));

        Assert.AreEqual(JsonValueKind.Array, doc.RootElement.ValueKind);
        var first = doc.RootElement[0];
        Assert.AreEqual("a.com", first.GetProperty("domain").GetString());
        Assert.AreEqual("critical", first.GetProperty("warnings")[0].GetProperty("severity").GetString());
        Assert.IsFalse(first.TryGetProperty("ssl", out _), "null sections are omitted");
    }
}

[TestClass]
public class FileCacheTests
{
    [TestMethod]
    public async Task Uses_fresh_copy_and_falls_back_to_stale_copy()
    {
        var dir = Path.Combine(Path.GetTempPath(), "whois-cache-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var cache = new FileCache(dir);
            var calls = 0;

            Assert.AreEqual("v1", await cache.GetOrFetchAsync("k", TimeSpan.FromHours(1), _ => { calls++; return Task.FromResult("v1"); }, CancellationToken.None));
            Assert.AreEqual("v1", await cache.GetOrFetchAsync("k", TimeSpan.FromHours(1), _ => { calls++; return Task.FromResult("v2"); }, CancellationToken.None));
            Assert.AreEqual(1, calls);

            // Expired entry + failing source → stale value is still served.
            File.SetLastWriteTimeUtc(Path.Combine(dir, "k"), DateTime.UtcNow.AddDays(-2));
            Assert.AreEqual("v1", await cache.GetOrFetchAsync("k", TimeSpan.FromHours(1), _ => throw new HttpRequestException("down"), CancellationToken.None));

            // Expired entry + working source → refreshed.
            Assert.AreEqual("v3", await cache.GetOrFetchAsync("k", TimeSpan.FromHours(1), _ => Task.FromResult("v3"), CancellationToken.None));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [TestMethod]
    public async Task Failure_without_cached_copy_propagates()
    {
        var cache = new FileCache(null);
        await Assert.ThrowsExactlyAsync<HttpRequestException>(() =>
            cache.GetOrFetchAsync("k", TimeSpan.FromHours(1), _ => throw new HttpRequestException("down"), CancellationToken.None));
    }
}

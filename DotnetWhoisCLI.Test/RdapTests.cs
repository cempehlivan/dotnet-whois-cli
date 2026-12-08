using System.Net;
using System.Text;
using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Services;

namespace DotnetWhoisCLI.Test;

[TestClass]
public class RdapTests
{
    private const string Bootstrap = """
        {
          "services": [
            [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
            [["com.example"], ["http://rdap.sld.example/", "https://rdap.sld.example/"]],
            [["org"], ["https://rdap.publicinterestregistry.org/rdap/"]]
          ]
        }
        """;

    private const string RegistryGithub = """
        {
          "objectClassName": "domain",
          "ldhName": "GITHUB.COM",
          "status": ["client delete prohibited", "client transfer prohibited"],
          "events": [
            { "eventAction": "registration", "eventDate": "2007-10-09T18:20:50Z" },
            { "eventAction": "expiration", "eventDate": "2028-10-09T18:20:50Z" },
            { "eventAction": "last changed", "eventDate": "2026-09-07T09:22:52Z" },
            { "eventAction": "last update of RDAP database", "eventDate": "2026-12-08T12:00:00Z" }
          ],
          "entities": [
            {
              "roles": ["registrar"],
              "publicIds": [{ "type": "IANA Registrar ID", "identifier": "292" }],
              "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "MarkMonitor Inc."]]],
              "entities": [
                { "roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abusecomplaints@markmonitor.com"]]] }
              ]
            }
          ],
          "nameservers": [{ "ldhName": "DNS1.P08.NSONE.NET" }, { "ldhName": "NS-421.AWSDNS-52.COM" }],
          "secureDNS": { "delegationSigned": false },
          "links": [
            { "rel": "self", "href": "https://rdap.verisign.com/com/v1/domain/GITHUB.COM", "type": "application/rdap+json" },
            { "rel": "related", "href": "https://rdap.markmonitor.com/rdap/domain/GITHUB.COM", "type": "application/rdap+json" }
          ]
        }
        """;

    private const string RegistrarGithub = """
        {
          "ldhName": "github.com",
          "entities": [
            { "roles": ["registrant"], "vcardArray": ["vcard", [["org", {}, "text", "GitHub, Inc."]]] }
          ]
        }
        """;

    [TestMethod]
    public async Task Combines_registry_and_registrar_data()
    {
        var handler = new FakeHttpHandler
        {
            [RdapService.BootstrapUrl] = (HttpStatusCode.OK, Bootstrap),
            ["https://rdap.verisign.com/com/v1/domain/github.com"] = (HttpStatusCode.OK, RegistryGithub),
            ["https://rdap.markmonitor.com/rdap/domain/GITHUB.COM"] = (HttpStatusCode.OK, RegistrarGithub),
        };
        var service = new RdapService(new HttpClient(handler), new FileCache(null), TimeSpan.FromSeconds(5));

        var info = await service.LookupAsync("github.com", CancellationToken.None);

        Assert.AreEqual("rdap", info.Source);
        Assert.AreEqual("github.com", info.Domain);
        Assert.AreEqual("MarkMonitor Inc.", info.Registrar);
        Assert.AreEqual("292", info.RegistrarIanaId);
        Assert.AreEqual("abusecomplaints@markmonitor.com", info.AbuseEmail);
        Assert.AreEqual(new DateTimeOffset(2028, 10, 9, 18, 20, 50, TimeSpan.Zero), info.Expires);
        Assert.AreEqual(new DateTimeOffset(2026, 9, 7, 9, 22, 52, TimeSpan.Zero), info.Updated);
        CollectionAssert.AreEqual(new[] { "dns1.p08.nsone.net", "ns-421.awsdns-52.com" }, info.Nameservers);
        Assert.IsFalse(info.DnssecSigned);
        Assert.AreEqual("GitHub, Inc.", info.Contacts["registrant"]);
        Assert.AreEqual(2, info.Sources.Count);
    }

    [TestMethod]
    public async Task Not_found_means_not_registered()
    {
        var handler = new FakeHttpHandler { [RdapService.BootstrapUrl] = (HttpStatusCode.OK, Bootstrap) };
        var service = new RdapService(new HttpClient(handler), new FileCache(null), TimeSpan.FromSeconds(5));

        var info = await service.LookupAsync("free-name-12345.com", CancellationToken.None);

        Assert.IsFalse(info.Registered);
    }

    [TestMethod]
    public async Task Registrar_failure_keeps_registry_data()
    {
        var handler = new FakeHttpHandler
        {
            [RdapService.BootstrapUrl] = (HttpStatusCode.OK, Bootstrap),
            ["https://rdap.verisign.com/com/v1/domain/github.com"] = (HttpStatusCode.OK, RegistryGithub),
            ["https://rdap.markmonitor.com/rdap/domain/GITHUB.COM"] = (HttpStatusCode.TooManyRequests, "{}"),
        };
        var service = new RdapService(new HttpClient(handler), new FileCache(null), TimeSpan.FromSeconds(5));

        var info = await service.LookupAsync("github.com", CancellationToken.None);

        Assert.AreEqual("MarkMonitor Inc.", info.Registrar);
        Assert.IsFalse(info.Contacts.ContainsKey("registrant"));
    }

    [TestMethod]
    public async Task Uses_longest_bootstrap_match_and_prefers_https()
    {
        var handler = new FakeHttpHandler { [RdapService.BootstrapUrl] = (HttpStatusCode.OK, Bootstrap) };
        var service = new RdapService(new HttpClient(handler), new FileCache(null), TimeSpan.FromSeconds(5));

        Assert.AreEqual("https://rdap.sld.example/", await service.FindBaseUrlAsync("foo.com.example", CancellationToken.None));
        Assert.AreEqual("https://rdap.verisign.com/com/v1/", await service.FindBaseUrlAsync("foo.com", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<RdapNotSupportedException>(() => service.FindBaseUrlAsync("turkiye.gov.tr", CancellationToken.None));
    }
}

internal sealed class FakeHttpHandler : HttpMessageHandler, IEnumerable<KeyValuePair<string, (HttpStatusCode, string)>>
{
    private readonly Dictionary<string, (HttpStatusCode Status, string Body)> _responses = new(StringComparer.OrdinalIgnoreCase);

    public (HttpStatusCode, string) this[string url]
    {
        set => _responses[url] = value;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var (status, body) = _responses.TryGetValue(request.RequestUri!.ToString(), out var r) ? r : (HttpStatusCode.NotFound, "");
        return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/rdap+json") });
    }

    public IEnumerator<KeyValuePair<string, (HttpStatusCode, string)>> GetEnumerator() =>
        _responses.Select(kv => new KeyValuePair<string, (HttpStatusCode, string)>(kv.Key, kv.Value)).GetEnumerator();

    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
}

using System.Text;
using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;
using DotnetWhoisCLI.Services;

namespace DotnetWhoisCLI.Test;

[TestClass]
public class WhoisTests
{
    private const string IanaCom = """
        % IANA WHOIS server
        domain:       COM
        organisation: VeriSign Global Registry Services
        refer:        whois.verisign-grs.com
        whois:        whois.verisign-grs.com
        status:       ACTIVE
        """;

    private const string VerisignGithub = """
           Domain Name: GITHUB.COM
           Registry Domain ID: 1264983250_DOMAIN_COM-VRSN
           Registrar WHOIS Server: whois.markmonitor.com
           Registrar URL: http://www.markmonitor.com
           Updated Date: 2026-09-07T09:22:52Z
           Creation Date: 2007-10-09T18:20:50Z
           Registry Expiry Date: 2028-10-09T18:20:50Z
           Registrar: MarkMonitor Inc.
           Registrar IANA ID: 292
           Registrar Abuse Contact Email: abusecomplaints@markmonitor.com
           Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
           Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
           Name Server: DNS1.P08.NSONE.NET
           Name Server: NS-421.AWSDNS-52.COM
           DNSSEC: unsigned
           URL of the ICANN Whois Inaccuracy Complaint Form: https://www.icann.org/wicf/
        >>> Last update of whois database: 2026-12-08T12:49:30Z <<<

        NOTICE: The expiration date displayed in this record is the date the
        registrar's sponsorship of the domain name registration in the registry is
        currently set to expire.
        """;

    private const string MarkMonitorGithub = """
        Domain Name: github.com
        Registrar: MarkMonitor, Inc.
        Registrant Organization: GitHub, Inc.
        Registrant Country: US
        """;

    private const string NicTr = """
        ** Domain Name: turkiye.gov.tr
        Domain Status: Active
        Frozen Status: -
        Transfer Status: The domain is LOCKED to transfer.

        ** Registrant:
        T.C. Cumhurbaşkanlığı Siber Güvenlik Başkanlığı
        Hidden upon user request

        ** Registrar:
        NIC Handle		: tk1036
        Organization Name	: TRABİS KK
        Address			: ANKARA

        ** Domain Servers:
        ns1.turkiye.gov.tr 94.55.117.7 2a00:1d58:0:1901:94:55:117:7
        ns2.turkiye.gov.tr 94.55.118.8 2a00:1d58:0:1901:94:55:118:8

        ** Additional Info:
        Created on..............: 2001-Jun-07.
        Expires on..............: 2027-Jun-06.
        """;

    [TestMethod]
    public async Task Follows_iana_then_registry_then_registrar_referral()
    {
        var transport = new FakeWhoisTransport
        {
            ["whois.iana.org|com"] = IanaCom,
            ["whois.verisign-grs.com|domain github.com"] = VerisignGithub,
            ["whois.markmonitor.com|github.com"] = MarkMonitorGithub,
        };
        var service = new WhoisService(transport, new FileCache(null), TimeSpan.FromSeconds(5));

        var responses = await service.LookupAsync("github.com", CancellationToken.None);

        CollectionAssert.AreEqual(new[] { "whois.verisign-grs.com", "whois.markmonitor.com" }, responses.Select(r => r.Server).ToArray());
        // Only the TLD (not the full domain) is sent to IANA.
        CollectionAssert.Contains(transport.Queries, "whois.iana.org|com");
    }

    [TestMethod]
    public async Task Keeps_registry_answer_when_registrar_fails()
    {
        var transport = new FakeWhoisTransport
        {
            ["whois.iana.org|com"] = IanaCom,
            ["whois.verisign-grs.com|domain github.com"] = VerisignGithub,
        };
        var service = new WhoisService(transport, new FileCache(null), TimeSpan.FromSeconds(5));

        var responses = await service.LookupAsync("github.com", CancellationToken.None);

        Assert.AreEqual(2, responses.Count);
        Assert.IsTrue(responses[1].Text.Contains("registrar WHOIS query failed", StringComparison.Ordinal));
    }

    [TestMethod]
    public async Task Times_out_instead_of_hanging()
    {
        var service = new WhoisService(new FakeWhoisTransport { Hang = true }, new FileCache(null), TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsExactlyAsync<TimeoutException>(() => service.LookupAsync("github.com", CancellationToken.None));
    }

    [TestMethod]
    [DataRow("whois.denic.de", "-T dn,ace example.de")]
    [DataRow("whois.jprs.jp", "example.de/e")]
    [DataRow("whois.verisign-grs.com", "domain example.de")]
    [DataRow("whois.nic.tr", "example.de")]
    public void Formats_queries_per_server(string server, string expected)
    {
        Assert.AreEqual(expected, WhoisService.FormatQuery(server, "example.de"));
    }

    [TestMethod]
    public void Extracts_referral_servers()
    {
        Assert.AreEqual("whois.verisign-grs.com", WhoisService.ExtractIanaServer(IanaCom));
        Assert.AreEqual("whois.markmonitor.com", WhoisService.ExtractRegistrarServer(VerisignGithub));
        Assert.AreEqual("whois.example.net", WhoisService.ExtractRegistrarServer("Registrar WHOIS Server: https://whois.example.net/"));
        Assert.IsNull(WhoisService.ExtractRegistrarServer("Registrar WHOIS Server: "));
    }

    [TestMethod]
    public void Decodes_utf8_and_falls_back_to_latin1()
    {
        Assert.AreEqual("TRABİS", TcpWhoisTransport.Decode(Encoding.UTF8.GetBytes("TRABİS")));
        Assert.AreEqual("Müller", TcpWhoisTransport.Decode(Encoding.Latin1.GetBytes("Müller")));
    }

    [TestMethod]
    public void Parses_thin_and_thick_responses()
    {
        var info = WhoisParser.Parse("github.com",
        [
            new WhoisResponse("whois.verisign-grs.com", "domain github.com", VerisignGithub),
            new WhoisResponse("whois.markmonitor.com", "github.com", MarkMonitorGithub),
        ]);

        Assert.IsTrue(info.Registered);
        Assert.AreEqual("MarkMonitor Inc.", info.Registrar);
        Assert.AreEqual("292", info.RegistrarIanaId);
        Assert.AreEqual("abusecomplaints@markmonitor.com", info.AbuseEmail);
        Assert.AreEqual(new DateTimeOffset(2007, 10, 9, 18, 20, 50, TimeSpan.Zero), info.Created);
        Assert.AreEqual(new DateTimeOffset(2028, 10, 9, 18, 20, 50, TimeSpan.Zero), info.Expires);
        CollectionAssert.AreEqual(new[] { "clientDeleteProhibited", "clientTransferProhibited" }, info.Status);
        CollectionAssert.AreEqual(new[] { "dns1.p08.nsone.net", "ns-421.awsdns-52.com" }, info.Nameservers);
        Assert.IsFalse(info.DnssecSigned);
        Assert.AreEqual("GitHub, Inc.", info.Contacts["registrant"]);
    }

    [TestMethod]
    public void Parses_nic_tr_layout()
    {
        var info = WhoisParser.Parse("turkiye.gov.tr", [new WhoisResponse("whois.nic.tr", "turkiye.gov.tr", NicTr)]);

        Assert.AreEqual("TRABİS KK", info.Registrar);
        Assert.AreEqual(new DateTimeOffset(2001, 6, 7, 0, 0, 0, TimeSpan.Zero), info.Created);
        Assert.AreEqual(new DateTimeOffset(2027, 6, 6, 0, 0, 0, TimeSpan.Zero), info.Expires);
        CollectionAssert.AreEqual(new[] { "ns1.turkiye.gov.tr", "ns2.turkiye.gov.tr" }, info.Nameservers);
        CollectionAssert.AreEqual(new[] { "Active" }, info.Status);
        Assert.AreEqual("T.C. Cumhurbaşkanlığı Siber Güvenlik Başkanlığı", info.Contacts["registrant"]);
    }

    [TestMethod]
    [DataRow("No match for \"EXAMPLE-NOT-REGISTERED.COM\".\r\n>>> Last update of whois database <<<")]
    [DataRow("% Copyright...\nDomain: example.de\nStatus: free")]
    [DataRow("No entries found for the selected source(s).")]
    public void Detects_unregistered_domains(string text)
    {
        Assert.IsTrue(WhoisParser.IsNotFound(text));
        Assert.IsFalse(WhoisParser.Parse("x", [new WhoisResponse("s", "x", text)]).Registered);
    }

    [TestMethod]
    public void Footer_text_does_not_count_as_not_found()
    {
        Assert.IsFalse(WhoisParser.IsNotFound(VerisignGithub));
    }

    [TestMethod]
    public void Date_parsing_ignores_current_culture()
    {
        var previous = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("tr-TR");
            Assert.AreEqual(new DateTimeOffset(2027, 6, 6, 0, 0, 0, TimeSpan.Zero), WhoisParser.ParseDate("2027-Jun-06."));
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentCulture = previous;
        }
    }
}

internal sealed class FakeWhoisTransport : Dictionary<string, string>, IWhoisTransport
{
    public List<string> Queries { get; } = new();
    public bool Hang { get; init; }

    public async Task<string> QueryAsync(string server, string query, CancellationToken ct)
    {
        if (Hang) await Task.Delay(Timeout.Infinite, ct);
        var key = $"{server}|{query}";
        lock (Queries) Queries.Add(key);
        return TryGetValue(key, out var text) ? text : throw new System.Net.Sockets.SocketException(10061);
    }
}

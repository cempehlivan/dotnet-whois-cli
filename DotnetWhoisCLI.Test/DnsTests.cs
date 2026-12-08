using System.Buffers.Binary;
using System.Net;
using System.Text;
using DotnetWhoisCLI.Services.Dns;

namespace DotnetWhoisCLI.Test;

[TestClass]
public class DnsTests
{
    private static readonly IPEndPoint Server = new(IPAddress.Loopback, 53);

    [TestMethod]
    public void Builds_query_with_question_and_edns()
    {
        var query = DnsMessage.BuildQuery(0x1234, "example.com", DnsType.MX);

        Assert.AreEqual(0x1234, BinaryPrimitives.ReadUInt16BigEndian(query));
        Assert.AreEqual(1, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(4)));  // QDCOUNT
        Assert.AreEqual(1, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(10))); // ARCOUNT (OPT)

        var offset = 12;
        Assert.AreEqual("example.com", DnsMessage.ReadName(query, ref offset));
        Assert.AreEqual((ushort)DnsType.MX, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(offset)));
    }

    [TestMethod]
    public void Parses_common_record_types_with_compression()
    {
        var response = DnsTestMessages.Response(7, "example.com", (DnsType)255,
            (DnsType.A, 60, [93, 184, 216, 34]),
            (DnsType.AAAA, 60, IPAddress.Parse("2606:2800:220:1::1").GetAddressBytes()),
            (DnsType.MX, 300, [0, 10, 0xC0, 12]),                                   // "10 example.com" via pointer
            (DnsType.NS, 300, DnsTestMessages.Name("ns1.example.net")),
            (DnsType.TXT, 300, DnsTestMessages.Txt("v=spf1 include:_spf.example.net ", "-all")),
            (DnsType.CAA, 300, [0, 5, .. "issue"u8, .. "letsencrypt.org"u8]),
            (DnsType.DS, 300, [0x30, 0x39, 13, 2, 0xAB, 0xCD]));

        var parsed = DnsMessage.Parse(response);

        Assert.AreEqual(DnsRcode.NoError, parsed.Rcode);
        var values = parsed.Answers.Select(a => $"{a.Type} {a.Value}").ToList();
        CollectionAssert.AreEqual(new[]
        {
            "A 93.184.216.34",
            "AAAA 2606:2800:220:1::1",
            "MX 10 example.com",
            "NS ns1.example.net",
            "TXT v=spf1 include:_spf.example.net -all",
            "CAA 0 issue \"letsencrypt.org\"",
            "DS 12345 13 2 ABCD",
        }, values);
        Assert.IsTrue(parsed.Answers.All(a => a.Name == "example.com"));
    }

    [TestMethod]
    public void Parses_soa()
    {
        byte[] rdata =
        [
            .. DnsTestMessages.Name("ns.example.com"), .. DnsTestMessages.Name("hostmaster.example.com"),
            0, 0, 0, 1, 0, 0, 0x1C, 0x20, 0, 0, 0x03, 0x84, 0, 0x12, 0x75, 0, 0, 1, 0x51, 0x80,
        ];
        var parsed = DnsMessage.Parse(DnsTestMessages.Response(1, "example.com", DnsType.SOA, (DnsType.SOA, 3600, rdata)));

        Assert.AreEqual("ns.example.com hostmaster.example.com serial=1 refresh=7200 retry=900 expire=1209600 minimum=86400", parsed.Answers[0].Value);
    }

    [TestMethod]
    public void Compression_pointer_loop_is_rejected_instead_of_hanging()
    {
        var response = DnsTestMessages.Response(1, "example.com", DnsType.A);
        // Append an answer whose name is a pointer to itself, and bump ANCOUNT.
        var loopOffset = response.Length;
        response = [.. response, (byte)(0xC0 | (loopOffset >> 8)), (byte)loopOffset, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0];
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6), 1);

        Assert.ThrowsExactly<DnsFormatException>(() => DnsMessage.Parse(response));
    }

    [TestMethod]
    public void Truncated_message_is_rejected()
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsMessage.Parse([0, 1, 0x81, 0x80, 0, 0, 0, 1]));
    }

    [TestMethod]
    public async Task Resolver_retries_over_tcp_when_udp_answer_is_truncated()
    {
        var transport = new FakeDnsTransport
        {
            Udp = q => DnsTestMessages.Response(Id(q), "example.com", DnsType.TXT, flags: 0x8380),  // TC set
            Tcp = q => DnsTestMessages.Response(Id(q), "example.com", DnsType.TXT, (DnsType.TXT, 60, DnsTestMessages.Txt("big"))),
        };
        var resolver = new DnsResolver(transport, Server, TimeSpan.FromSeconds(5));

        var records = await resolver.QueryAsync("example.com", DnsType.TXT, CancellationToken.None);

        Assert.AreEqual(1, transport.TcpCalls);
        Assert.AreEqual("big", records.Single().Value);
    }

    [TestMethod]
    public async Task Resolver_returns_empty_for_nxdomain_and_throws_for_servfail()
    {
        var nx = new DnsResolver(new FakeDnsTransport { Udp = q => DnsTestMessages.Response(Id(q), "nope.example", DnsType.A, flags: 0x8183) }, Server, TimeSpan.FromSeconds(5));
        Assert.AreEqual(0, (await nx.QueryAsync("nope.example", DnsType.A, CancellationToken.None)).Count);

        var servfail = new DnsResolver(new FakeDnsTransport { Udp = q => DnsTestMessages.Response(Id(q), "x.example", DnsType.A, flags: 0x8182) }, Server, TimeSpan.FromSeconds(5));
        var ex = await Assert.ThrowsExactlyAsync<DnsQueryException>(() => servfail.QueryAsync("x.example", DnsType.A, CancellationToken.None));
        Assert.AreEqual("SERVFAIL", ex.Message);
    }

    [TestMethod]
    public async Task Resolver_reports_timeouts()
    {
        var resolver = new DnsResolver(new FakeDnsTransport { Hang = true }, Server, TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsExactlyAsync<TimeoutException>(() => resolver.QueryAsync("example.com", DnsType.A, CancellationToken.None));
    }

    [TestMethod]
    [DataRow("8.8.4.4", "4.4.8.8.in-addr.arpa")]
    [DataRow("2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")]
    public void Builds_reverse_names(string ip, string expected)
    {
        Assert.AreEqual(expected, DnsResolver.ReverseName(IPAddress.Parse(ip)));
    }

    [TestMethod]
    public void Parses_dns_server_argument()
    {
        Assert.AreEqual(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53), DnsResolver.ParseServer("1.1.1.1"));
        Assert.AreEqual(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 5353), DnsResolver.ParseServer("1.1.1.1:5353"));
        Assert.AreEqual(new IPEndPoint(IPAddress.Parse("2606:4700::1111"), 53), DnsResolver.ParseServer("[2606:4700::1111]"));
    }

    private static ushort Id(byte[] query) => BinaryPrimitives.ReadUInt16BigEndian(query);
}

internal sealed class FakeDnsTransport : IDnsTransport
{
    public Func<byte[], byte[]>? Udp { get; init; }
    public Func<byte[], byte[]>? Tcp { get; init; }
    public bool Hang { get; init; }
    public int TcpCalls { get; private set; }

    public async Task<byte[]> SendUdpAsync(byte[] query, IPEndPoint server, CancellationToken ct)
    {
        if (Hang) await Task.Delay(Timeout.Infinite, ct);
        return Udp!(query);
    }

    public Task<byte[]> SendTcpAsync(byte[] query, IPEndPoint server, CancellationToken ct)
    {
        TcpCalls++;
        return Task.FromResult(Tcp!(query));
    }
}

internal static class DnsTestMessages
{
    public static byte[] Name(string name)
    {
        var bytes = new List<byte>();
        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(Encoding.ASCII.GetBytes(label));
        }
        bytes.Add(0);
        return bytes.ToArray();
    }

    public static byte[] Txt(params string[] parts) =>
        parts.SelectMany(p => new[] { (byte)p.Length }.Concat(Encoding.UTF8.GetBytes(p))).ToArray();

    /// <summary>A response with one question; every answer's owner name is a pointer to the question (offset 12).</summary>
    public static byte[] Response(ushort id, string qname, DnsType qtype, params (DnsType Type, uint Ttl, byte[] Rdata)[] answers) =>
        Response(id, qname, qtype, 0x8180, answers);

    public static byte[] Response(ushort id, string qname, DnsType qtype, ushort flags, params (DnsType Type, uint Ttl, byte[] Rdata)[] answers)
    {
        var bytes = new List<byte>();
        void U16(int v) { bytes.Add((byte)(v >> 8)); bytes.Add((byte)v); }
        void U32(uint v) { U16((int)(v >> 16)); U16((int)(v & 0xFFFF)); }

        U16(id); U16(flags); U16(1); U16(answers.Length); U16(0); U16(0);
        bytes.AddRange(Name(qname));
        U16((ushort)qtype); U16(1);

        foreach (var (type, ttl, rdata) in answers)
        {
            bytes.Add(0xC0); bytes.Add(12);
            U16((ushort)type); U16(1); U32(ttl); U16(rdata.Length);
            bytes.AddRange(rdata);
        }
        return bytes.ToArray();
    }

    public static byte[] Response(ushort id, string qname, DnsType qtype, ushort flags) => Response(id, qname, qtype, flags, []);
}

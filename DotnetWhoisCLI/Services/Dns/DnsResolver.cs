using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Services.Dns;

public interface IDnsTransport
{
    Task<byte[]> SendUdpAsync(byte[] query, IPEndPoint server, CancellationToken ct);
    Task<byte[]> SendTcpAsync(byte[] query, IPEndPoint server, CancellationToken ct);
}

public sealed class SocketDnsTransport : IDnsTransport
{
    public async Task<byte[]> SendUdpAsync(byte[] query, IPEndPoint server, CancellationToken ct)
    {
        using var udp = new UdpClient(server.AddressFamily);
        await udp.SendAsync(query, server, ct).ConfigureAwait(false);
        var id = BinaryPrimitives.ReadUInt16BigEndian(query);

        // Ignore stray datagrams that do not belong to this query (different source or ID).
        while (true)
        {
            var result = await udp.ReceiveAsync(ct).ConfigureAwait(false);
            if (result.RemoteEndPoint.Address.Equals(server.Address) && result.Buffer.Length >= 2
                && BinaryPrimitives.ReadUInt16BigEndian(result.Buffer) == id)
                return result.Buffer;
        }
    }

    public async Task<byte[]> SendTcpAsync(byte[] query, IPEndPoint server, CancellationToken ct)
    {
        using var tcp = new TcpClient(server.AddressFamily);
        await tcp.ConnectAsync(server, ct).ConfigureAwait(false);
        await using var stream = tcp.GetStream();

        var framed = new byte[query.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)query.Length);
        query.CopyTo(framed, 2);
        await stream.WriteAsync(framed, ct).ConfigureAwait(false);

        var lengthBytes = new byte[2];
        await stream.ReadExactlyAsync(lengthBytes, ct).ConfigureAwait(false);
        var response = new byte[BinaryPrimitives.ReadUInt16BigEndian(lengthBytes)];
        await stream.ReadExactlyAsync(response, ct).ConfigureAwait(false);
        return response;
    }
}

public sealed class DnsQueryException(string message) : Exception(message);

/// <summary>Stub resolver: sends recursive queries to one server over UDP and retries over TCP when truncated.</summary>
public sealed class DnsResolver
{
    private readonly IDnsTransport _transport;
    private readonly TimeSpan _timeout;

    public IPEndPoint Server { get; }

    public DnsResolver(IDnsTransport transport, IPEndPoint server, TimeSpan timeout)
    {
        _transport = transport;
        Server = server;
        _timeout = timeout;
    }

    /// <summary>Returns the answer records. NXDOMAIN and NOERROR/NODATA return an empty list; other errors throw.</summary>
    public async Task<IReadOnlyList<DnsRecord>> QueryAsync(string name, DnsType type, CancellationToken ct)
    {
        var id = (ushort)RandomNumberGenerator.GetInt32(0, ushort.MaxValue + 1);
        var query = DnsMessage.BuildQuery(id, name, type);

        var response = await AppInfo.WithTimeout(_timeout, ct, async token =>
        {
            var parsed = DnsMessage.Parse(await _transport.SendUdpAsync(query, Server, token).ConfigureAwait(false));
            if (parsed.Truncated)
                parsed = DnsMessage.Parse(await _transport.SendTcpAsync(query, Server, token).ConfigureAwait(false));
            return parsed;
        }).ConfigureAwait(false);

        if (response.Id != id || !response.IsResponse)
            throw new DnsQueryException("Mismatched DNS response.");

        return response.Rcode switch
        {
            DnsRcode.NoError or DnsRcode.NXDomain => response.Answers,
            _ => throw new DnsQueryException(response.Rcode.ToString().ToUpperInvariant()),
        };
    }

    /// <summary>
    /// The first usable DNS server configured on an active network interface (IPv4 preferred), or Cloudflare's 1.1.1.1.
    /// </summary>
    public static IPEndPoint GetSystemResolver()
    {
        try
        {
            var servers = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .SelectMany(n =>
                {
                    try { return n.GetIPProperties().DnsAddresses; }
                    catch (NetworkInformationException) { return Enumerable.Empty<IPAddress>(); }
                    catch (PlatformNotSupportedException) { return Enumerable.Empty<IPAddress>(); }
                })
                .Where(a => !a.IsIPv6SiteLocal && !a.IsIPv6LinkLocal && !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any))
                .ToList();

            var preferred = servers.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? servers.FirstOrDefault();
            if (preferred is not null)
                return new IPEndPoint(preferred, 53);
        }
        catch (NetworkInformationException) { }
        catch (PlatformNotSupportedException) { }

        return new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53);
    }

    /// <summary>Parses "1.1.1.1", "1.1.1.1:5353", "[2606:4700::1111]:53" or a host name.</summary>
    public static IPEndPoint ParseServer(string value)
    {
        if (IPEndPoint.TryParse(value, out var endpoint))
        {
            if (endpoint.Port == 0) endpoint.Port = 53;
            return endpoint;
        }

        var addresses = System.Net.Dns.GetHostAddresses(value);
        var address = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addresses.FirstOrDefault()
            ?? throw new ArgumentException($"Could not resolve DNS server '{value}'.");
        return new IPEndPoint(address, 53);
    }

    public static string ReverseName(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
            return string.Join('.', bytes.Reverse()) + ".in-addr.arpa";

        var nibbles = bytes.SelectMany(b => new[] { b >> 4, b & 0xF }).Reverse().Select(n => n.ToString("x"));
        return string.Join('.', nibbles) + ".ip6.arpa";
    }
}

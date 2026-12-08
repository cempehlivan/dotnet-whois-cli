using System.Buffers.Binary;
using System.Net;
using System.Text;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Services.Dns;

public enum DnsType : ushort
{
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    OPT = 41,
    DS = 43,
    CAA = 257,
}

public enum DnsRcode
{
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NXDomain = 3,
    NotImp = 4,
    Refused = 5,
}

public sealed class DnsFormatException(string message) : Exception(message);

public sealed record DnsResponse(ushort Id, bool IsResponse, bool Truncated, DnsRcode Rcode, IReadOnlyList<DnsRecord> Answers);

/// <summary>Minimal DNS wire-format encoder/decoder (RFC 1035) with the record types this tool displays.</summary>
public static class DnsMessage
{
    private const int MaxPointerJumps = 64;
    private const ushort EdnsUdpPayload = 1232;

    public static byte[] BuildQuery(ushort id, string name, DnsType type)
    {
        using var ms = new MemoryStream();

        void WriteU16(ushort value)
        {
            ms.WriteByte((byte)(value >> 8));
            ms.WriteByte((byte)value);
        }

        WriteU16(id);
        WriteU16(0x0100); // RD
        WriteU16(1);      // QDCOUNT
        WriteU16(0);      // ANCOUNT
        WriteU16(0);      // NSCOUNT
        WriteU16(1);      // ARCOUNT (EDNS0 OPT)

        foreach (var label in name.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length > 63)
                throw new ArgumentException($"DNS label '{label}' is longer than 63 bytes.", nameof(name));
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0);
        WriteU16((ushort)type);
        WriteU16(1); // IN

        // EDNS0 OPT pseudo-record: root name, type 41, class = UDP payload size, TTL 0, RDLEN 0.
        ms.WriteByte(0);
        WriteU16((ushort)DnsType.OPT);
        WriteU16(EdnsUdpPayload);
        WriteU16(0);
        WriteU16(0);
        WriteU16(0);

        return ms.ToArray();
    }

    public static DnsResponse Parse(byte[] message)
    {
        if (message.Length < 12)
            throw new DnsFormatException("DNS response is shorter than the 12-byte header.");

        var span = message.AsSpan();
        var id = BinaryPrimitives.ReadUInt16BigEndian(span);
        var flags = BinaryPrimitives.ReadUInt16BigEndian(span[2..]);
        var qd = BinaryPrimitives.ReadUInt16BigEndian(span[4..]);
        var an = BinaryPrimitives.ReadUInt16BigEndian(span[6..]);

        var offset = 12;
        for (var i = 0; i < qd; i++)
        {
            ReadName(message, ref offset);
            offset += 4;
        }

        var answers = new List<DnsRecord>();
        for (var i = 0; i < an; i++)
        {
            var name = ReadName(message, ref offset);
            Require(message, offset, 10);
            var type = (DnsType)BinaryPrimitives.ReadUInt16BigEndian(span[offset..]);
            var ttl = BinaryPrimitives.ReadUInt32BigEndian(span[(offset + 4)..]);
            var rdLength = BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 8)..]);
            offset += 10;
            Require(message, offset, rdLength);

            var value = FormatRdata(message, type, offset, rdLength);
            offset += rdLength;

            if (value is not null)
                answers.Add(new DnsRecord(name, TypeName(type), ttl, value));
        }

        return new DnsResponse(id, (flags & 0x8000) != 0, (flags & 0x0200) != 0, (DnsRcode)(flags & 0x000F), answers);
    }

    public static string TypeName(DnsType type) => Enum.IsDefined(type) ? type.ToString() : $"TYPE{(ushort)type}";

    private static string? FormatRdata(byte[] msg, DnsType type, int start, int length)
    {
        var rdata = msg.AsSpan(start, length);
        switch (type)
        {
            case DnsType.A when length == 4:
            case DnsType.AAAA when length == 16:
                return new IPAddress(rdata).ToString();

            case DnsType.NS:
            case DnsType.CNAME:
            case DnsType.PTR:
            {
                var pos = start;
                return ReadName(msg, ref pos);
            }

            case DnsType.MX when length >= 3:
            {
                var preference = BinaryPrimitives.ReadUInt16BigEndian(rdata);
                var pos = start + 2;
                var exchange = ReadName(msg, ref pos);
                return $"{preference} {(exchange.Length == 0 ? "." : exchange)}";
            }

            case DnsType.SOA:
            {
                var pos = start;
                var mname = ReadName(msg, ref pos);
                var rname = ReadName(msg, ref pos);
                Require(msg, pos, 20);
                var s = msg.AsSpan(pos);
                return $"{mname} {rname} serial={BinaryPrimitives.ReadUInt32BigEndian(s)} refresh={BinaryPrimitives.ReadUInt32BigEndian(s[4..])} " +
                       $"retry={BinaryPrimitives.ReadUInt32BigEndian(s[8..])} expire={BinaryPrimitives.ReadUInt32BigEndian(s[12..])} " +
                       $"minimum={BinaryPrimitives.ReadUInt32BigEndian(s[16..])}";
            }

            case DnsType.TXT:
            {
                // A TXT record is a sequence of <length><bytes> strings; SPF/DKIM split long values this way
                // and expect them to be concatenated without separators.
                var sb = new StringBuilder();
                var pos = 0;
                while (pos < length)
                {
                    var len = rdata[pos++];
                    if (pos + len > length) break;
                    sb.Append(Encoding.UTF8.GetString(rdata.Slice(pos, len)));
                    pos += len;
                }
                return sb.ToString();
            }

            case DnsType.CAA when length >= 2:
            {
                var flags = rdata[0];
                var tagLength = rdata[1];
                if (2 + tagLength > length) return null;
                var tag = Encoding.ASCII.GetString(rdata.Slice(2, tagLength));
                var value = Encoding.UTF8.GetString(rdata[(2 + tagLength)..]);
                return $"{flags} {tag} \"{value}\"";
            }

            case DnsType.DS when length >= 4:
            {
                var keyTag = BinaryPrimitives.ReadUInt16BigEndian(rdata);
                return $"{keyTag} {rdata[2]} {rdata[3]} {Convert.ToHexString(rdata[4..])}";
            }

            case DnsType.OPT:
                return null;

            default:
                return Convert.ToHexString(rdata);
        }
    }

    /// <summary>
    /// Reads a (possibly compressed) domain name. Compression pointers must point backwards and the number of jumps
    /// is limited, so malicious pointer loops cannot hang the parser.
    /// </summary>
    public static string ReadName(byte[] msg, ref int offset)
    {
        var labels = new List<string>();
        var pos = offset;
        var jumps = 0;
        var endOfName = -1;
        var totalLength = 0;

        while (true)
        {
            Require(msg, pos, 1);
            var len = msg[pos];

            if ((len & 0xC0) == 0xC0)
            {
                Require(msg, pos, 2);
                var pointer = ((len & 0x3F) << 8) | msg[pos + 1];
                if (endOfName < 0) endOfName = pos + 2;
                if (++jumps > MaxPointerJumps || pointer >= pos)
                    throw new DnsFormatException("Invalid DNS name compression pointer.");
                pos = pointer;
                continue;
            }

            if ((len & 0xC0) != 0)
                throw new DnsFormatException("Unsupported DNS label type.");

            pos++;
            if (len == 0)
                break;

            Require(msg, pos, len);
            totalLength += len + 1;
            if (totalLength > 255)
                throw new DnsFormatException("DNS name is longer than 255 bytes.");
            labels.Add(Encoding.ASCII.GetString(msg, pos, len));
            pos += len;
        }

        offset = endOfName >= 0 ? endOfName : pos;
        return string.Join('.', labels);
    }

    private static void Require(byte[] msg, int offset, int count)
    {
        if (offset < 0 || offset + count > msg.Length)
            throw new DnsFormatException("DNS response is truncated or malformed.");
    }
}

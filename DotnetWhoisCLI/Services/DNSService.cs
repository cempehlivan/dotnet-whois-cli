using System.Net;
using System.Net.Sockets;
using System.Text;

public static class DNSService
{
    private static List<(string Key, string Value)> rows = new List<(string Key, string Value)>();

    public static void PrintDNSTable(string domain, string? nameServer = null, int timeoutMs = 3000)
    {
        try
        {
            List<(string Type, string Data)> localrows = new List<(string Type, string Data)>();

            if (string.IsNullOrWhiteSpace(domain)) return;
            domain = domain.Trim('.').ToLowerInvariant();

            if (string.IsNullOrWhiteSpace(nameServer)) nameServer = "1.1.1.1";


            var types = new (string label, ushort qtype)[]
            {
            ("A", 1),
            ("AAAA", 28),
            ("MX", 15),
            ("NS", 2),
            ("SOA", 6),
            };

            foreach (var (label, qtype) in types)
            {
                try
                {
                    var answers = QueryDns(domain, qtype, nameServer!, timeoutMs);
                    foreach (var a in answers)
                        localrows.Add((label, a));
                }
                catch (Exception ex)
                {
                    localrows.Add((label, $"(error: {ex.Message})"));
                }
            }

            rows = localrows.Select(r => (r.Type, r.Data)).ToList();
        }
        catch
        {
        }
    }

    private static List<string> QueryDns(string qname, ushort qtype, string server, int timeoutMs)
    {
        var result = new List<string>();
        var endpoint = new IPEndPoint(IPAddress.Parse(server), 53);

        var id = (ushort)Random.Shared.Next(0, 0xFFFF);
        var buf = BuildQueryPacket(id, qname, qtype, 1); // IN=1

        using var udp = new UdpClient();
        udp.Client.SendTimeout = timeoutMs;
        udp.Client.ReceiveTimeout = timeoutMs;

        udp.Send(buf, buf.Length, endpoint);
        var remote = (IPEndPoint?)null;
        var resp = udp.Receive(ref remote);

        if (resp.Length < 12) return result;
        var span = resp.AsSpan();

        ushort respId = ReadU16(span, 0);
        if (respId != id) return result;

        ushort flags = ReadU16(span, 2);
        bool isResponse = (flags & 0x8000) != 0;
        if (!isResponse) return result;

        ushort qdCount = ReadU16(span, 4);
        ushort anCount = ReadU16(span, 6);
        ushort nsCount = ReadU16(span, 8);
        ushort arCount = ReadU16(span, 10);

        int offset = 12;

        for (int i = 0; i < qdCount; i++)
        {
            ReadName(resp, ref offset);
            offset += 4;
        }

        int totalRR = anCount;
        for (int i = 0; i < totalRR; i++)
        {
            var name = ReadName(resp, ref offset);
            if (offset + 10 > resp.Length) break;
            ushort type = ReadU16(span, offset); offset += 2;
            ushort @class = ReadU16(span, offset); offset += 2;
            uint ttl = ReadU32(span, offset); offset += 4;
            ushort rdlength = ReadU16(span, offset); offset += 2;

            if (offset + rdlength > resp.Length) break;
            var rdata = resp.AsSpan(offset, rdlength).ToArray();
            offset += rdlength;

            switch (type)
            {
                case 1: // A
                    if (rdata.Length == 4)
                        result.Add($"{name} → {new IPAddress(rdata)} (TTL {ttl}s)");
                    break;
                case 28: // AAAA
                    if (rdata.Length == 16)
                        result.Add($"{name} → {new IPAddress(rdata)} (TTL {ttl}s)");
                    break;
                case 15: // MX
                    {
                        if (rdata.Length >= 3)
                        {
                            ushort pref = (ushort)((rdata[0] << 8) | rdata[1]);
                            int ro = 2;
                            string exch = ReadName(resp, ref ro, baseOffset: offset - rdlength);
                            result.Add($"{name} → {exch} (pref {pref}, TTL {ttl}s)");
                        }
                        break;
                    }
                case 2: // NS
                    {
                        int ro = 0;
                        string ns = ReadName(resp, ref ro, baseOffset: offset - rdlength);
                        result.Add($"{name} → {ns} (TTL {ttl}s)");
                        break;
                    }
                case 6: // SOA
                    {
                        int ro = 0;
                        string mname = ReadName(resp, ref ro, baseOffset: offset - rdlength);
                        string rname = ReadName(resp, ref ro, baseOffset: offset - rdlength);
                        if (ro + 20 <= rdata.Length)
                        {
                            uint serial = ReadU32(rdata, ro); ro += 4;
                            uint refresh = ReadU32(rdata, ro); ro += 4;
                            uint retry = ReadU32(rdata, ro); ro += 4;
                            uint expire = ReadU32(rdata, ro); ro += 4;
                            uint minimum = ReadU32(rdata, ro); ro += 4;
                            result.Add($"{name} → MNAME={mname}, RNAME={rname}, SERIAL={serial}, REFRESH={refresh}, RETRY={retry}, EXPIRE={expire}, MINIMUM={minimum} (TTL {ttl}s)");
                        }
                        break;
                    }
                default:
                    break;
            }
        }

        return result;
    }

    private static byte[] BuildQueryPacket(ushort id, string qname, ushort qtype, ushort qclass)
    {
        var ms = new MemoryStream();
        var bw = new BinaryWriter(ms);

        // Header
        bw.Write(Swap(id));                  // ID
        bw.Write(Swap((ushort)0x0100));      // flags: recursion desired
        bw.Write(Swap((ushort)1));           // QDCOUNT
        bw.Write(Swap((ushort)0));           // ANCOUNT
        bw.Write(Swap((ushort)0));           // NSCOUNT
        bw.Write(Swap((ushort)0));           // ARCOUNT

        // Question
        foreach (var label in qname.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            bw.Write((byte)bytes.Length);
            bw.Write(bytes);
        }
        bw.Write((byte)0x00);                // end of name
        bw.Write(Swap(qtype));               // QTYPE
        bw.Write(Swap(qclass));              // QCLASS (IN)

        return ms.ToArray();
    }

    private static ushort Swap(ushort x) => (ushort)((x >> 8) | (x << 8));
    private static uint ReadU32(ReadOnlySpan<byte> s, int offset) =>
        (uint)((s[offset] << 24) | (s[offset + 1] << 16) | (s[offset + 2] << 8) | s[offset + 3]);
    private static ushort ReadU16(ReadOnlySpan<byte> s, int offset) =>
        (ushort)((s[offset] << 8) | s[offset + 1]);
    private static uint ReadU32(byte[] s, int offset) =>
        (uint)((s[offset] << 24) | (s[offset + 1] << 16) | (s[offset + 2] << 8) | s[offset + 3]);

    private static string ReadName(byte[] msg, ref int offset, int? baseOffset = null)
    {
        int start = baseOffset ?? 0;
        int pos = baseOffset.HasValue ? start + offset : offset;

        var labels = new List<string>();
        int jumped = 0;
        int originalPos = pos;

        while (pos < msg.Length)
        {
            byte len = msg[pos++];
            if (len == 0)
                break;

            if ((len & 0xC0) == 0xC0)
            {
                if (pos >= msg.Length) break;
                byte b2 = msg[pos++];
                int ptr = ((len & 0x3F) << 8) | b2;
                if (jumped == 0) originalPos = pos;
                pos = ptr;
                jumped = 1;
                continue;
            }

            if (pos + len > msg.Length) break;
            var label = Encoding.ASCII.GetString(msg, pos, len);
            labels.Add(label);
            pos += len;
        }

        if (jumped == 1)
        {
            if (!baseOffset.HasValue)
                offset = originalPos;
            else
                offset = originalPos - start;
        }
        else
        {
            if (!baseOffset.HasValue)
                offset = pos;
            else
                offset = pos - start;
        }

        return string.Join('.', labels);
    }

    public static void RenderTable()
    {
        if (rows?.Any() == true)
        {
            Console.WriteLine("----- DNS Records -----");

            int keyWidth = Math.Max(4, rows.Any() ? rows.Max(r => r.Key.Length) : 4);
            int valWidth = Math.Max(10, rows.Any() ? rows.Max(r => r.Value.Length) : 10);
            int total = Math.Min(140, keyWidth + 3 + valWidth);
            string sep = new string('─', total);

            Console.WriteLine(sep);
            foreach (var (k, v) in rows)
            {
                Console.WriteLine($"{k.PadRight(keyWidth)} │ {v}");
            }
            Console.WriteLine(sep);
        }
    }
}

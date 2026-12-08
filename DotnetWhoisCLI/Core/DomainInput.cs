using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace DotnetWhoisCLI.Core;

/// <summary>A user-supplied domain, normalized to a host name.</summary>
public sealed record DomainInput(string Original, string Host, string HostUnicode)
{
    private static readonly IdnMapping Idn = new() { AllowUnassigned = false, UseStd3AsciiRules = false };
    private static readonly Regex LabelPattern = new("^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$", RegexOptions.CultureInvariant);

    /// <summary>
    /// Parses inputs such as "Example.com", "https://www.example.com:8443/path?q=1", "bücher.de" or "example.com."
    /// into a lower-case ASCII host. Returns false with a user-facing message for invalid input.
    /// </summary>
    public static bool TryParse(string? input, out DomainInput? result, out string? error)
    {
        result = null;
        error = null;

        var text = input?.Trim() ?? "";
        if (text.Length == 0)
        {
            error = "Empty input. Please provide a domain, e.g. whois example.com";
            return false;
        }

        string host;
        if (text.Contains("://", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
            {
                error = $"'{text}' is not a valid URL.";
                return false;
            }
            // IdnHost would already be punycode; use the raw Host so the IDN conversion below is uniform.
            host = uri.Host;
        }
        else
        {
            host = text;
            var cut = host.IndexOfAny(['/', '?', '#']);
            if (cut >= 0) host = host[..cut];

            var at = host.LastIndexOf('@');
            if (at >= 0) host = host[(at + 1)..];

            // Strip a port, but leave bare IPv6 literals alone so they are rejected below.
            var colon = host.LastIndexOf(':');
            if (colon >= 0 && host.IndexOf(':') == colon)
                host = host[..colon];
        }

        host = host.Trim().TrimEnd('.');
        if (host.StartsWith('[') && host.EndsWith(']'))
            host = host[1..^1];

        if (IPAddress.TryParse(host, out _))
        {
            error = $"'{host}' is an IP address. Please provide a domain name.";
            return false;
        }

        string ascii;
        try
        {
            // GetAscii also lower-cases using invariant rules, so "GITHUB.COM" stays "github.com" on tr-TR.
            ascii = Idn.GetAscii(host.ToLowerInvariant());
        }
        catch (ArgumentException)
        {
            error = $"'{host}' is not a valid domain name.";
            return false;
        }

        ascii = ascii.ToLowerInvariant();
        var labels = ascii.Split('.');
        if (labels.Length < 2 || ascii.Length > 253 || labels.Any(l => !LabelPattern.IsMatch(l)))
        {
            error = $"'{host}' is not a valid domain name, e.g. whois example.com";
            return false;
        }

        if (labels[^1].All(char.IsAsciiDigit))
        {
            error = $"'{host}' is not a valid domain name.";
            return false;
        }

        string unicode;
        try { unicode = Idn.GetUnicode(ascii); }
        catch (ArgumentException) { unicode = ascii; }

        result = new DomainInput(text, ascii, unicode);
        return true;
    }
}

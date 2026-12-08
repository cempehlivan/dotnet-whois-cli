using System.Globalization;
using DotnetWhoisCLI.Core;

namespace DotnetWhoisCLI.Test;

[TestClass]
public class DomainInputTests
{
    [TestMethod]
    [DataRow("github.com", "github.com")]
    [DataRow("  GitHub.COM  ", "github.com")]
    [DataRow("https://www.example.com/path?q=1#x", "www.example.com")]
    [DataRow("http://example.com:8080", "example.com")]
    [DataRow("example.com:8443/path", "example.com")]
    [DataRow("example.com?x=1", "example.com")]
    [DataRow("example.com.", "example.com")]
    [DataRow("user@example.com", "example.com")]
    [DataRow("mail.google.com", "mail.google.com")]
    public void Parses_hosts(string input, string expected)
    {
        Assert.IsTrue(DomainInput.TryParse(input, out var result, out var error), error);
        Assert.AreEqual(expected, result!.Host);
    }

    [TestMethod]
    public void Only_a_leading_www_is_kept_and_never_removed_from_the_middle()
    {
        // The old implementation replaced "www." anywhere, turning "swww.com" into "scom".
        Assert.IsTrue(DomainInput.TryParse("https://www.swww.com", out var result, out _));
        Assert.AreEqual("www.swww.com", result!.Host);
    }

    [TestMethod]
    public void Converts_idn_to_punycode()
    {
        Assert.IsTrue(DomainInput.TryParse("Bücher.de", out var result, out _));
        Assert.AreEqual("xn--bcher-kva.de", result!.Host);
        Assert.AreEqual("bücher.de", result.HostUnicode);
    }

    [TestMethod]
    public void Lower_casing_is_culture_invariant_under_turkish_culture()
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("tr-TR");
            Assert.IsTrue(DomainInput.TryParse("GITHUB.IO", out var result, out _));
            Assert.AreEqual("github.io", result!.Host);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("   ")]
    [DataRow("localhost")]
    [DataRow("1.2.3.4")]
    [DataRow("[2001:db8::1]")]
    [DataRow("exa mple.com")]
    [DataRow("-bad-.com")]
    [DataRow("example.123")]
    public void Rejects_invalid_input(string input)
    {
        Assert.IsFalse(DomainInput.TryParse(input, out var result, out var error));
        Assert.IsNull(result);
        Assert.IsFalse(string.IsNullOrEmpty(error));
    }
}

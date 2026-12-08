using DotnetWhoisCLI.Core;

namespace DotnetWhoisCLI.Test;

[TestClass]
public class PublicSuffixListTests
{
    private const string Sample = """
        // ===BEGIN ICANN DOMAINS===
        com
        tr
        com.tr
        gov.tr
        uk
        co.uk
        *.ck
        !www.ck
        // Unicode rule, must match punycode hosts
        公司.cn
        cn
        // ===END ICANN DOMAINS===
        // ===BEGIN PRIVATE DOMAINS===
        github.io
        // ===END PRIVATE DOMAINS===
        """;

    private static readonly PublicSuffixList List = PublicSuffixList.Parse(Sample);

    [TestMethod]
    [DataRow("github.com", "github.com")]
    [DataRow("mail.google.com", "google.com")]
    [DataRow("www.turkiye.gov.tr", "turkiye.gov.tr")]
    [DataRow("example.com.tr", "example.com.tr")]
    [DataRow("a.b.example.co.uk", "example.co.uk")]
    [DataRow("www.foo.bar.ck", "foo.bar.ck")]
    [DataRow("www.ck", "www.ck")]
    [DataRow("foo.xn--55qx5d.cn", "foo.xn--55qx5d.cn")]
    [DataRow("example.unlistedtld", "example.unlistedtld")]
    public void Finds_registrable_domain(string host, string expected)
    {
        Assert.AreEqual(expected, List.GetRegistrableDomain(host));
    }

    [TestMethod]
    public void Private_section_is_ignored()
    {
        // whois/RDAP only know "github.io", not "user.github.io".
        Assert.AreEqual("github.io", List.GetRegistrableDomain("user.github.io"));
    }

    [TestMethod]
    [DataRow("com.tr")]
    [DataRow("com")]
    [DataRow("bar.ck")]
    public void Public_suffix_itself_is_not_registrable(string host)
    {
        Assert.IsNull(List.GetRegistrableDomain(host));
    }

    [TestMethod]
    [DataRow("www.turkiye.gov.tr", "turkiye.gov.tr")]
    [DataRow("shop.example.co.uk", "example.co.uk")]
    [DataRow("mail.google.com", "google.com")]
    [DataRow("www.example.de", "example.de")]
    public void Fallback_heuristic_handles_common_second_level_domains(string host, string expected)
    {
        Assert.IsFalse(PublicSuffixList.Fallback.IsLoaded);
        Assert.AreEqual(expected, PublicSuffixList.Fallback.GetRegistrableDomain(host));
    }
}

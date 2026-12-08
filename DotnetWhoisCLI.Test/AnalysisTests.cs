using DotnetWhoisCLI.Cli;
using DotnetWhoisCLI.Models;
using DotnetWhoisCLI.Services.Dns;

namespace DotnetWhoisCLI.Test;

[TestClass]
public class AnalysisTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);

    [TestMethod]
    public void Email_security_parses_spf_and_dmarc()
    {
        var info = EmailSecurityAnalyzer.Analyze(
            ["20 backup.example.com", "10 mx.example.com"],
            ["google-site-verification=abc", "v=spf1 include:_spf.google.com ~all"],
            ["v=DMARC1; p=quarantine; sp=reject; rua=mailto:a@example.com, mailto:b@example.com"],
            ["google"],
            ["default", "google"]);

        CollectionAssert.AreEqual(new[] { "10 mx.example.com", "20 backup.example.com" }, info.Mx);
        Assert.AreEqual(1, info.SpfRecordCount);
        Assert.AreEqual("~all", info.SpfAll);
        Assert.AreEqual("quarantine", info.DmarcPolicy);
        Assert.AreEqual("reject", info.DmarcSubdomainPolicy);
        Assert.AreEqual(2, info.DmarcReportUris.Count);
        CollectionAssert.AreEqual(new[] { "google" }, info.DkimSelectors);
        Assert.IsFalse(info.NullMx);
    }

    [TestMethod]
    public void Email_security_detects_null_mx_and_implicit_plus_all()
    {
        Assert.IsTrue(EmailSecurityAnalyzer.Analyze(["0 ."], [], [], [], []).NullMx);
        Assert.AreEqual("+all", EmailSecurityAnalyzer.Analyze([], ["v=spf1 all"], [], [], []).SpfAll);
        Assert.AreEqual(0, EmailSecurityAnalyzer.Analyze([], ["v=spf10 nope"], [], [], []).SpfRecordCount);
    }

    [TestMethod]
    [DataRow(400, null)]
    [DataRow(20, Severity.Warning)]
    [DataRow(-3, Severity.Critical)]
    public void Domain_expiry_findings(int daysFromNow, Severity? expected)
    {
        var report = new DomainReport { Input = "x.com", Registration = new RegistrationInfo { Source = "rdap", Expires = Now.AddDays(daysFromNow).AddHours(1) } };

        WarningAnalyzer.Analyze(report, 30, Now);

        Assert.AreEqual(daysFromNow, report.Registration.DaysUntilExpiry);
        Assert.AreEqual(expected, report.Warnings.SingleOrDefault(w => w.Section == "whois")?.Severity);
    }

    [TestMethod]
    public void Certificate_findings_do_not_duplicate_expiry()
    {
        var report = new DomainReport
        {
            Input = "x.com",
            Ssl = new SslInfo { Host = "x.com", DaysUntilExpiry = -10, ValidationErrors = { "NotTimeValid: expired", "Certificate does not match host name 'x.com'." } },
        };

        WarningAnalyzer.Analyze(report, 30, Now);

        var messages = report.Warnings.Select(w => w.Message).ToList();
        Assert.AreEqual(2, messages.Count, string.Join(" | ", messages));
        Assert.IsTrue(messages.Any(m => m.Contains("expired 10 day(s) ago", StringComparison.Ordinal)));
        Assert.IsTrue(report.Warnings.All(w => w.Severity == Severity.Critical));
    }

    [TestMethod]
    public void Mail_and_http_findings()
    {
        var report = new DomainReport
        {
            Input = "x.com",
            Mail = new EmailSecurityInfo { SpfRecordCount = 1, Spf = "v=spf1 +all", SpfAll = "+all" },
            Http = new HttpInfo { FinalUrl = "https://x.com/", HttpRedirectsToHttps = false, SecurityHeaders = { ["Strict-Transport-Security"] = null } },
        };

        WarningAnalyzer.Analyze(report, 30, Now);

        var messages = string.Join("\n", report.Warnings.Select(w => w.Message));
        Assert.IsTrue(messages.Contains("+all", StringComparison.Ordinal));
        Assert.IsTrue(messages.Contains("No DMARC", StringComparison.Ordinal));
        Assert.IsTrue(messages.Contains("HSTS", StringComparison.Ordinal));
        Assert.IsTrue(messages.Contains("does not redirect to HTTPS", StringComparison.Ordinal));
    }

    [TestMethod]
    public void Null_mx_domains_get_no_mail_warnings()
    {
        var report = new DomainReport { Input = "x.com", Mail = new EmailSecurityInfo { NullMx = true } };
        WarningAnalyzer.Analyze(report, 30, Now);
        Assert.AreEqual(0, report.Warnings.Count);
    }
}

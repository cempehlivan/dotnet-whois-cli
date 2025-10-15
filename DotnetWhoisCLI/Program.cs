using DotnetWhoisCLI.Services;
using System.Text;
namespace DotnetWhoisCLI
{
    public class Program
    {
        public static async Task Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;


            if (!(args?.Length > 0))
                Console.WriteLine("Please enter a domain; e.g. whois github.com");
            else
            {
                string input = args[0]
                        .Trim()
                        .Replace("https://", "", StringComparison.OrdinalIgnoreCase)
                        .Replace("http://", "", StringComparison.OrdinalIgnoreCase)
                        .Replace("www.", "", StringComparison.OrdinalIgnoreCase)
                        .Split('/')[0];

                if (string.IsNullOrWhiteSpace(input) || !input.Contains('.'))
                    Console.WriteLine("Please provide a valid domain, e.g. whois example.com");
                else
                {
                    var whoisTask = Task.Run(() => WhoisService.GetDomainWhoisInfo(input));
                    var rdapTask = RDAPService.GetDomainRDAPInfo(input);
                    var sslTask = SSLService.GetSSLInfo(input);

                    await Task.WhenAll(whoisTask, rdapTask, sslTask);

                    var rdap = rdapTask.Result;

                    if (rdap != null)
                        DNSService.PrintDNSTable(input, rdap.nameservers?.FirstOrDefault()?.handle);

                    Console.WriteLine(whoisTask.Result);
                    Console.WriteLine();

                    if (rdap != null)
                    {
                        RDAPService.PrintRdapSummary(rdap);
                        Console.WriteLine();
                    }

                    SSLService.RenderTable();
                    Console.WriteLine();

                    DNSService.RenderTable();
                    Console.WriteLine();
                }
            }
        }
    }
}


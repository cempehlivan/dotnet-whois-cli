using DotnetWhoisCLI.Core;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Services;

/// <summary>Follows the HTTPS redirect chain, checks plain HTTP → HTTPS upgrade and inspects security headers.</summary>
public sealed class HttpCheckService
{
    public static readonly string[] SecurityHeaderNames =
    [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ];

    private const int MaxRedirects = 10;

    private readonly HttpClient _http;
    private readonly TimeSpan _timeout;

    /// <param name="http">A client whose handler does NOT follow redirects automatically.</param>
    public HttpCheckService(HttpClient http, TimeSpan timeout)
    {
        _http = http;
        _timeout = timeout;
    }

    /// <summary>
    /// Creates a handler for this service. Certificate problems are reported by the SSL section, so they are
    /// tolerated here to still be able to inspect headers and redirects.
    /// </summary>
    public static HttpMessageHandler CreateHandler() => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        AutomaticDecompression = System.Net.DecompressionMethods.None,
        UseCookies = false,
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
    };

    public async Task<HttpInfo> LookupAsync(string host, CancellationToken ct)
    {
        var info = new HttpInfo();

        var httpsTask = FollowAsync(new Uri($"https://{host}/"), ct);
        var httpTask = FirstHopAsync(new Uri($"http://{host}/"), ct);

        try
        {
            var (hops, finalResponse) = await httpsTask.ConfigureAwait(false);
            info.Redirects = hops;
            info.FinalUrl = hops.LastOrDefault()?.Url;
            info.FinalStatus = hops.LastOrDefault()?.Status;

            if (finalResponse is not null)
            {
                info.Server = finalResponse.TryGetValue("Server", out var server) ? server : null;
                foreach (var name in SecurityHeaderNames)
                    info.SecurityHeaders[name] = finalResponse.TryGetValue(name, out var value) ? value : null;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            info.HttpsError = AppInfo.Describe(ex);
        }

        try
        {
            var first = await httpTask.ConfigureAwait(false);
            info.HttpRedirectsToHttps = first.Location is not null
                && first.Status is >= 300 and < 400
                && new Uri(new Uri($"http://{host}/"), first.Location).Scheme == Uri.UriSchemeHttps;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            info.HttpError = AppInfo.Describe(ex);
        }

        return info;
    }

    private async Task<(List<HttpHop> Hops, Dictionary<string, string>? Headers)> FollowAsync(Uri start, CancellationToken ct)
    {
        var hops = new List<HttpHop>();
        var url = start;

        for (var i = 0; i <= MaxRedirects; i++)
        {
            var (hop, headers) = await RequestAsync(url, ct).ConfigureAwait(false);
            hops.Add(hop);

            if (hop.Status is < 300 or >= 400 || hop.Location is null)
                return (hops, headers);

            url = new Uri(url, hop.Location);
        }

        return (hops, null);
    }

    private async Task<HttpHop> FirstHopAsync(Uri url, CancellationToken ct) => (await RequestAsync(url, ct).ConfigureAwait(false)).Hop;

    private Task<(HttpHop Hop, Dictionary<string, string> Headers)> RequestAsync(Uri url, CancellationToken ct) =>
        AppInfo.WithTimeout(_timeout, ct, async token =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);

            var headers = response.Headers.Concat(response.Content.Headers)
                .GroupBy(h => h.Key, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => string.Join(", ", g.SelectMany(h => h.Value)), StringComparer.OrdinalIgnoreCase);

            var location = response.Headers.Location?.OriginalString;
            return (new HttpHop(url.ToString(), (int)response.StatusCode, location), headers);
        });
}

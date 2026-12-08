using System.Reflection;

namespace DotnetWhoisCLI.Core;

internal static class AppInfo
{
    public static string Version { get; } =
        typeof(AppInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0]
        ?? typeof(AppInfo).Assembly.GetName().Version?.ToString()
        ?? "0.0.0";

    public static string UserAgent => $"DotnetWhoisCLI/{Version} (+https://github.com/cempehlivan/dotnet-whois-cli)";

    /// <summary>Runs <paramref name="action"/> with a timeout linked to <paramref name="ct"/> and reports timeouts clearly.</summary>
    public static async Task<T> WithTimeout<T>(TimeSpan timeout, CancellationToken ct, Func<CancellationToken, Task<T>> action)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            return await action(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"Timed out after {timeout.TotalSeconds:0.#}s.");
        }
    }

    /// <summary>Shortens an exception into a single readable line.</summary>
    public static string Describe(Exception ex)
    {
        var inner = ex;
        while (inner.InnerException is not null && inner is AggregateException or HttpRequestException or System.Security.Authentication.AuthenticationException)
            inner = inner.InnerException;
        var message = inner.Message.ReplaceLineEndings(" ").Trim();
        return inner == ex || message.Contains(ex.Message, StringComparison.Ordinal) ? message : $"{ex.Message.ReplaceLineEndings(" ").Trim()} ({message})";
    }
}

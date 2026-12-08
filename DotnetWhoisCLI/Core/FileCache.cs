namespace DotnetWhoisCLI.Core;

/// <summary>
/// Tiny file cache for slow-changing reference data (IANA bootstrap files, the Public Suffix List, TLD WHOIS servers).
/// A failed refresh falls back to a stale copy so lookups keep working offline or when the source is down.
/// </summary>
public sealed class FileCache
{
    private readonly string? _directory;

    /// <param name="directory">Cache directory, or null to disable caching.</param>
    public FileCache(string? directory)
    {
        _directory = directory;
    }

    public static string DefaultDirectory
    {
        get
        {
            var overridden = Environment.GetEnvironmentVariable("DOTNET_WHOIS_CACHE_DIR");
            if (!string.IsNullOrWhiteSpace(overridden))
                return overridden;

            var root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create);
            if (string.IsNullOrEmpty(root))
                root = Path.GetTempPath();
            return Path.Combine(root, "DotnetWhoisCLI", "cache");
        }
    }

    public async Task<string> GetOrFetchAsync(string key, TimeSpan maxAge, Func<CancellationToken, Task<string>> fetch, CancellationToken ct)
    {
        var path = PathFor(key);
        string? stale = null;

        if (path is not null && File.Exists(path))
        {
            try
            {
                var age = DateTime.UtcNow - File.GetLastWriteTimeUtc(path);
                var content = await File.ReadAllTextAsync(path, ct).ConfigureAwait(false);
                if (age <= maxAge && content.Length > 0)
                    return content;
                stale = content;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        string fresh;
        try
        {
            fresh = await fetch(ct).ConfigureAwait(false);
        }
        catch when (stale is not null && !ct.IsCancellationRequested)
        {
            return stale;
        }

        if (path is not null)
            TryWrite(path, fresh);

        return fresh;
    }

    private string? PathFor(string key)
    {
        if (_directory is null)
            return null;
        var safe = string.Concat(key.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' ? c : '_'));
        return Path.Combine(_directory, safe);
    }

    private static void TryWrite(string path, string content)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(temp, content);
            File.Move(temp, path, overwrite: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

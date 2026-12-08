using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Output;

/// <summary>Source-generated metadata so JSON output works under Native AOT / trimming (no reflection).</summary>
[JsonSerializable(typeof(List<DomainReport>))]
internal sealed partial class ReportJsonContext : JsonSerializerContext
{
}

public static class JsonRenderer
{
    private static readonly ReportJsonContext Context = new(new JsonSerializerOptions
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DictionaryKeyPolicy = null,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter<Severity>(JsonNamingPolicy.CamelCase) },
    });

    /// <summary>Always an array, even for a single domain, so scripts can rely on one shape.</summary>
    public static string Render(IEnumerable<DomainReport> reports) =>
        JsonSerializer.Serialize(reports as List<DomainReport> ?? reports.ToList(), Context.ListDomainReport);
}

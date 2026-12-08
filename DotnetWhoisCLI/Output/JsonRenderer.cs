using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using DotnetWhoisCLI.Models;

namespace DotnetWhoisCLI.Output;

public static class JsonRenderer
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DictionaryKeyPolicy = null,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    /// <summary>Always an array, even for a single domain, so scripts can rely on one shape.</summary>
    public static string Render(IEnumerable<DomainReport> reports) => JsonSerializer.Serialize(reports, Options);
}

using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecurityAuditor.Domain;

public static class SecurityAuditorJson
{
    /// <summary>Use these options at JSON boundaries to match the versioned rule schema.</summary>
    public static JsonSerializerOptions Options { get; } = CreateOptions();

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            PropertyNameCaseInsensitive = true
        };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
        return options;
    }
}

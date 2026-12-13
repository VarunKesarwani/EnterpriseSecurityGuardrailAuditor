using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecurityAuditor.Scanner.Common;

public static class IamPolicyNormalizer
{
    public static IReadOnlyList<JsonObject> Expand(JsonNode? document, List<ScanDiagnostic> diagnostics, string filePath, int? line)
    {
        if (document is JsonValue textValue && textValue.TryGetValue<string>(out var jsonText))
        {
            try { document = JsonNode.Parse(jsonText); }
            catch (JsonException ex)
            {
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnparsedIamPolicy", $"IAM policy text is not static JSON: {ex.Message}", filePath, line));
                return [];
            }
        }
        var statements = (document as JsonObject)?["Statement"] ?? (document as JsonObject)?["statement"];
        var items = statements switch { JsonArray array => array.OfType<JsonObject>(), JsonObject single => [single], _ => [] };
        var result = new List<JsonObject>();
        var index = 0;
        foreach (var statement in items)
        {
            var normalized = (JsonObject)statement.DeepClone();
            var effectNode = normalized["Effect"] ?? normalized["effect"];
            var effect = effectNode is JsonValue effectValue && effectValue.TryGetValue<string>(out var effectText) ? effectText : null;
            if (string.Equals(effect, "Deny", StringComparison.OrdinalIgnoreCase))
            {
                normalized["wildcardActions"] = new JsonArray();
                normalized["wildcardResources"] = new JsonArray();
            }
            else if (string.Equals(effect, "Allow", StringComparison.OrdinalIgnoreCase))
            {
                AddWildcardAttribute(normalized, "Action", "action", "wildcardActions", diagnostics, filePath, line);
                AddWildcardAttribute(normalized, "Resource", "resource", "wildcardResources", diagnostics, filePath, line);
            }
            else
            {
                normalized["wildcardActions"] = null;
                normalized["wildcardResources"] = null;
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnknownIamEffect", "IAM policy statement effect is missing or dynamic.", filePath, line));
            }
            result.Add(normalized);
            index++;
        }
        if (statements is null)
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnknownIamStatements", "IAM policy statements could not be established from this document.", filePath, line));
        return result;
    }

    private static void AddWildcardAttribute(JsonObject statement, string pascal, string camel, string target,
        List<ScanDiagnostic> diagnostics, string filePath, int? line)
    {
        var value = statement[pascal] ?? statement[camel];
        if (value is JsonValue scalar && scalar.TryGetValue<string>(out var single))
        {
            statement[target] = single == "*" ? new JsonArray("*") : new JsonArray();
            return;
        }
        if (value is JsonArray values && values.All(item => item is JsonValue text && text.TryGetValue<string>(out _)))
        {
            statement[target] = values.Any(item => item!.GetValue<string>() == "*") ? new JsonArray("*") : new JsonArray();
            return;
        }
        statement[target] = null;
        diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnknownIamPolicyField", $"IAM policy '{pascal}' is missing, dynamic, or not a static string/list.", filePath, line));
    }
}

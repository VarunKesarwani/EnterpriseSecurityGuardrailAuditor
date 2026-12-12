using System.Globalization;
using System.Text.Json;
using SecurityAuditor.Domain;

namespace SecurityAuditor.PolicyEngine;

public enum EvaluationOutcome { Match, NoMatch, Indeterminate }

public sealed record RuleEvaluationResult(
    string RuleId,
    string RuleVersion,
    EvaluationOutcome Outcome,
    IReadOnlyList<string> EvidencePaths,
    string? Error);

/// <summary>Evaluates the bounded rule expression language without executing rule content.</summary>
public static class RuleEvaluator
{
    public static RuleEvaluationResult Evaluate(SecurityRule rule, InfrastructureResource resource)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(resource);
        if (rule.Metadata.Provider != resource.Provider || !rule.Scope.ResourceTypes.Contains(resource.ResourceType, StringComparer.Ordinal)
            || !rule.Scope.IaCFormats.Contains(resource.SourceFormat))
            return new(rule.RuleId, rule.Version, EvaluationOutcome.NoMatch, [], "Resource is outside the rule scope.");
        try
        {
            using var rootDoc = JsonDocument.Parse($"{{\"attributes\":{resource.Attributes.GetRawText()}}}");
            var evaluated = EvaluateCondition(rule.Detection.Condition, rootDoc.RootElement);
            var paths = evaluated.Outcome == EvaluationOutcome.Match ? new[] { rule.Detection.EvidencePath } : evaluated.Paths;
            return new(rule.RuleId, rule.Version, evaluated.Outcome, paths.Distinct(StringComparer.Ordinal).OrderBy(path => path, StringComparer.Ordinal).ToArray(), evaluated.Error);
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or FormatException)
        {
            return new(rule.RuleId, rule.Version, EvaluationOutcome.Indeterminate, [], exception.Message);
        }
    }

    private static ConditionResult EvaluateCondition(RuleCondition condition, JsonElement root)
    {
        if (condition.Operator is ConditionOperator.AllOf or ConditionOperator.AnyOf or ConditionOperator.Not)
        {
            var results = condition.Conditions!.Select(child => EvaluateCondition(child, root)).ToArray();
            var paths = results.SelectMany(result => result.Paths).Distinct(StringComparer.Ordinal).ToArray();
            var errors = results.Where(result => result.Error is not null).Select(result => result.Error).ToArray();
            if (condition.Operator == ConditionOperator.Not)
            {
                var result = results[0];
                return result.Outcome switch
                {
                    EvaluationOutcome.Match => new(EvaluationOutcome.NoMatch, paths, result.Error),
                    EvaluationOutcome.NoMatch => new(EvaluationOutcome.Match, paths, result.Error),
                    _ => result
                };
            }
            var decisive = condition.Operator == ConditionOperator.AllOf
                ? results.Any(result => result.Outcome == EvaluationOutcome.NoMatch)
                : results.Any(result => result.Outcome == EvaluationOutcome.Match);
            if (decisive) return new(condition.Operator == ConditionOperator.AllOf ? EvaluationOutcome.NoMatch : EvaluationOutcome.Match, paths, errors.FirstOrDefault());
            if (results.Any(result => result.Outcome == EvaluationOutcome.Indeterminate)) return new(EvaluationOutcome.Indeterminate, paths, errors.FirstOrDefault() ?? "A condition could not be evaluated.");
            return new(condition.Operator == ConditionOperator.AllOf ? EvaluationOutcome.Match : EvaluationOutcome.NoMatch, paths, null);
        }

        var path = condition.Path!;
        var found = TryResolve(root, path, out var actual);
        if (condition.Operator == ConditionOperator.Exists)
            return new(found == condition.Value!.Value.GetBoolean() ? EvaluationOutcome.Match : EvaluationOutcome.NoMatch, [path], null);
        if (!found) return new(EvaluationOutcome.Indeterminate, [path], $"Required attribute '{path}' is missing.");

        var expected = condition.Value!.Value;
        bool matches;
        switch (condition.Operator)
        {
            case ConditionOperator.Equals: matches = JsonEqual(actual, expected); break;
            case ConditionOperator.NotEquals: matches = !JsonEqual(actual, expected); break;
            case ConditionOperator.GreaterThan:
            case ConditionOperator.GreaterThanOrEqual:
            case ConditionOperator.LessThan:
            case ConditionOperator.LessThanOrEqual:
                if (actual.ValueKind != JsonValueKind.Number || !actual.TryGetDecimal(out var left) || !expected.TryGetDecimal(out var right))
                    return new(EvaluationOutcome.Indeterminate, [path], $"Numeric comparison at '{path}' requires finite decimal values.");
                matches = condition.Operator switch
                {
                    ConditionOperator.GreaterThan => left > right,
                    ConditionOperator.GreaterThanOrEqual => left >= right,
                    ConditionOperator.LessThan => left < right,
                    _ => left <= right
                };
                break;
            case ConditionOperator.In:
                matches = expected.EnumerateArray().Any(item => JsonEqual(actual, item));
                break;
            case ConditionOperator.Contains:
                if (actual.ValueKind == JsonValueKind.Array) matches = actual.EnumerateArray().Any(item => JsonEqual(item, expected));
                else if (actual.ValueKind == JsonValueKind.String && expected.ValueKind == JsonValueKind.String)
                    matches = actual.GetString()!.Contains(expected.GetString()!, StringComparison.Ordinal);
                else return new(EvaluationOutcome.Indeterminate, [path], $"contains at '{path}' requires an array or two strings.");
                break;
            default: return new(EvaluationOutcome.Indeterminate, [path], $"Unsupported condition operator '{condition.Operator}'.");
        }
        return new(matches ? EvaluationOutcome.Match : EvaluationOutcome.NoMatch, [path], null);
    }

    private static bool TryResolve(JsonElement root, string pointer, out JsonElement value)
    {
        value = root;
        foreach (var raw in pointer[1..].Split('/'))
        {
            var token = raw.Replace("~1", "/", StringComparison.Ordinal).Replace("~0", "~", StringComparison.Ordinal);
            if (value.ValueKind == JsonValueKind.Object)
            {
                if (!value.TryGetProperty(token, out value)) return false;
            }
            else if (value.ValueKind == JsonValueKind.Array)
            {
                if (token.Length == 0 || (token.Length > 1 && token[0] == '0') || !int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var index)
                    || index < 0 || index >= value.GetArrayLength()) return false;
                value = value[index];
            }
            else return false;
        }
        return true;
    }

    private static bool JsonEqual(JsonElement left, JsonElement right)
    {
        if (left.ValueKind == JsonValueKind.Number && right.ValueKind == JsonValueKind.Number)
            return left.TryGetDecimal(out var l) && right.TryGetDecimal(out var r) && l == r;
        if (left.ValueKind != right.ValueKind) return false;
        if (left.ValueKind == JsonValueKind.Object)
        {
            var leftProperties = left.EnumerateObject().ToArray();
            var rightProperties = right.EnumerateObject().ToArray();
            if (leftProperties.Length != rightProperties.Length
                || leftProperties.Select(property => property.Name).Distinct(StringComparer.Ordinal).Count() != leftProperties.Length
                || rightProperties.Select(property => property.Name).Distinct(StringComparer.Ordinal).Count() != rightProperties.Length)
                return false;
            return leftProperties.All(property => right.TryGetProperty(property.Name, out var rightValue) && JsonEqual(property.Value, rightValue));
        }
        if (left.ValueKind == JsonValueKind.Array)
        {
            var leftItems = left.EnumerateArray().ToArray();
            var rightItems = right.EnumerateArray().ToArray();
            return leftItems.Length == rightItems.Length && leftItems.Zip(rightItems).All(pair => JsonEqual(pair.First, pair.Second));
        }
        return left.ValueKind == right.ValueKind && left.ToString() == right.ToString();
    }

    private sealed record ConditionResult(EvaluationOutcome Outcome, IReadOnlyList<string> Paths, string? Error);
}

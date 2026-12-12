using SecurityAuditor.Domain;

namespace SecurityAuditor.PolicyEngine;

public sealed record RuleSelection(
    string BaselineVersion,
    CloudProvider Provider,
    string ResourceType,
    IaCFormat IaCFormat,
    IReadOnlySet<RuleStatus>? Statuses = null);

public static class RuleSelector
{
    public static IReadOnlyList<SecurityRule> Select(LoadedRulePack pack, RuleSelection selection)
    {
        ArgumentNullException.ThrowIfNull(pack);
        ArgumentNullException.ThrowIfNull(selection);
        if (!string.Equals(pack.BaselineVersion, selection.BaselineVersion, StringComparison.Ordinal)) return [];
        if (pack.Baseline.Provider != selection.Provider) return [];
        var statuses = selection.Statuses ?? new HashSet<RuleStatus> { RuleStatus.Active };
        return pack.Baseline.Rules
            .Where(rule => rule.Metadata.Provider == selection.Provider)
            .Where(rule => rule.Scope.ResourceTypes.Contains(selection.ResourceType, StringComparer.Ordinal))
            .Where(rule => rule.Scope.IaCFormats.Contains(selection.IaCFormat))
            .Where(rule => statuses.Contains(rule.Status))
            .OrderBy(rule => rule.RuleId, StringComparer.Ordinal)
            .ThenBy(rule => rule.Version, StringComparer.Ordinal)
            .ToArray();
    }
}

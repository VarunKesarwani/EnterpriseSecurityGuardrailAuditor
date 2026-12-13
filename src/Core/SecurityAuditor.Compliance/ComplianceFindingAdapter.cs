using SecurityAuditor.Domain;
using SecurityAuditor.PolicyEngine;

namespace SecurityAuditor.Compliance;

/// <summary>Projects canonical findings into policy observations without replacing clean/not-evaluated rule results.</summary>
public static class ComplianceFindingAdapter
{
    /// <summary>
    /// Adds finding observations to the complete rule evaluation set before calling ComplianceEvaluator.Evaluate.
    /// A finding remains a compliance match when its workflow state is suppressed, accepted-risk, resolved, or false-positive;
    /// those states track disposition and do not rewrite the underlying policy result.
    /// </summary>
    public static IReadOnlyList<ComplianceRuleCheck> Merge(
        IEnumerable<ComplianceRuleCheck> evaluatedRuleChecks,
        IEnumerable<SecurityFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(evaluatedRuleChecks);
        ArgumentNullException.ThrowIfNull(findings);

        var byRule = evaluatedRuleChecks.ToDictionary(check => (check.RuleId, check.RuleVersion));
        foreach (var group in findings.GroupBy(finding => (finding.RuleId, finding.RuleVersion)))
        {
            var findingObservations = group.Select(finding => new ComplianceRuleObservation(
                    finding.ResourceId,
                    finding.Location,
                    EvaluationOutcome.Match,
                    ["$"],
                    null))
                .DistinctBy(observation => (observation.ResourceId, observation.Location.FilePath,
                    observation.Location.StartLine, observation.Outcome))
                .ToArray();

            if (!byRule.TryGetValue(group.Key, out var check))
            {
                byRule[group.Key] = new(group.Key.RuleId, group.Key.RuleVersion,
                    ComplianceRuleCheckDisposition.Evaluated, findingObservations);
                continue;
            }

            if (check.Disposition != ComplianceRuleCheckDisposition.Evaluated)
            {
                byRule[group.Key] = check with
                {
                    Disposition = ComplianceRuleCheckDisposition.Evaluated,
                    Observations = findingObservations
                };
                continue;
            }
            var merged = check.Observations.Concat(findingObservations)
                .DistinctBy(observation => (observation.ResourceId, observation.Location.FilePath,
                    observation.Location.StartLine, observation.Outcome))
                .OrderBy(observation => observation.ResourceId, StringComparer.Ordinal)
                .ThenBy(observation => observation.Location.FilePath, StringComparer.Ordinal)
                .ThenBy(observation => observation.Location.StartLine)
                .ThenBy(observation => observation.Outcome).ToArray();
            byRule[group.Key] = check with { Observations = merged };
        }

        return byRule.Values.OrderBy(check => check.RuleId, StringComparer.Ordinal)
            .ThenBy(check => check.RuleVersion, StringComparer.Ordinal).ToArray();
    }
}

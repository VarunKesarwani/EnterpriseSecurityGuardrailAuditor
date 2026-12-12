using SecurityAuditor.Domain;
using SecurityAuditor.PolicyEngine;

namespace SecurityAuditor.Compliance;

public enum ComplianceControlStatus { NotAssessed, NotApplicable, Pass, Fail, Indeterminate, PartiallyAssessed }
public enum ComplianceRuleCheckDisposition { NotEvaluated, NotApplicable, Evaluated }
public enum ComplianceEvidenceOutcome { Match, NoMatch, Indeterminate, NotEvaluated, NotApplicable }

public sealed record ComplianceRuleObservation(
    string ResourceId,
    SourceLocation Location,
    EvaluationOutcome Outcome,
    IReadOnlyList<string> EvidencePaths,
    string? Error);

public sealed record ComplianceRuleCheck(
    string RuleId,
    string RuleVersion,
    ComplianceRuleCheckDisposition Disposition,
    IReadOnlyList<ComplianceRuleObservation> Observations);

public sealed record ComplianceEvidence(
    string RuleId,
    string RuleVersion,
    string? ResourceId,
    SourceLocation? Location,
    ComplianceMappingType MappingType,
    ComplianceMappingReviewStatus ReviewStatus,
    string Rationale,
    string SourceUri,
    string? ReviewedBy,
    DateTimeOffset? ReviewedAt,
    ComplianceEvidenceOutcome Outcome,
    IReadOnlyList<string> EvidencePaths,
    string? Error);

public sealed record ComplianceControlAssessment(
    string FrameworkId,
    string FrameworkVersion,
    string ControlId,
    string ControlTitle,
    string ControlSourceUri,
    DateOnly? EffectiveFrom,
    DateOnly? EffectiveTo,
    ComplianceControlStatus Status,
    string MappingSetId,
    string MappingSetVersion,
    string FrameworkCatalogSha256,
    string ControlCatalogSha256,
    string MappingCatalogSha256,
    string BaselineId,
    string BaselineVersion,
    string BaselineSha256,
    IReadOnlyList<ComplianceEvidence> Evidence)
{
    public bool CountsTowardCoverage => Status is ComplianceControlStatus.Pass
        or ComplianceControlStatus.Fail or ComplianceControlStatus.PartiallyAssessed;
}

public sealed record ComplianceAssessmentReport(
    Guid ScanExecutionId,
    string FrameworkId,
    string FrameworkVersion,
    string MappingSetId,
    string MappingSetVersion,
    string FrameworkCatalogSha256,
    string ControlCatalogSha256,
    string MappingCatalogSha256,
    ComplianceCatalogCoverageScope CatalogCoverageScope,
    string BaselineId,
    string BaselineVersion,
    string BaselineSha256,
    IReadOnlyList<ComplianceControlAssessment> Controls);

/// <summary>Produces reproducible control results. Partial or unreviewed mappings cannot establish a passing control.</summary>
public static class ComplianceEvaluator
{
    public static ComplianceAssessmentReport Evaluate(Guid scanExecutionId, LoadedComplianceCatalog catalog,
        IEnumerable<ComplianceRuleCheck> ruleChecks)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(ruleChecks);
        var checks = ruleChecks.ToArray();
        var byRule = new Dictionary<(string RuleId, string RuleVersion), ComplianceRuleCheck>();
        var knownRules = catalog.RulePack.Baseline.Rules.ToDictionary(rule => (rule.RuleId, rule.Version));
        foreach (var check in checks)
        {
            if (check is null || check.Observations is null)
                throw new ArgumentException("Rule checks and their observations cannot be null.", nameof(ruleChecks));
            if (!knownRules.ContainsKey((check.RuleId, check.RuleVersion)))
                throw new ArgumentException($"Rule check references unknown rule version '{check.RuleId}@{check.RuleVersion}'.", nameof(ruleChecks));
            if (!byRule.TryAdd((check.RuleId, check.RuleVersion), check))
                throw new ArgumentException($"Duplicate rule check '{check.RuleId}@{check.RuleVersion}'.", nameof(ruleChecks));
            if (!Enum.IsDefined(check.Disposition))
                throw new ArgumentException($"Rule check '{check.RuleId}@{check.RuleVersion}' has an unknown disposition.", nameof(ruleChecks));
            if (check.Disposition == ComplianceRuleCheckDisposition.Evaluated && check.Observations.Count == 0)
                throw new ArgumentException($"Evaluated rule check '{check.RuleId}@{check.RuleVersion}' must contain resource observations.", nameof(ruleChecks));
            if (check.Disposition != ComplianceRuleCheckDisposition.Evaluated && check.Observations.Count != 0)
                throw new ArgumentException($"Rule check '{check.RuleId}@{check.RuleVersion}' cannot have observations for disposition '{check.Disposition}'.", nameof(ruleChecks));
            foreach (var observation in check.Observations)
                if (observation is null || string.IsNullOrWhiteSpace(observation.ResourceId) || observation.Location is null || observation.EvidencePaths is null
                    || !Enum.IsDefined(observation.Outcome))
                    throw new ArgumentException($"Rule observation '{check.RuleId}@{check.RuleVersion}' is missing resource identity or location.", nameof(ruleChecks));
        }

        var results = catalog.ControlCatalog.Controls.OrderBy(control => control.ControlId, StringComparer.Ordinal)
            .Select(control => EvaluateControl(catalog, control, byRule)).ToArray();
        return new ComplianceAssessmentReport(scanExecutionId, catalog.MappingCatalog.FrameworkId,
            catalog.MappingCatalog.FrameworkVersion, catalog.MappingCatalog.MappingSetId, catalog.MappingCatalog.Version,
            catalog.FrameworkCatalogSha256, catalog.ControlCatalogSha256, catalog.MappingCatalogSha256,
            catalog.ControlCatalog.CoverageScope, catalog.RulePack.BaselineId, catalog.RulePack.BaselineVersion,
            catalog.RulePack.Sha256, results);
    }

    private static ComplianceControlAssessment EvaluateControl(LoadedComplianceCatalog catalog,
        ComplianceControl control, IReadOnlyDictionary<(string RuleId, string RuleVersion), ComplianceRuleCheck> checks)
    {
        var mappings = catalog.MappingCatalog.Mappings.Where(mapping => mapping.ControlId == control.ControlId)
            .OrderBy(mapping => mapping.RuleId, StringComparer.Ordinal).ThenBy(mapping => mapping.RuleVersion, StringComparer.Ordinal).ToArray();
        var evidence = new List<ComplianceEvidence>();
        var status = ComplianceControlStatus.NotAssessed;
        var activeMappings = mappings.Where(mapping => mapping.ReviewStatus != ComplianceMappingReviewStatus.Rejected).ToArray();

        if (activeMappings.Length > 0)
        {
            var present = activeMappings.Count(mapping => checks.ContainsKey((mapping.RuleId, mapping.RuleVersion)));
            if (present == 0)
            {
                status = mappings.Any(mapping => mapping.ReviewStatus == ComplianceMappingReviewStatus.PendingReview)
                    ? ComplianceControlStatus.Indeterminate : ComplianceControlStatus.NotAssessed;
            }
            else
            {
                var hasMissingOrUnreviewed = present != activeMappings.Length
                    || activeMappings.Any(mapping => mapping.ReviewStatus == ComplianceMappingReviewStatus.PendingReview);
                var allNotApplicable = !hasMissingOrUnreviewed;
                var hasFailure = false;
                var hasIndeterminate = hasMissingOrUnreviewed;
                var usedMappings = new List<ComplianceMappingProvenance>();

                foreach (var mapping in activeMappings)
                {
                    if (!checks.TryGetValue((mapping.RuleId, mapping.RuleVersion), out var check)) continue;
                    usedMappings.Add(mapping);
                    if (mapping.ReviewStatus != ComplianceMappingReviewStatus.Approved)
                    {
                        hasIndeterminate = true;
                        AddEvidence(evidence, mapping, check,
                            "Mapping awaits review; its result is not used to establish compliance.");
                        continue;
                    }
                    if (check.Disposition == ComplianceRuleCheckDisposition.NotApplicable)
                    {
                        AddEvidence(evidence, mapping, check, null);
                        continue;
                    }
                    allNotApplicable = false;
                    if (check.Disposition == ComplianceRuleCheckDisposition.NotEvaluated)
                    {
                        hasIndeterminate = true;
                        AddEvidence(evidence, mapping, check, "Rule was not evaluated.");
                        continue;
                    }
                    foreach (var observation in check.Observations)
                    {
                        var outcome = ToEvidenceOutcome(observation.Outcome);
                        hasFailure |= observation.Outcome == EvaluationOutcome.Match;
                        hasIndeterminate |= observation.Outcome == EvaluationOutcome.Indeterminate || observation.Error is not null;
                        evidence.Add(new ComplianceEvidence(mapping.RuleId, mapping.RuleVersion, observation.ResourceId,
                            observation.Location, mapping.MappingType, mapping.ReviewStatus, mapping.Rationale,
                            mapping.SourceUri, mapping.ReviewedBy, mapping.ReviewedAt, outcome,
                            observation.EvidencePaths, observation.Error));
                    }
                }

                if (hasFailure) status = ComplianceControlStatus.Fail;
                else if (hasIndeterminate) status = ComplianceControlStatus.Indeterminate;
                else if (allNotApplicable) status = ComplianceControlStatus.NotApplicable;
                else if (usedMappings.Any(mapping => mapping.MappingType is ComplianceMappingType.PartiallySupports or ComplianceMappingType.Tests))
                    status = ComplianceControlStatus.PartiallyAssessed;
                else status = ComplianceControlStatus.Pass;
            }
        }

        var map = catalog.MappingCatalog;
        var pack = catalog.RulePack;
        return new ComplianceControlAssessment(map.FrameworkId, map.FrameworkVersion, control.ControlId,
            control.Title, control.SourceUri, control.EffectiveFrom, control.EffectiveTo, status,
            map.MappingSetId, map.Version, catalog.FrameworkCatalogSha256, catalog.ControlCatalogSha256,
            catalog.MappingCatalogSha256,
            pack.BaselineId, pack.BaselineVersion, pack.Sha256, evidence);
    }

    private static void AddEvidence(List<ComplianceEvidence> evidence, ComplianceMappingProvenance mapping,
        ComplianceRuleCheck check, string? message)
    {
        if (check.Disposition == ComplianceRuleCheckDisposition.Evaluated)
        {
            foreach (var observation in check.Observations)
                evidence.Add(new ComplianceEvidence(mapping.RuleId, mapping.RuleVersion, observation.ResourceId,
                    observation.Location, mapping.MappingType, mapping.ReviewStatus, mapping.Rationale,
                    mapping.SourceUri, mapping.ReviewedBy, mapping.ReviewedAt, ToEvidenceOutcome(observation.Outcome),
                    observation.EvidencePaths, message));
            return;
        }
        var outcome = check.Disposition == ComplianceRuleCheckDisposition.NotApplicable
            ? ComplianceEvidenceOutcome.NotApplicable : ComplianceEvidenceOutcome.NotEvaluated;
        evidence.Add(new ComplianceEvidence(mapping.RuleId, mapping.RuleVersion, null, null, mapping.MappingType,
            mapping.ReviewStatus, mapping.Rationale, mapping.SourceUri, mapping.ReviewedBy,
            mapping.ReviewedAt, outcome, [], message));
    }

    private static ComplianceEvidenceOutcome ToEvidenceOutcome(EvaluationOutcome outcome) => outcome switch
    {
        EvaluationOutcome.Match => ComplianceEvidenceOutcome.Match,
        EvaluationOutcome.NoMatch => ComplianceEvidenceOutcome.NoMatch,
        _ => ComplianceEvidenceOutcome.Indeterminate
    };
}

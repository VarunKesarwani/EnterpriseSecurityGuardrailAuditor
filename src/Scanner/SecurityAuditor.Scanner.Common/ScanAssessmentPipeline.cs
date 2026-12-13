using SecurityAuditor.Compliance;
using SecurityAuditor.Domain;

namespace SecurityAuditor.Scanner.Common;

public sealed record CompletedScanAssessment(
    Guid ScanExecutionId,
    IReadOnlyList<SecurityFinding> Findings,
    IReadOnlyList<ComplianceRuleCheck> RuleChecks,
    ComplianceAssessmentReport Compliance,
    RiskScore RiskScore,
    IReadOnlyList<ScanDiagnostic> Diagnostics);

/// <summary>Combines successful adapter output with normalized findings, compliance results, and a risk snapshot.</summary>
public static class ScanAssessmentPipeline
{
    public static CompletedScanAssessment EvaluateCompletedScan(
        Guid scanExecutionId,
        IEnumerable<ScannerAdapterResult> adapterResults,
        IEnumerable<ComplianceRuleCheck> completeRuleChecks,
        LoadedComplianceCatalog complianceCatalog,
        int assessedResourceCount,
        RiskScoringModel? riskModel = null,
        Func<RuleEngine, string, string>? canonicalRuleId = null)
    {
        ArgumentNullException.ThrowIfNull(adapterResults);
        ArgumentNullException.ThrowIfNull(completeRuleChecks);
        ArgumentNullException.ThrowIfNull(complianceCatalog);
        if (scanExecutionId == Guid.Empty) throw new ArgumentException("A scan execution ID is required.", nameof(scanExecutionId));
        if (assessedResourceCount < 0) throw new ArgumentOutOfRangeException(nameof(assessedResourceCount));

        var results = adapterResults.ToArray();
        if (results.Length == 0)
            throw new ArgumentException("At least one scanner adapter result is required.", nameof(adapterResults));
        if (results.Any(result => result is null))
            throw new ArgumentException("Adapter results cannot contain null entries.", nameof(adapterResults));
        var incomplete = results.Where(result => !result.IsSuccess).ToArray();
        if (incomplete.Length > 0)
            throw new InvalidOperationException("A completed scan assessment requires every scanner adapter to finish successfully. "
                + string.Join(", ", incomplete.Select(result => $"{result.Engine}:{result.ExitState}")));

        var normalized = FindingNormalizer.Normalize(scanExecutionId, results, canonicalRuleId);
        if (!normalized.IsComplete)
            throw new InvalidOperationException("A completed scan assessment cannot discard malformed finding observations. "
                + string.Join("; ", normalized.Diagnostics.Select(diagnostic => $"{diagnostic.Code}: {diagnostic.Message}")));
        var mergedRuleChecks = ComplianceFindingAdapter.Merge(completeRuleChecks, normalized.Findings);
        var compliance = ComplianceEvaluator.Evaluate(scanExecutionId, complianceCatalog, mergedRuleChecks);
        var risk = RiskScoreCalculator.Calculate(scanExecutionId, normalized.Findings, assessedResourceCount, riskModel);
        var diagnostics = results.SelectMany(result => result.Diagnostics).Concat(normalized.Diagnostics).ToArray();

        return new CompletedScanAssessment(scanExecutionId, normalized.Findings, mergedRuleChecks, compliance, risk, diagnostics);
    }
}

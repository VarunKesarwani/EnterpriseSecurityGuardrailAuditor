namespace SecurityAuditor.Domain;

public sealed record RiskScoringModel(string Version, IReadOnlyDictionary<Severity, int> SeverityWeights,
    decimal MaximumScore = 100m);

/// <summary>Deterministic v1 risk scoring. This score is a normalized severity index, not breach probability.</summary>
public static class RiskScoreCalculator
{
    public const string CurrentModelVersion = "risk-v1";
    public const decimal MaximumScore = 100m;

    public static RiskScoringModel V1 { get; } = new(CurrentModelVersion, new Dictionary<Severity, int>
    {
        [Severity.Critical] = 10,
        [Severity.High] = 7,
        [Severity.Medium] = 4,
        [Severity.Low] = 1,
        [Severity.Informational] = 0
    });

    private static readonly FindingStatus[] ExcludedStatuses =
    [FindingStatus.AcceptedRisk, FindingStatus.Suppressed, FindingStatus.Resolved, FindingStatus.FalsePositive];

    /// <summary>
    /// Score = min(model maximum, model maximum * active severity points / (maximum severity weight * assessed resources)).
    /// Accepted-risk, suppressed, resolved, and false-positive findings are excluded from active points.
    /// </summary>
    public static RiskScore Calculate(Guid scanExecutionId, IEnumerable<SecurityFinding> findings,
        int assessedResourceCount, RiskScoringModel? model = null, DateTimeOffset? calculatedAt = null)
    {
        ArgumentNullException.ThrowIfNull(findings);
        model ??= V1;
        if (scanExecutionId == Guid.Empty) throw new ArgumentException("A scan execution ID is required.", nameof(scanExecutionId));
        if (assessedResourceCount < 0) throw new ArgumentOutOfRangeException(nameof(assessedResourceCount));
        var records = findings.ToArray();
        if (records.Any(finding => finding is null || finding.ScanExecutionId != scanExecutionId
            || string.IsNullOrWhiteSpace(finding.DeduplicationKey)
            || !Enum.IsDefined(finding.Status)))
            throw new ArgumentException("Findings must belong to the scan and have valid identity, severity, and status.", nameof(findings));
        if (records.Select(finding => finding.DeduplicationKey).Distinct(StringComparer.Ordinal).Count() != records.Length)
            throw new ArgumentException("Risk scoring requires deduplicated findings.", nameof(findings));

        var inputs = records.Select(finding => new RiskScoreFindingInput(finding.DeduplicationKey,
            finding.Severity, finding.Status, 0, finding.Status == FindingStatus.Open)).ToArray();
        return CalculateFromInputs(scanExecutionId, inputs, assessedResourceCount, model, calculatedAt);
    }

    /// <summary>Recalculates from a prior snapshot's persisted input records without consulting mutable findings.</summary>
    public static RiskScore Recalculate(RiskScore priorSnapshot, RiskScoringModel model,
        DateTimeOffset? calculatedAt = null)
    {
        ArgumentNullException.ThrowIfNull(priorSnapshot);
        ArgumentNullException.ThrowIfNull(model);
        if (priorSnapshot.SnapshotId == Guid.Empty || priorSnapshot.ScanExecutionId == Guid.Empty
            || priorSnapshot.FindingInputs is null)
            throw new ArgumentException("A valid prior risk snapshot with stored finding inputs is required.", nameof(priorSnapshot));
        return CalculateFromInputs(priorSnapshot.ScanExecutionId, priorSnapshot.FindingInputs,
            priorSnapshot.AssessedResourceCount, model, calculatedAt);
    }

    private static RiskScore CalculateFromInputs(Guid scanExecutionId,
        IEnumerable<RiskScoreFindingInput> findingInputs, int assessedResourceCount,
        RiskScoringModel model, DateTimeOffset? calculatedAt)
    {
        ArgumentNullException.ThrowIfNull(findingInputs);
        if (scanExecutionId == Guid.Empty) throw new ArgumentException("A scan execution ID is required.", nameof(scanExecutionId));
        if (assessedResourceCount < 0) throw new ArgumentOutOfRangeException(nameof(assessedResourceCount));
        ValidateModel(model);
        var records = findingInputs.ToArray();
        if (records.Any(input => input is null || string.IsNullOrWhiteSpace(input.DeduplicationKey)
            || !model.SeverityWeights.ContainsKey(input.Severity) || !Enum.IsDefined(input.Status)))
            throw new ArgumentException("Stored risk inputs must have valid keys, severities, and statuses.", nameof(findingInputs));
        if (records.Select(input => input.DeduplicationKey).Distinct(StringComparer.Ordinal).Count() != records.Length)
            throw new ArgumentException("Risk scoring requires deduplicated inputs.", nameof(findingInputs));

        var active = records.Where(input => input.Status == FindingStatus.Open).ToArray();
        var severityCounts = Enum.GetValues<Severity>().ToDictionary(severity => severity,
            severity => active.Count(input => input.Severity == severity));
        var excludedCounts = ExcludedStatuses.ToDictionary(status => status,
            status => records.Count(input => input.Status == status));
        var maximumSeverityWeight = model.SeverityWeights.Values.Max();
        var points = active.Sum(input => (decimal)model.SeverityWeights[input.Severity]);
        var maximumPoints = (decimal)assessedResourceCount * maximumSeverityWeight;
        var score = maximumPoints == 0 ? 0m : Math.Min(model.MaximumScore,
            decimal.Round(points * model.MaximumScore / maximumPoints, 2, MidpointRounding.AwayFromZero));

        return new RiskScore
        {
            SnapshotId = Guid.NewGuid(),
            ScanExecutionId = scanExecutionId,
            Score = score,
            MaximumScore = model.MaximumScore,
            RawRiskPoints = points,
            MaximumRiskPoints = maximumPoints,
            ModelVersion = model.Version.Trim(),
            SeverityWeights = model.SeverityWeights.ToDictionary(pair => pair.Key, pair => pair.Value),
            SeverityCounts = severityCounts,
            ExcludedFindingCounts = excludedCounts,
            FindingInputs = records.OrderBy(input => input.DeduplicationKey, StringComparer.Ordinal)
                .Select(input => new RiskScoreFindingInput(input.DeduplicationKey, input.Severity,
                    input.Status, model.SeverityWeights[input.Severity], input.Status == FindingStatus.Open)).ToArray(),
            ContributingDeduplicationKeys = active.Select(input => input.DeduplicationKey)
                .Order(StringComparer.Ordinal).ToArray(),
            AssessedResourceCount = assessedResourceCount,
            CalculatedAt = calculatedAt ?? DateTimeOffset.UtcNow
        };
    }

    private static void ValidateModel(RiskScoringModel model)
    {
        ArgumentNullException.ThrowIfNull(model);
        if (string.IsNullOrWhiteSpace(model.Version)) throw new ArgumentException("A risk model version is required.", nameof(model));
        if (model.MaximumScore <= 0 || model.SeverityWeights is null
            || model.SeverityWeights.Count != Enum.GetValues<Severity>().Length
            || model.SeverityWeights.Keys.Any(severity => !Enum.IsDefined(severity))
            || Enum.GetValues<Severity>().Any(severity => !model.SeverityWeights.TryGetValue(severity, out var weight) || weight < 0))
            throw new ArgumentException("The risk model must define a nonnegative weight for every severity and a positive score cap.", nameof(model));
        if (model.SeverityWeights.Values.Max() <= 0)
            throw new ArgumentException("At least one severity weight must be positive.", nameof(model));
    }

    public static int GetWeight(Severity severity) => V1.SeverityWeights.TryGetValue(severity, out var weight)
        ? weight : throw new ArgumentOutOfRangeException(nameof(severity));
}

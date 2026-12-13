using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecurityAuditor.Domain;

public enum CloudProvider { Aws, Azure, Gcp }

public enum IaCFormat { Terraform, Cloudformation }

public enum Severity { Critical, High, Medium, Low, Informational }

public enum RuleStatus { Draft, Active, Deprecated, Disabled }

public enum RuleEngine { Platform, Checkov, Trivy, Opa }

public enum ComplianceMappingType { Supports, PartiallySupports, Tests }

public enum ConditionOperator
{
    AllOf, AnyOf, Not, Equals, NotEquals, GreaterThan, GreaterThanOrEqual,
    LessThan, LessThanOrEqual, In, Contains, Exists
}

public sealed record SecurityRule
{
    public required string RuleId { get; init; }
    public required string SchemaVersion { get; init; }
    public required string Version { get; init; }
    public required RuleMetadata Metadata { get; init; }
    public required RuleScope Scope { get; init; }
    public required RuleDetection Detection { get; init; }
    public required IReadOnlyList<RuleComplianceMapping> ComplianceMappings { get; init; }
    public required RuleRemediation Remediation { get; init; }
    public required IReadOnlyList<RuleReference> References { get; init; }
    public required RuleStatus Status { get; init; }
}

public sealed record SecurityRuleBaseline
{
    public required string BaselineId { get; init; }
    public required string Version { get; init; }
    public required string SchemaVersion { get; init; }
    public required CloudProvider Provider { get; init; }
    public required string Description { get; init; }
    public required IReadOnlyList<string> RuleIds { get; init; }
    public required IReadOnlyList<SecurityRule> Rules { get; init; }
}

public sealed record RuleMetadata
{
    public required string Name { get; init; }
    public required string Description { get; init; }
    public required CloudProvider Provider { get; init; }
    public required string Category { get; init; }
    public required Severity Severity { get; init; }
    public required string Rationale { get; init; }
    public required RuleEngine Owner { get; init; }
    public required DateTimeOffset CreatedAt { get; init; }
    public required DateTimeOffset UpdatedAt { get; init; }
    public required IReadOnlyList<string> Tags { get; init; }
}

public sealed record RuleScope
{
    public required IReadOnlyList<string> ResourceTypes { get; init; }
    [JsonPropertyName("iacFormats")]
    public required IReadOnlyList<IaCFormat> IaCFormats { get; init; }
}

public sealed record RuleDetection
{
    public required RuleCondition Condition { get; init; }
    public required string EvidencePath { get; init; }
}

/// <summary>Declarative condition tree over normalized resource attributes; never executable code.</summary>
public sealed record RuleCondition
{
    public required ConditionOperator Operator { get; init; }
    public string? Path { get; init; }
    public JsonElement? Value { get; init; }
    public IReadOnlyList<RuleCondition>? Conditions { get; init; }
}

public sealed record RuleComplianceMapping
{
    public required string FrameworkId { get; init; }
    public required string FrameworkVersion { get; init; }
    public required string ControlId { get; init; }
    public required ComplianceMappingType MappingType { get; init; }
    public string? Rationale { get; init; }
}

public sealed record RuleRemediation
{
    public required string Guidance { get; init; }
    public string? SecureExample { get; init; }
    public required bool RequiresHumanApproval { get; init; }
}

public sealed record RuleReference
{
    public required string Title { get; init; }
    public required Uri Url { get; init; }
}

public sealed record InfrastructureResource
{
    public required string ResourceId { get; init; }
    public required CloudProvider Provider { get; init; }
    public required string ResourceType { get; init; }
    public required IaCFormat SourceFormat { get; init; }
    public required SourceLocation Location { get; init; }
    public required JsonElement Attributes { get; init; }
}

public sealed record SourceLocation
{
    public required string FilePath { get; init; }
    public int? StartLine { get; init; }
    public int? EndLine { get; init; }
    public string? ResourceAddress { get; init; }
}

public sealed record SecurityFinding
{
    public required Guid FindingId { get; init; }
    public required Guid ScanExecutionId { get; init; }
    public required string ResourceId { get; init; }
    public required string RuleId { get; init; }
    public required string RuleVersion { get; init; }
    public required Severity Severity { get; init; }
    public required string Title { get; init; }
    public required string Description { get; init; }
    public required JsonElement Evidence { get; init; }
    public required SourceLocation Location { get; init; }
    public required IReadOnlyList<RuleComplianceMapping> ComplianceMappings { get; init; }
    /// <summary>Raw scanner observations retained when several engines normalize to one finding.</summary>
    public IReadOnlyList<FindingObservation> Observations { get; init; } = [];
    public required string DeduplicationKey { get; init; }
    public FindingStatus Status { get; init; } = FindingStatus.Open;
}

public sealed record FindingObservation
{
    public required RuleEngine Engine { get; init; }
    public required string EngineRuleId { get; init; }
    public required string EngineVersion { get; init; }
    public string? RuleVersion { get; init; }
    public required string? ResourceId { get; init; }
    public required string? Title { get; init; }
    public required string? Description { get; init; }
    public required Severity? Severity { get; init; }
    public required SourceLocation Location { get; init; }
    public required JsonElement Evidence { get; init; }
    public required IReadOnlyList<RuleComplianceMapping> ComplianceMappings { get; init; }
}

public enum FindingStatus { Open, AcceptedRisk, Suppressed, Resolved, FalsePositive }

public sealed record RiskScore
{
    public required Guid SnapshotId { get; init; }
    public required Guid ScanExecutionId { get; init; }
    public required decimal Score { get; init; }
    public required decimal MaximumScore { get; init; }
    public required decimal RawRiskPoints { get; init; }
    public required decimal MaximumRiskPoints { get; init; }
    public required string ModelVersion { get; init; }
    public required IReadOnlyDictionary<Severity, int> SeverityWeights { get; init; }
    public required IReadOnlyDictionary<Severity, int> SeverityCounts { get; init; }
    public required IReadOnlyDictionary<FindingStatus, int> ExcludedFindingCounts { get; init; }
    public required IReadOnlyList<RiskScoreFindingInput> FindingInputs { get; init; }
    public required IReadOnlyList<string> ContributingDeduplicationKeys { get; init; }
    public required int AssessedResourceCount { get; init; }
    public required DateTimeOffset CalculatedAt { get; init; }
}

public sealed record RiskScoreFindingInput(
    string DeduplicationKey,
    Severity Severity,
    FindingStatus Status,
    int AppliedWeight,
    bool IncludedInScore);

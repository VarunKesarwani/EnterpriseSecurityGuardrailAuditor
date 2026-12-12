namespace SecurityAuditor.Domain;

public sealed record ComplianceFramework
{
    public required string FrameworkId { get; init; }
    public required string Name { get; init; }
    public required string Version { get; init; }
    public required string Publisher { get; init; }
    public required string SourceUri { get; init; }
    public required ComplianceFrameworkStatus Status { get; init; }
}

public enum ComplianceFrameworkStatus { Planned, Active, Retired }

public sealed record ComplianceCatalog
{
    public required string SchemaVersion { get; init; }
    public required IReadOnlyList<ComplianceFramework> Frameworks { get; init; }
}

public sealed record ComplianceControlCatalog
{
    public required string FrameworkId { get; init; }
    public required string FrameworkVersion { get; init; }
    public required CloudProvider Provider { get; init; }
    public required string CatalogSource { get; init; }
    public required string CrosswalkSource { get; init; }
    public string? Note { get; init; }
    public required IReadOnlyList<ComplianceControl> Controls { get; init; }
}

public sealed record ComplianceControl
{
    public required string FrameworkId { get; init; }
    public required string FrameworkVersion { get; init; }
    public required string ControlId { get; init; }
    public required string Title { get; init; }
    public string? Description { get; init; }
    public string? ParentControlId { get; init; }
    public string? SourceUri { get; init; }
}

public sealed record FindingRemediation
{
    public required Guid RemediationId { get; init; }
    public required Guid FindingId { get; init; }
    public required RemediationOrigin Origin { get; init; }
    public required string Guidance { get; init; }
    public required RemediationStatus Status { get; init; }
    public required DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset? ReviewedAt { get; init; }
    public string? ReviewedBy { get; init; }
}

public enum RemediationOrigin { Rule, Ai, Human }
public enum RemediationStatus { Proposed, PendingApproval, Approved, Rejected, Applied, Validated }

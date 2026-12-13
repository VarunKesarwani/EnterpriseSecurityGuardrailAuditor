namespace SecurityAuditor.Domain;

public enum ScanExecutionStatus { Queued, Running, Completed, Failed, Canceled }

/// <summary>Tenant-owned scan envelope. Version pins are captured at submission for reproducibility.</summary>
public sealed record ScanExecution
{
    public required Guid ScanId { get; init; }
    public required Guid TenantId { get; init; }
    public required string RequestedBy { get; init; }
    public required string InputObjectKey { get; init; }
    public required DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset UpdatedAt { get; init; }
    public ScanExecutionStatus Status { get; init; } = ScanExecutionStatus.Queued;
    public int Attempt { get; init; }
    public int ProgressPercent { get; init; }
    public string? FailureCode { get; init; }
    public string? FailureMessage { get; init; }
    public IReadOnlyDictionary<string, string> VersionPins { get; init; } = new Dictionary<string, string>();
}

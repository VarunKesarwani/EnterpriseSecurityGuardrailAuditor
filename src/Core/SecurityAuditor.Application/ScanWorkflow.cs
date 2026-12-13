using System.Collections.Concurrent;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecurityAuditor.Domain;

namespace SecurityAuditor.Application;

public sealed record ScanJob(Guid ScanId, Guid TenantId);
public sealed record ScanPage<T>(IReadOnlyList<T> Items, int Offset, int Limit, bool HasMore);
public sealed record AuditEvent(Guid TenantId, string Actor, string Action, Guid ResourceId, DateTimeOffset At, string? Detail);

/// <summary>Persistence boundary. Every operation requires a tenant key.</summary>
public interface IScanStore
{
    Task<ScanExecution> CreateAsync(ScanExecution scan, CancellationToken ct);
    Task<ScanExecution?> GetAsync(Guid tenantId, Guid scanId, CancellationToken ct);
    Task<bool> TryStartAsync(Guid tenantId, Guid scanId, int attempt, CancellationToken ct);
    Task<bool> SetStatusAsync(Guid tenantId, Guid scanId, ScanExecutionStatus status, string? code, string? message, CancellationToken ct);
    Task<ScanPage<ScanExecution>> ListAsync(Guid tenantId, int offset, int limit, CancellationToken ct);
    Task AuditAsync(AuditEvent item, CancellationToken ct);
}

/// <summary>Replace with a PostgreSQL-backed IScanStore in deployed environments.</summary>
public sealed class InMemoryScanStore : IScanStore
{
    private readonly ConcurrentDictionary<Guid, ScanExecution> _scans = new();
    private readonly ConcurrentQueue<AuditEvent> _audit = new();
    public Task<ScanExecution> CreateAsync(ScanExecution scan, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!_scans.TryAdd(scan.ScanId, scan)) throw new InvalidOperationException("Scan ID already exists.");
        _audit.Enqueue(new(scan.TenantId, scan.RequestedBy, "scan.queued", scan.ScanId, DateTimeOffset.UtcNow, null));
        return Task.FromResult(scan);
    }
    public Task<ScanExecution?> GetAsync(Guid tenantId, Guid scanId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(_scans.TryGetValue(scanId, out var scan) && scan.TenantId == tenantId ? scan : null);
    }
    public Task<bool> TryStartAsync(Guid tenantId, Guid scanId, int attempt, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        while (_scans.TryGetValue(scanId, out var current) && current.TenantId == tenantId && current.Status == ScanExecutionStatus.Queued)
            if (_scans.TryUpdate(scanId, current with { Status = ScanExecutionStatus.Running, Attempt = attempt, UpdatedAt = DateTimeOffset.UtcNow }, current)) return Task.FromResult(true);
        return Task.FromResult(false);
    }
    public Task<bool> SetStatusAsync(Guid tenantId, Guid scanId, ScanExecutionStatus status, string? code, string? message, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        while (_scans.TryGetValue(scanId, out var current) && current.TenantId == tenantId)
        {
            if (current.Status is ScanExecutionStatus.Completed or ScanExecutionStatus.Failed or ScanExecutionStatus.Canceled) return Task.FromResult(false);
            var next = current with { Status = status, FailureCode = code, FailureMessage = message, ProgressPercent = status == ScanExecutionStatus.Completed ? 100 : current.ProgressPercent, UpdatedAt = DateTimeOffset.UtcNow };
            if (_scans.TryUpdate(scanId, next, current)) return Task.FromResult(true);
        }
        return Task.FromResult(false);
    }
    public Task<ScanPage<ScanExecution>> ListAsync(Guid tenantId, int offset, int limit, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var rows = _scans.Values.Where(x => x.TenantId == tenantId).OrderByDescending(x => x.CreatedAt).Skip(offset).Take(limit + 1).ToArray();
        return Task.FromResult(new ScanPage<ScanExecution>(rows.Take(limit).ToArray(), offset, limit, rows.Length > limit));
    }
    public Task AuditAsync(AuditEvent item, CancellationToken ct) { ct.ThrowIfCancellationRequested(); _audit.Enqueue(item); return Task.CompletedTask; }
}

public sealed class ScanJobQueue
{
    private readonly Channel<ScanJob> _channel = Channel.CreateBounded<ScanJob>(new BoundedChannelOptions(256) { FullMode = BoundedChannelFullMode.Wait, SingleReader = false, SingleWriter = false });
    public ValueTask EnqueueAsync(ScanJob job, CancellationToken ct) => _channel.Writer.WriteAsync(job, ct);
    public IAsyncEnumerable<ScanJob> ReadAllAsync(CancellationToken ct) => _channel.Reader.ReadAllAsync(ct);
}

public interface IScanProcessor { Task ProcessAsync(ScanExecution scan, CancellationToken ct); }

/// <summary>Worker harness: duplicate delivery is harmless, failures are explicit, retries are bounded.</summary>
public sealed class ScanWorker(IScanStore store, ScanJobQueue queue, IScanProcessor processor, ILogger<ScanWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var job in queue.ReadAllAsync(stoppingToken))
            await HandleAsync(job, stoppingToken);
    }
    private async Task HandleAsync(ScanJob job, CancellationToken ct)
    {
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            if (!await store.TryStartAsync(job.TenantId, job.ScanId, attempt, ct)) return;
            var scan = await store.GetAsync(job.TenantId, job.ScanId, ct);
            if (scan is null) return;
            try
            {
                await processor.ProcessAsync(scan, ct);
                await store.SetStatusAsync(job.TenantId, job.ScanId, ScanExecutionStatus.Completed, null, null, ct);
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                logger.LogError(ex, "Scan {ScanId} attempt {Attempt} failed", job.ScanId, attempt);
                if (attempt < 3)
                {
                    await store.SetStatusAsync(job.TenantId, job.ScanId, ScanExecutionStatus.Queued, null, null, ct);
                    await Task.Delay(TimeSpan.FromSeconds(attempt), ct);
                }
                else await store.SetStatusAsync(job.TenantId, job.ScanId, ScanExecutionStatus.Failed, "WorkerFailed", "Scan processing failed after three attempts.", ct);
            }
        }
    }
}

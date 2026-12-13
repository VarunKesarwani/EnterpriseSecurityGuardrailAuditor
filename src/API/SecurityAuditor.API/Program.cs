using System.Security.Claims;
using SecurityAuditor.Application;
using SecurityAuditor.Domain;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton<IScanStore, InMemoryScanStore>();
builder.Services.AddSingleton<ScanJobQueue>();
builder.Services.AddSingleton<IScanProcessor, UnconfiguredScanProcessor>();
builder.Services.AddHostedService<ScanWorker>();
builder.Services.AddAuthorization();
var app = builder.Build();
app.UseAuthorization();

static (Guid TenantId, string Actor)? Caller(ClaimsPrincipal user)
{
    var tenantText = user.FindFirstValue("tenant_id") ?? user.FindFirstValue("org_id");
    var actor = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? user.FindFirstValue("sub");
    return user.Identity?.IsAuthenticated == true && Guid.TryParse(tenantText, out var tenant) && tenant != Guid.Empty && !string.IsNullOrWhiteSpace(actor)
        ? (tenant, actor) : null;
}

app.MapPost("/api/v1/scans", async (CreateScanRequest request, ClaimsPrincipal user, IScanStore store, ScanJobQueue queue, CancellationToken ct) =>
{
    var caller = Caller(user);
    if (caller is null) return Results.Unauthorized();
    if (string.IsNullOrWhiteSpace(request.InputObjectKey) || request.InputObjectKey.Length > 512 || request.InputObjectKey.StartsWith('/') || request.InputObjectKey.Contains("..", StringComparison.Ordinal))
        return Results.ValidationProblem(new Dictionary<string, string[]> { ["inputObjectKey"] = ["A private, tenant-scoped object key is required."] });
    var scan = new ScanExecution { ScanId = Guid.NewGuid(), TenantId = caller.Value.TenantId, RequestedBy = caller.Value.Actor,
        InputObjectKey = request.InputObjectKey, CreatedAt = DateTimeOffset.UtcNow, UpdatedAt = DateTimeOffset.UtcNow,
        VersionPins = new Dictionary<string, string> { ["apiContract"] = "v1", ["riskModel"] = "risk-v1" } };
    await store.CreateAsync(scan, ct);
    try { await queue.EnqueueAsync(new(scan.ScanId, scan.TenantId), ct); }
    catch { await store.SetStatusAsync(scan.TenantId, scan.ScanId, ScanExecutionStatus.Failed, "QueueUnavailable", "The scan could not be queued.", ct); throw; }
    return Results.Accepted($"/api/v1/scans/{scan.ScanId}", new ScanCreatedResponse(scan.ScanId, scan.Status, scan.CreatedAt));
}).WithName("CreateScan");

app.MapGet("/api/v1/scans", async (int? offset, int? limit, ClaimsPrincipal user, IScanStore store, CancellationToken ct) =>
{
    var caller = Caller(user); if (caller is null) return Results.Unauthorized();
    var page = await store.ListAsync(caller.Value.TenantId, Math.Max(0, offset ?? 0), Math.Clamp(limit ?? 50, 1, 100), ct);
    return Results.Ok(page);
});

app.MapGet("/api/v1/scans/{scanId:guid}", async (Guid scanId, ClaimsPrincipal user, IScanStore store, CancellationToken ct) =>
{
    var caller = Caller(user); if (caller is null) return Results.Unauthorized();
    var scan = await store.GetAsync(caller.Value.TenantId, scanId, ct);
    return scan is null ? Results.NotFound() : Results.Ok(scan);
});

app.MapPost("/api/v1/scans/{scanId:guid}/cancel", async (Guid scanId, ClaimsPrincipal user, IScanStore store, CancellationToken ct) =>
{
    var caller = Caller(user); if (caller is null) return Results.Unauthorized();
    var updated = await store.SetStatusAsync(caller.Value.TenantId, scanId, ScanExecutionStatus.Canceled, null, null, ct);
    if (!updated) return Results.NotFound();
    await store.AuditAsync(new(caller.Value.TenantId, caller.Value.Actor, "scan.canceled", scanId, DateTimeOffset.UtcNow, null), ct);
    return Results.Accepted($"/api/v1/scans/{scanId}");
});

app.Run();

public sealed record CreateScanRequest(string InputObjectKey);
public sealed record ScanCreatedResponse(Guid ScanId, ScanExecutionStatus Status, DateTimeOffset CreatedAt);
internal sealed class UnconfiguredScanProcessor : IScanProcessor
{
    public Task ProcessAsync(ScanExecution scan, CancellationToken ct) => Task.FromException(new InvalidOperationException("No scan pipeline is configured. Configure private object storage and the Phase 4-6 assessment pipeline before enabling workers."));
}

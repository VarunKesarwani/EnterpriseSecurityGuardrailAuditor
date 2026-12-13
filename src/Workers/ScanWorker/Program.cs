using SecurityAuditor.Application;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddSingleton<IScanStore, InMemoryScanStore>();
builder.Services.AddSingleton<ScanJobQueue>();
builder.Services.AddSingleton<IScanProcessor, WorkerScanProcessor>();
builder.Services.AddHostedService<ScanWorker>();
await builder.Build().RunAsync();

internal sealed class WorkerScanProcessor : IScanProcessor
{
    public Task ProcessAsync(SecurityAuditor.Domain.ScanExecution scan, CancellationToken ct) =>
        Task.FromException(new InvalidOperationException("No scan pipeline is configured. Configure durable PostgreSQL/broker adapters, private object storage, and the Phase 4-6 assessment pipeline."));
}

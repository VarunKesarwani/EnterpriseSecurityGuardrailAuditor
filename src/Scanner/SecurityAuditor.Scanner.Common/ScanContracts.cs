using SecurityAuditor.Domain;
using System.Diagnostics;
using System.Text;

namespace SecurityAuditor.Scanner.Common;

public sealed record ScanOptions
{
    public int MaximumFiles { get; init; } = 500;
    public long MaximumFileBytes { get; init; } = 2_000_000;
    public long MaximumTotalBytes { get; init; } = 20_000_000;
    public int MaximumResources { get; init; } = 10_000;
}

public enum ScanDiagnosticSeverity { Information, Warning, Error }

public sealed record ScanDiagnostic(ScanDiagnosticSeverity Severity, string Code, string Message, string? FilePath = null, int? Line = null);

public sealed record ScanResult(IReadOnlyList<InfrastructureResource> Resources, IReadOnlyList<ScanDiagnostic> Diagnostics, bool IsComplete)
{
    public static ScanResult Failed(params ScanDiagnostic[] diagnostics) => new([], diagnostics, false);
}

public interface IIacScanner
{
    Task<ScanResult> ScanAsync(string inputPath, ScanOptions? options = null, CancellationToken cancellationToken = default);
}

public enum AdapterExitState { Clean, Findings, Incomplete, Failed, TimedOut }

public sealed record ScannerAdapterRequest
{
    public required string InputPath { get; init; }
    public required IReadOnlyList<InfrastructureResource> Resources { get; init; }
    public required string ExpectedVersion { get; init; }
    public string? ContainerImage { get; init; }
    public ContainerResourceLimits ContainerLimits { get; init; } = new();
    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(5);
    public IReadOnlyDictionary<string, string> Configuration { get; init; } = new Dictionary<string, string>();
    public required IReadOnlyDictionary<string, RuleEngine> RuleOwners { get; init; }
}

public sealed record ContainerResourceLimits
{
    public decimal CpuCount { get; init; } = 1.5m;
    public long MemoryBytes { get; init; } = 1_073_741_824;
    public int ProcessCount { get; init; } = 128;
    public long TemporaryFilesystemBytes { get; init; } = 67_108_864;
}

public sealed record AdapterFinding
{
    public required RuleEngine Engine { get; init; }
    public required string EngineRuleId { get; init; }
    public string? RuleVersion { get; init; }
    public string? ResourceId { get; init; }
    public string? Title { get; init; }
    public string? Description { get; init; }
    public Severity? Severity { get; init; }
    public string? FilePath { get; init; }
    public int? Line { get; init; }
    public System.Text.Json.JsonElement? Evidence { get; init; }
    public IReadOnlyList<RuleComplianceMapping> ComplianceMappings { get; init; } = [];
}

public sealed record ScannerAdapterResult
{
    public required RuleEngine Engine { get; init; }
    public required string EngineVersion { get; init; }
    public required IReadOnlyDictionary<string, string> Configuration { get; init; }
    public required AdapterExitState ExitState { get; init; }
    public required IReadOnlyList<AdapterFinding> Findings { get; init; }
    public required IReadOnlyList<ScanDiagnostic> Diagnostics { get; init; }
    public bool IsSuccess => ExitState is AdapterExitState.Clean or AdapterExitState.Findings;
}

public interface IScannerAdapter
{
    RuleEngine Engine { get; }
    Task<ScannerAdapterResult> RunAsync(ScannerAdapterRequest request, CancellationToken cancellationToken = default);
}

public sealed record ExternalToolResult(int ExitCode, string StandardOutput, string StandardError, bool TimedOut, bool OutputTruncated);

/// <summary>Runs pinned local tools without invoking a shell and bounds captured output.</summary>
public static class ExternalToolRunner
{
    private const int MaximumOutputCharacters = 16 * 1024 * 1024;

    public static async Task<ExternalToolResult> RunAsync(string executable, IEnumerable<string> arguments,
        TimeSpan timeout, CancellationToken cancellationToken = default, string? workingDirectory = null)
    {
        if (timeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeout));
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        if (!string.IsNullOrWhiteSpace(workingDirectory)) start.WorkingDirectory = workingDirectory;
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = new Process { StartInfo = start };
        process.Start();
        var stdoutTask = ReadBoundedAsync(process.StandardOutput, cancellationToken);
        var stderrTask = ReadBoundedAsync(process.StandardError, cancellationToken);
        using var timeoutSource = new CancellationTokenSource(timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutSource.Token);
        var timedOut = false;
        try { await process.WaitForExitAsync(linked.Token); }
        catch (OperationCanceledException) when (timeoutSource.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            timedOut = true;
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            await process.WaitForExitAsync(CancellationToken.None);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            throw;
        }
        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        return new(process.ExitCode, stdout.Text, stderr.Text, timedOut, stdout.Truncated || stderr.Truncated);
    }

    private static async Task<(string Text, bool Truncated)> ReadBoundedAsync(StreamReader reader, CancellationToken cancellationToken)
    {
        var buffer = new char[8192]; var output = new StringBuilder(); var truncated = false;
        while (true)
        {
            var count = await reader.ReadAsync(buffer.AsMemory(), cancellationToken);
            if (count == 0) break;
            var remaining = MaximumOutputCharacters - output.Length;
            if (remaining > 0) output.Append(buffer, 0, Math.Min(remaining, count));
            if (count > remaining) truncated = true;
        }
        return (output.ToString(), truncated);
    }
}

public static class AdapterOutput
{
    public static bool HasValidTimeout(ScannerAdapterRequest request) => request.Timeout > TimeSpan.Zero;

    public static void RecordContainerConfiguration(IDictionary<string, string> configuration, ScannerAdapterRequest request)
    {
        configuration["containerImage"] = request.ContainerImage ?? "";
        configuration["containerRuntime"] = "docker";
        configuration["containerCpuCount"] = request.ContainerLimits.CpuCount.ToString(System.Globalization.CultureInfo.InvariantCulture);
        configuration["containerMemoryBytes"] = request.ContainerLimits.MemoryBytes.ToString(System.Globalization.CultureInfo.InvariantCulture);
        configuration["containerProcessCount"] = request.ContainerLimits.ProcessCount.ToString(System.Globalization.CultureInfo.InvariantCulture);
        configuration["containerTmpfsBytes"] = request.ContainerLimits.TemporaryFilesystemBytes.ToString(System.Globalization.CultureInfo.InvariantCulture);
        configuration["containerTmpfsFlags"] = "noexec,nosuid,nodev";
        configuration["containerTimeoutSeconds"] = request.Timeout.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        configuration["containerNetwork"] = "none";
        configuration["containerRootFilesystem"] = "read-only";
        configuration["containerInputMount"] = "read-only";
        configuration["containerCapabilities"] = "drop-all";
        configuration["containerUser"] = "65532:65532";
        configuration["containerNoNewPrivileges"] = "true";
    }

    public static Severity? ParseSeverity(string? value) => value?.Trim().ToUpperInvariant() switch
    {
        "CRITICAL" => Severity.Critical, "HIGH" => Severity.High, "MEDIUM" => Severity.Medium,
        "LOW" => Severity.Low, "INFO" or "INFORMATIONAL" => Severity.Informational, _ => null
    };

    public static bool ValidateOwnership(ScannerAdapterRequest request, RuleEngine engine, string ruleId, out string? error)
    {
        if (!request.RuleOwners.TryGetValue(ruleId, out var owner))
        { error = $"Rule '{ruleId}' has no declared engine owner; output was rejected."; return false; }
        if (owner != engine)
        { error = $"Rule '{ruleId}' is owned by {owner}, not {engine}; conflicting engine output was rejected."; return false; }
        error = null; return true;
    }

    public static ScannerAdapterResult Failure(RuleEngine engine, string version, IReadOnlyDictionary<string, string> configuration,
        string code, string message, AdapterExitState state = AdapterExitState.Failed) => new()
    {
        Engine = engine, EngineVersion = version, Configuration = configuration, ExitState = state, Findings = [],
        Diagnostics = [new(ScanDiagnosticSeverity.Error, code, message)]
    };
}

public sealed record InputFile(string RelativePath, string FullPath, string Content);

public static class InputCollector
{
    private static readonly HashSet<string> Supported = new(StringComparer.OrdinalIgnoreCase) { ".tf", ".tfvars", ".yaml", ".yml", ".json" };

    public static async Task<(IReadOnlyList<InputFile> Files, IReadOnlyList<ScanDiagnostic> Diagnostics)> CollectAsync(
        string inputPath, ScanOptions options, CancellationToken cancellationToken)
    {
        var errors = new List<ScanDiagnostic>();
        if (options.MaximumFiles <= 0 || options.MaximumFileBytes <= 0 || options.MaximumTotalBytes <= 0 || options.MaximumResources <= 0)
            return ([], [new(ScanDiagnosticSeverity.Error, "InvalidLimits", "File and byte limits must be positive.")]);
        if (!File.Exists(inputPath) && !Directory.Exists(inputPath))
            return ([], [new(ScanDiagnosticSeverity.Error, "InputNotFound", "The input path does not exist.", inputPath)]);

        var root = File.Exists(inputPath) ? Path.GetDirectoryName(Path.GetFullPath(inputPath))! : Path.GetFullPath(inputPath);
        var candidates = new List<string>();
        try
        {
            if (File.Exists(inputPath))
            {
                var path = Path.GetFullPath(inputPath);
                if (Path.GetExtension(path).Equals(".zip", StringComparison.OrdinalIgnoreCase))
                    errors.Add(new(ScanDiagnosticSeverity.Error, "ArchivesUnsupported", "Archives are not accepted. Extract files into a directory before scanning.", inputPath));
                else if (!Supported.Contains(Path.GetExtension(path)))
                    errors.Add(new(ScanDiagnosticSeverity.Error, "UnsupportedFileType", "The input file type is not supported.", inputPath));
                else if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                    errors.Add(new(ScanDiagnosticSeverity.Error, "LinkedInputUnsupported", "Symbolic links and reparse-point inputs are not accepted.", inputPath));
                else candidates.Add(path);
            }
            else
            {
                var directories = new Stack<string>(); directories.Push(root);
                while (directories.Count > 0 && errors.Count == 0)
                {
                    var directory = directories.Pop();
                    foreach (var path in Directory.EnumerateFiles(directory, "*", SearchOption.TopDirectoryOnly))
                    {
                        var extension = Path.GetExtension(path);
                        if (extension.Equals(".zip", StringComparison.OrdinalIgnoreCase))
                        { errors.Add(new(ScanDiagnosticSeverity.Error, "ArchivesUnsupported", "Archives are not accepted. Extract files into a directory before scanning.", Path.GetRelativePath(root, path))); break; }
                        if (!Supported.Contains(extension)) continue;
                        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                        { errors.Add(new(ScanDiagnosticSeverity.Error, "LinkedInputUnsupported", "Symbolic links and reparse-point inputs are not accepted.", Path.GetRelativePath(root, path))); break; }
                        candidates.Add(path);
                        if (candidates.Count > options.MaximumFiles)
                        { errors.Add(new(ScanDiagnosticSeverity.Error, "TooManyFiles", $"Input contains more than the {options.MaximumFiles}-file limit.", inputPath)); break; }
                    }
                    if (errors.Count > 0) break;
                    foreach (var child in Directory.EnumerateDirectories(directory, "*", SearchOption.TopDirectoryOnly))
                    {
                        var name = Path.GetFileName(child);
                        if (name is ".git" or ".terraform" or "node_modules" or "vendor") continue;
                        if ((File.GetAttributes(child) & FileAttributes.ReparsePoint) != 0)
                        { errors.Add(new(ScanDiagnosticSeverity.Error, "LinkedInputUnsupported", "Symbolic links and reparse-point directories are not accepted.", Path.GetRelativePath(root, child))); break; }
                        directories.Push(child);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { errors.Add(new(ScanDiagnosticSeverity.Error, "InputEnumerationFailed", ex.Message, inputPath)); }
        if (errors.Count > 0) return ([], errors);

        long totalBytes = 0;
        var files = new List<InputFile>();
        foreach (var path in candidates.Order(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var info = new FileInfo(path);
            if (info.Length > options.MaximumFileBytes)
                errors.Add(new(ScanDiagnosticSeverity.Error, "FileTooLarge", $"File exceeds the {options.MaximumFileBytes}-byte limit.", Path.GetRelativePath(root, path)));
            totalBytes += info.Length;
            if (totalBytes > options.MaximumTotalBytes)
            {
                errors.Add(new(ScanDiagnosticSeverity.Error, "InputTooLarge", $"Input exceeds the {options.MaximumTotalBytes}-byte total limit.", inputPath));
                break;
            }
            if (errors.Count > 0) continue;
            try
            {
                files.Add(new(Path.GetRelativePath(root, path).Replace('\\', '/'), path,
                    await File.ReadAllTextAsync(path, cancellationToken)));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                errors.Add(new(ScanDiagnosticSeverity.Error, "FileReadFailed", ex.Message, Path.GetRelativePath(root, path)));
            }
        }
        return errors.Count > 0 ? ([], errors) : (files, []);
    }
}

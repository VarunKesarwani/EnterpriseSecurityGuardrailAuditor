using System.Text.Json;
using System.Text.RegularExpressions;
using SecurityAuditor.Domain;
using SecurityAuditor.Scanner.Common;

namespace SecurityAuditor.Scanner.Trivy;

public sealed class TrivyAdapter : IScannerAdapter
{
    private static readonly Regex VersionPattern = new(@"\b\d+\.\d+\.\d+(?:[-+][\w.-]+)?\b", RegexOptions.Compiled);
    private readonly IContainerToolRunner _containerRunner;
    public TrivyAdapter(IContainerToolRunner? containerRunner = null) => _containerRunner = containerRunner ?? new DockerContainerToolRunner();
    public RuleEngine Engine => RuleEngine.Trivy;

    public async Task<ScannerAdapterResult> RunAsync(ScannerAdapterRequest request, CancellationToken cancellationToken = default)
    {
        var configuration = request.Configuration.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        configuration["format"] = "json"; configuration["scanners"] = "misconfig"; configuration["input"] = Path.GetFullPath(request.InputPath);
        AdapterOutput.RecordContainerConfiguration(configuration, request);
        if (configuration.Keys.Any(key => key is not ("severity" or "format" or "scanners" or "input" or "containerImage" or "containerRuntime" or "containerCpuCount" or "containerMemoryBytes" or "containerProcessCount" or "containerTmpfsBytes" or "containerTmpfsFlags" or "containerTimeoutSeconds" or "containerNetwork" or "containerRootFilesystem" or "containerInputMount" or "containerCapabilities" or "containerUser" or "containerNoNewPrivileges")))
            return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "UnsupportedConfiguration", "Trivy accepts only the severity configuration option in this adapter version.");
        if (string.IsNullOrWhiteSpace(request.ExpectedVersion)) return AdapterOutput.Failure(Engine, "unknown", configuration, "PinnedVersionRequired", "An exact expected Trivy version is required.");
        if (string.IsNullOrWhiteSpace(request.ContainerImage)) return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "PinnedImageRequired", "A digest-pinned Trivy container image is required.");
        if (!AdapterOutput.HasValidTimeout(request)) return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "InvalidTimeout", "The adapter timeout must be positive.");
        if (!Directory.Exists(request.InputPath) && !File.Exists(request.InputPath)) return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "InputNotFound", "Trivy input path does not exist.");
        try
        {
            await using var stagedInput = await StagedContainerInput.CreateAsync(request.InputPath, cancellationToken);
            var versionRun = await _containerRunner.RunAsync(new ContainerToolRequest
            {
                Image = request.ContainerImage, Command = "/usr/local/bin/trivy", Arguments = ["--version"],
                Mounts = [stagedInput.ReadOnlyMount()], Timeout = TimeSpan.FromSeconds(20),
                Limits = request.ContainerLimits
            }, cancellationToken);
            if (versionRun.CleanupFailed) return AdapterOutput.Failure(Engine, "unknown", configuration, "ContainerCleanupFailed", "The Trivy version-check container could not be removed.");
            if (versionRun.TimedOut || versionRun.ExitCode != 0 || versionRun.OutputTruncated)
                return AdapterOutput.Failure(Engine, "unknown", configuration, "VersionCheckFailed", "Could not read Trivy version.", versionRun.TimedOut ? AdapterExitState.TimedOut : AdapterExitState.Failed);
            var version = VersionPattern.Match(versionRun.StandardOutput + " " + versionRun.StandardError).Value;
            if (version.Length == 0 || !string.Equals(version, request.ExpectedVersion, StringComparison.Ordinal))
                return AdapterOutput.Failure(Engine, version.Length == 0 ? "unknown" : version, configuration, "VersionMismatch", $"Expected Trivy {request.ExpectedVersion}, found '{version}'.");

            var args = new List<string> { "config", "/scan", "--format", "json", "--scanners", "misconfig", "--quiet", "--cache-dir", "/tmp/trivy-cache" };
            if (request.Configuration.TryGetValue("severity", out var severity)) { args.Add("--severity"); args.Add(severity); }
            var run = await _containerRunner.RunAsync(new ContainerToolRequest
            {
                Image = request.ContainerImage, Command = "/usr/local/bin/trivy", Arguments = args,
                Mounts = [stagedInput.ReadOnlyMount()], Timeout = request.Timeout,
                Limits = request.ContainerLimits
            }, cancellationToken);
            if (run.CleanupFailed) return AdapterOutput.Failure(Engine, version, configuration, "ContainerCleanupFailed", "The Trivy scan container could not be removed.");
            if (run.TimedOut) return AdapterOutput.Failure(Engine, version, configuration, "ToolTimedOut", "Trivy exceeded the configured time limit.", AdapterExitState.TimedOut);
            if (run.OutputTruncated) return AdapterOutput.Failure(Engine, version, configuration, "OutputTooLarge", "Trivy command output exceeded the adapter limit.");
            if (run.ExitCode != 0) return AdapterOutput.Failure(Engine, version, configuration, "ToolFailed", $"Trivy exited with code {run.ExitCode}: {Limit(run.StandardError)}");
            if (!TryParse(run.StandardOutput, request, out var findings, out var error)) return AdapterOutput.Failure(Engine, version, configuration, "MalformedOutput", error!);
            return new() { Engine = Engine, EngineVersion = version, Configuration = configuration,
                ExitState = findings.Count == 0 ? AdapterExitState.Clean : AdapterExitState.Findings, Findings = findings, Diagnostics = [] };
        }
        catch (OperationCanceledException) { throw; }
        catch (ContainerInputException ex)
        { return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "InputRejected", ex.Message); }
        catch (ArgumentException ex)
        { return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "ContainerConfigurationInvalid", ex.Message); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException)
        { return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "ContainerRuntimeUnavailable", ex.Message); }
    }

    private static bool TryParse(string json, ScannerAdapterRequest request, out IReadOnlyList<AdapterFinding> findings, out string? error)
    {
        var parsed = new List<AdapterFinding>(); findings = parsed; error = null;
        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
            if (document.RootElement.ValueKind != JsonValueKind.Object || !document.RootElement.TryGetProperty("Results", out var results) || results.ValueKind != JsonValueKind.Array)
                throw new FormatException("Trivy output is missing the Results array.");
            foreach (var result in results.EnumerateArray())
            {
                if (result.ValueKind != JsonValueKind.Object) throw new FormatException("Trivy Results contains a non-object entry.");
                var target = String(result, "Target");
                if (!result.TryGetProperty("Misconfigurations", out var misconfigurations)) throw new FormatException("Trivy result is missing Misconfigurations.");
                if (misconfigurations.ValueKind == JsonValueKind.Null) continue;
                if (misconfigurations.ValueKind != JsonValueKind.Array) throw new FormatException("Trivy Misconfigurations is not an array.");
                foreach (var item in misconfigurations.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object || !TryString(item, "ID", out var id)) throw new FormatException("A Trivy misconfiguration has no ID.");
                    if (!AdapterOutput.ValidateOwnership(request, RuleEngine.Trivy, id, out error)) return false;
                    var cause = item.TryGetProperty("CauseMetadata", out var metadata) && metadata.ValueKind == JsonValueKind.Object ? metadata : default;
                    var line = cause.ValueKind == JsonValueKind.Object && cause.TryGetProperty("StartLine", out var lineElement) && lineElement.ValueKind == JsonValueKind.Number && lineElement.TryGetInt32(out var number) ? number : (int?)null;
                    var resource = FirstString(cause, "Resource", "ResourceName");
                    using var evidence = JsonDocument.Parse(item.GetRawText());
                    parsed.Add(new() { Engine = RuleEngine.Trivy, EngineRuleId = id, ResourceId = resource,
                        Title = String(item, "Title"), Description = String(item, "Message"), Severity = AdapterOutput.ParseSeverity(String(item, "Severity")),
                        FilePath = string.IsNullOrWhiteSpace(target) ? null : target.Replace('\\', '/'), Line = line,
                        Evidence = evidence.RootElement.Clone() });
                }
            }
            return true;
        }
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException)
        { error = ex.Message; return false; }
    }

    private static string? String(JsonElement e, string key) => TryString(e, key, out var value) ? value : null;
    private static bool TryString(JsonElement e, string key, out string value)
    { value = e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var item) && item.ValueKind == JsonValueKind.String ? item.GetString() ?? "" : ""; return value.Length > 0; }
    private static string? FirstString(JsonElement e, params string[] keys) { foreach (var key in keys) if (TryString(e, key, out var value)) return value; return null; }
    private static string Limit(string value) => value.Length <= 1000 ? value : value[..1000];
}

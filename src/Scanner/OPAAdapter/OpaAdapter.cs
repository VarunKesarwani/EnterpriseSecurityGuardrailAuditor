using System.Text.Json;
using System.Text.RegularExpressions;
using SecurityAuditor.Domain;
using SecurityAuditor.Scanner.Common;

namespace SecurityAuditor.Scanner.Opa;

public sealed class OpaAdapter : IScannerAdapter
{
    private static readonly Regex VersionPattern = new(@"\b\d+\.\d+\.\d+(?:[-+][\w.-]+)?\b", RegexOptions.Compiled);
    private static readonly Regex QueryPattern = new(@"^data(?:\.[A-Za-z_][A-Za-z0-9_]*)+$", RegexOptions.Compiled);
    private readonly IContainerToolRunner _containerRunner;
    public OpaAdapter(IContainerToolRunner? containerRunner = null) => _containerRunner = containerRunner ?? new DockerContainerToolRunner();
    public RuleEngine Engine => RuleEngine.Opa;

    public async Task<ScannerAdapterResult> RunAsync(ScannerAdapterRequest request, CancellationToken cancellationToken = default)
    {
        var query = request.Configuration.TryGetValue("query", out var configuredQuery) ? configuredQuery : "data.enterprise_security.findings";
        var bundle = request.Configuration.TryGetValue("bundle", out var configuredBundle) ? configuredBundle : request.InputPath;
        var configuration = request.Configuration.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        configuration["bundle"] = Path.GetFullPath(bundle); configuration["query"] = query; configuration["input"] = "normalized-resources-v1";
        AdapterOutput.RecordContainerConfiguration(configuration, request);
        if (configuration.Keys.Any(key => key is not ("bundle" or "query" or "input" or "containerImage" or "containerRuntime" or "containerCpuCount" or "containerMemoryBytes" or "containerProcessCount" or "containerTmpfsBytes" or "containerTmpfsFlags" or "containerTimeoutSeconds" or "containerNetwork" or "containerRootFilesystem" or "containerInputMount" or "containerCapabilities" or "containerUser" or "containerNoNewPrivileges")))
            return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "UnsupportedConfiguration", "OPA accepts only bundle and query configuration options in this adapter version.");
        if (string.IsNullOrWhiteSpace(request.ExpectedVersion)) return AdapterOutput.Failure(Engine, "unknown", configuration, "PinnedVersionRequired", "An exact expected OPA version is required.");
        if (string.IsNullOrWhiteSpace(request.ContainerImage)) return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "PinnedImageRequired", "A digest-pinned OPA container image is required.");
        if (!AdapterOutput.HasValidTimeout(request)) return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "InvalidTimeout", "The adapter timeout must be positive.");
        if (!Directory.Exists(bundle)) return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "PolicyBundleNotFound", "The approved OPA policy bundle directory does not exist.");
        if (!QueryPattern.IsMatch(query)) return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "InvalidPolicyQuery", "OPA query must be a data document path such as data.enterprise_security.findings.");
        try
        {
            var versionRun = await _containerRunner.RunAsync(new ContainerToolRequest
            {
                Image = request.ContainerImage, Command = "/opa", Arguments = ["version"],
                Mounts = [], Timeout = TimeSpan.FromSeconds(20), Limits = request.ContainerLimits,
            }, cancellationToken);
            if (versionRun.CleanupFailed) return AdapterOutput.Failure(Engine, "unknown", configuration, "ContainerCleanupFailed", "The OPA version-check container could not be removed.");
            if (versionRun.TimedOut || versionRun.ExitCode != 0 || versionRun.OutputTruncated)
                return AdapterOutput.Failure(Engine, "unknown", configuration, "VersionCheckFailed", "Could not read OPA version.", versionRun.TimedOut ? AdapterExitState.TimedOut : AdapterExitState.Failed);
            var version = VersionPattern.Match(versionRun.StandardOutput + " " + versionRun.StandardError).Value;
            if (version.Length == 0 || !string.Equals(version, request.ExpectedVersion, StringComparison.Ordinal))
                return AdapterOutput.Failure(Engine, version.Length == 0 ? "unknown" : version, configuration, "VersionMismatch", $"Expected OPA {request.ExpectedVersion}, found '{version}'.");

            await using var stagedBundle = await StagedContainerDirectory.CreateFromDirectoryAsync(bundle, cancellationToken);
            var input = request.Resources.Select(resource => new
            {
                resource_id = resource.ResourceId,
                provider = resource.Provider.ToString().ToLowerInvariant(),
                resource_type = resource.ResourceType,
                source_format = resource.SourceFormat.ToString().ToLowerInvariant(),
                file_path = resource.Location.FilePath,
                line = resource.Location.StartLine,
                resource_address = resource.Location.ResourceAddress,
                attributes = JsonSerializer.Deserialize<JsonElement>(resource.Attributes.GetRawText())
            });
            await using var stagedInput = await StagedContainerDirectory.CreateWithFileAsync("input.json", JsonSerializer.Serialize(new { resources = input }), cancellationToken);
            configuration["bundleMount"] = "/bundle (read-only staged copy)";
            configuration["normalizedInputMount"] = "/input/input.json (read-only staged copy)";
            var run = await _containerRunner.RunAsync(new ContainerToolRequest
            {
                Image = request.ContainerImage, Command = "/opa",
                Arguments = ["eval", "--format=json", "--bundle", "/bundle", "--input", "/input/input.json", query],
                Mounts = [stagedBundle.ReadOnlyMount("/bundle"), stagedInput.ReadOnlyMount("/input")],
                Timeout = request.Timeout, Limits = request.ContainerLimits
            }, cancellationToken);
            if (run.CleanupFailed) return AdapterOutput.Failure(Engine, version, configuration, "ContainerCleanupFailed", "The OPA evaluation container could not be removed.");
            if (run.TimedOut) return AdapterOutput.Failure(Engine, version, configuration, "ToolTimedOut", "OPA exceeded the configured time limit.", AdapterExitState.TimedOut);
            if (run.OutputTruncated) return AdapterOutput.Failure(Engine, version, configuration, "OutputTooLarge", "OPA output exceeded the adapter limit.");
            if (run.ExitCode != 0) return AdapterOutput.Failure(Engine, version, configuration, "ToolFailed", $"OPA exited with code {run.ExitCode}: {Limit(run.StandardError)}");
            if (!TryParse(run.StandardOutput, request, out var findings, out var error)) return AdapterOutput.Failure(Engine, version, configuration, "MalformedOutput", error!);
            return new() { Engine = Engine, EngineVersion = version, Configuration = configuration,
                ExitState = findings.Count == 0 ? AdapterExitState.Clean : AdapterExitState.Findings, Findings = findings, Diagnostics = [] };
        }
        catch (OperationCanceledException) { throw; }
        catch (ContainerBundleException ex)
        { return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "PolicyBundleRejected", ex.Message); }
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
            if (document.RootElement.ValueKind != JsonValueKind.Object || !document.RootElement.TryGetProperty("result", out var result) || result.ValueKind != JsonValueKind.Array || result.GetArrayLength() == 0)
                throw new FormatException("OPA output has no result for the configured policy query.");
            var first = result[0];
            if (!first.TryGetProperty("expressions", out var expressions) || expressions.ValueKind != JsonValueKind.Array || expressions.GetArrayLength() == 0 || !expressions[0].TryGetProperty("value", out var value))
                throw new FormatException("OPA output does not contain a policy result value.");
            JsonElement entries;
            if (value.ValueKind == JsonValueKind.Array) entries = value;
            else if (value.ValueKind == JsonValueKind.Object && value.TryGetProperty("findings", out var nested) && nested.ValueKind == JsonValueKind.Array) entries = nested;
            else if (value.ValueKind == JsonValueKind.Object) entries = value;
            else throw new FormatException("OPA policy result must be an object or array of finding objects.");
            var items = entries.ValueKind == JsonValueKind.Array ? entries.EnumerateArray().ToArray() : [entries];
            foreach (var item in items)
            {
                if (item.ValueKind != JsonValueKind.Object || !TryString(item, "rule_id", out var id)) throw new FormatException("Each OPA finding must contain a string rule_id.");
                if (!AdapterOutput.ValidateOwnership(request, RuleEngine.Opa, id, out error)) return false;
                using var evidence = JsonDocument.Parse(item.TryGetProperty("evidence", out var evidenceNode) ? evidenceNode.GetRawText() : item.GetRawText());
                var line = item.TryGetProperty("line", out var lineNode) && lineNode.TryGetInt32(out var parsedLine) && parsedLine > 0 ? parsedLine : (int?)null;
                parsed.Add(new() { Engine = RuleEngine.Opa, EngineRuleId = id,
                    ResourceId = String(item, "resource_id"), Title = String(item, "title") ?? id,
                    Description = String(item, "description"), Severity = AdapterOutput.ParseSeverity(String(item, "severity")),
                    FilePath = String(item, "file_path")?.Replace('\\', '/'), Line = line, Evidence = evidence.RootElement.Clone() });
            }
            return true;
        }
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException)
        { error = ex.Message; return false; }
    }

    private static bool TryString(JsonElement e, string key, out string value)
    { value = e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var item) && item.ValueKind == JsonValueKind.String ? item.GetString() ?? "" : ""; return value.Length > 0; }
    private static string? String(JsonElement e, string key) => TryString(e, key, out var value) ? value : null;
    private static string Limit(string value) => value.Length <= 1000 ? value : value[..1000];
}

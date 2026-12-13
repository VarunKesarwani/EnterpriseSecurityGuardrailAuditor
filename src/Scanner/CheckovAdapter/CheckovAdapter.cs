using System.Text.Json;
using System.Text.RegularExpressions;
using SecurityAuditor.Domain;
using SecurityAuditor.Scanner.Common;

namespace SecurityAuditor.Scanner.Checkov;

public sealed class CheckovAdapter : IScannerAdapter
{
    private static readonly Regex VersionPattern = new(@"\b\d+\.\d+\.\d+(?:[-+][\w.-]+)?\b", RegexOptions.Compiled);
    private readonly IContainerToolRunner _containerRunner;
    public CheckovAdapter(IContainerToolRunner? containerRunner = null) => _containerRunner = containerRunner ?? new DockerContainerToolRunner();
    public RuleEngine Engine => RuleEngine.Checkov;

    public async Task<ScannerAdapterResult> RunAsync(ScannerAdapterRequest request, CancellationToken cancellationToken = default)
    {
        var configuration = request.Configuration.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        configuration["output"] = "json"; configuration["input"] = Path.GetFullPath(request.InputPath);
        AdapterOutput.RecordContainerConfiguration(configuration, request);
        if (configuration.Keys.Any(key => key is not ("framework" or "output" or "input" or "containerImage" or "containerRuntime" or "containerCpuCount" or "containerMemoryBytes" or "containerProcessCount" or "containerTmpfsBytes" or "containerTmpfsFlags" or "containerTimeoutSeconds" or "containerNetwork" or "containerRootFilesystem" or "containerInputMount" or "containerCapabilities" or "containerUser" or "containerNoNewPrivileges")))
            return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "UnsupportedConfiguration", "Checkov accepts only the framework configuration option in this adapter version.");
        if (string.IsNullOrWhiteSpace(request.ExpectedVersion))
            return AdapterOutput.Failure(Engine, "unknown", configuration, "PinnedVersionRequired", "An exact expected Checkov version is required.");
        if (string.IsNullOrWhiteSpace(request.ContainerImage))
            return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "PinnedImageRequired", "A digest-pinned Checkov container image is required.");
        if (!AdapterOutput.HasValidTimeout(request)) return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "InvalidTimeout", "The adapter timeout must be positive.");
        if (!Directory.Exists(request.InputPath) && !File.Exists(request.InputPath))
            return AdapterOutput.Failure(Engine, request.ExpectedVersion, configuration, "InputNotFound", "Checkov input path does not exist.");
        try
        {
            await using var stagedInput = await StagedContainerInput.CreateAsync(request.InputPath, cancellationToken);
            var versionRun = await _containerRunner.RunAsync(new ContainerToolRequest
            {
                Image = request.ContainerImage, Command = "/usr/local/bin/checkov", Arguments = ["--version"],
                Mounts = [stagedInput.ReadOnlyMount()], Timeout = TimeSpan.FromSeconds(20),
                Limits = request.ContainerLimits
            }, cancellationToken);
            if (versionRun.CleanupFailed) return AdapterOutput.Failure(Engine, "unknown", configuration, "ContainerCleanupFailed", "The Checkov version-check container could not be removed.");
            if (versionRun.TimedOut || versionRun.ExitCode != 0 || versionRun.OutputTruncated)
                return AdapterOutput.Failure(Engine, "unknown", configuration, "VersionCheckFailed", "Could not read Checkov version.", versionRun.TimedOut ? AdapterExitState.TimedOut : AdapterExitState.Failed);
            var version = VersionPattern.Match(versionRun.StandardOutput + " " + versionRun.StandardError).Value;
            if (version.Length == 0 || !string.Equals(version, request.ExpectedVersion, StringComparison.Ordinal))
                return AdapterOutput.Failure(Engine, version.Length == 0 ? "unknown" : version, configuration, "VersionMismatch", $"Expected Checkov {request.ExpectedVersion}, found '{version}'.");

            var args = new List<string>();
            args.Add("--directory"); args.Add("/scan");
            args.Add("--output"); args.Add("json"); args.Add("--quiet");
            if (request.Configuration.TryGetValue("framework", out var framework)) { args.Add("--framework"); args.Add(framework); }
            var run = await _containerRunner.RunAsync(new ContainerToolRequest
            {
                Image = request.ContainerImage, Command = "/usr/local/bin/checkov", Arguments = args,
                Mounts = [stagedInput.ReadOnlyMount()], Timeout = request.Timeout,
                Limits = request.ContainerLimits
            }, cancellationToken);
            if (run.CleanupFailed) return AdapterOutput.Failure(Engine, version, configuration, "ContainerCleanupFailed", "The Checkov scan container could not be removed.");
            if (run.TimedOut) return AdapterOutput.Failure(Engine, version, configuration, "ToolTimedOut", "Checkov exceeded the configured time limit.", AdapterExitState.TimedOut);
            if (run.OutputTruncated) return AdapterOutput.Failure(Engine, version, configuration, "OutputTooLarge", "Checkov output exceeded the adapter limit.");
            if (run.ExitCode is not (0 or 1)) return AdapterOutput.Failure(Engine, version, configuration, "ToolFailed", $"Checkov exited with code {run.ExitCode}: {Limit(run.StandardError)}");
            if (!TryParse(run.StandardOutput, request, out var findings, out var error))
                return AdapterOutput.Failure(Engine, version, configuration, "MalformedOutput", error!);
            if (run.ExitCode == 1 && findings.Count == 0)
                return AdapterOutput.Failure(Engine, version, configuration, "ToolFailed", "Checkov exited with the findings status but returned no failed checks.");
            IReadOnlyList<ScanDiagnostic> diagnostics = [];
            return new() { Engine = Engine, EngineVersion = version, Configuration = configuration,
                ExitState = findings.Count == 0 ? AdapterExitState.Clean : AdapterExitState.Findings,
                Findings = findings, Diagnostics = diagnostics };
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
            var root = document.RootElement;
            var resultGroups = root.ValueKind == JsonValueKind.Array ? root.EnumerateArray().ToArray() : [root];
            foreach (var group in resultGroups)
            {
                if (!group.TryGetProperty("results", out var results) || results.ValueKind != JsonValueKind.Object) throw new FormatException("Checkov output is missing a results object.");
                if (!results.TryGetProperty("failed_checks", out var checks) || checks.ValueKind != JsonValueKind.Array) throw new FormatException("Checkov output is missing results.failed_checks.");
                foreach (var check in checks.EnumerateArray())
                {
                    if (check.ValueKind != JsonValueKind.Object || !TryString(check, "check_id", out var id)) throw new FormatException("A Checkov finding has no check_id.");
                    if (!AdapterOutput.ValidateOwnership(request, RuleEngine.Checkov, id, out error)) return false;
                    var checkResult = check.TryGetProperty("check_result", out var cr) && cr.ValueKind == JsonValueKind.Object ? cr : default;
                    var resource = FirstString(check, "resource", "resource_address");
                    var file = NormalizePath(FirstString(check, "file_path", "file"));
                    var line = ReadLine(check, "file_line_range");
                    using var evidenceDocument = JsonDocument.Parse(check.GetRawText());
                    parsed.Add(new() { Engine = RuleEngine.Checkov, EngineRuleId = id, ResourceId = resource,
                        Title = FirstString(check, "check_name", "name"), Description = FirstString(check, "description", "check_name"),
                        Severity = AdapterOutput.ParseSeverity(FirstString(check, "severity")), FilePath = file, Line = line,
                        Evidence = evidenceDocument.RootElement.Clone() });
                }
            }
            return true;
        }
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException)
        { error = ex.Message; return false; }
    }

    private static string? NormalizePath(string? path) => string.IsNullOrWhiteSpace(path) ? null : path.Replace('\\', '/');
    private static int? ReadLine(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value)) return null;
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number)) return number;
        if (value.ValueKind == JsonValueKind.Array && value.GetArrayLength() > 0 && value[0].TryGetInt32(out number)) return number;
        return null;
    }
    private static bool TryString(JsonElement element, string name, out string value)
    { value = element.TryGetProperty(name, out var item) && item.ValueKind == JsonValueKind.String ? item.GetString() ?? "" : ""; return value.Length > 0; }
    private static string? FirstString(JsonElement e, params string[] names) { foreach (var name in names) if (TryString(e, name, out var value)) return value; return null; }
    private static string Limit(string text) => text.Length <= 1000 ? text : text[..1000];
}

using System.Text.Json;
using SecurityAuditor.Domain;
using SecurityAuditor.PolicyEngine;
using SecurityAuditor.Scanner.Checkov;
using SecurityAuditor.Scanner.Common;
using SecurityAuditor.Scanner.Opa;
using SecurityAuditor.Scanner.Platform;
using SecurityAuditor.Scanner.Trivy;
using Xunit;

namespace SecurityAuditor.Scanner.Tests;

public sealed class ScannerAdapterFixtureTests
{
    private const string PinnedImage = "registry.example/security/scanner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static readonly string FixtureRoot = Path.Combine(AppContext.BaseDirectory, "fixtures", "phase5");

    [Theory]
    [InlineData("checkov", "clean")]
    [InlineData("checkov", "findings")]
    [InlineData("checkov", "malformed")]
    [InlineData("checkov", "timeout")]
    [InlineData("checkov", "tool-failure")]
    [InlineData("trivy", "clean")]
    [InlineData("trivy", "findings")]
    [InlineData("trivy", "malformed")]
    [InlineData("trivy", "timeout")]
    [InlineData("trivy", "tool-failure")]
    [InlineData("opa", "clean")]
    [InlineData("opa", "findings")]
    [InlineData("opa", "malformed")]
    [InlineData("opa", "timeout")]
    [InlineData("opa", "tool-failure")]
    public async Task Adapter_scenario_matches_fixture_manifest(string adapterName, string scenarioName)
    {
        var adapterDirectory = Path.Combine(FixtureRoot, adapterName);
        using var manifest = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(adapterDirectory, "scenarios.json")));
        var scenario = manifest.RootElement.EnumerateArray().Single(item => item.GetProperty("name").GetString() == scenarioName);
        var expectedState = Enum.Parse<AdapterExitState>(scenario.GetProperty("expectedExitState").GetString()!, ignoreCase: false);
        var versionText = adapterName switch
        {
            "checkov" => "Checkov 3.2.0",
            "trivy" => "Version: 3.2.0",
            _ => "Version: 3.2.0"
        };
        var output = scenario.TryGetProperty("stdoutFile", out var stdoutFile)
            ? await File.ReadAllTextAsync(Path.Combine(adapterDirectory, stdoutFile.GetString()!))
            : "";
        var exitCode = scenario.TryGetProperty("exitCode", out var exitElement) ? exitElement.GetInt32() : -1;
        var timedOut = scenario.TryGetProperty("timedOut", out var timeoutElement) && timeoutElement.GetBoolean();
        var stderr = scenario.TryGetProperty("stderr", out var stderrElement) ? stderrElement.GetString()! : "";
        var fakeRunner = new FakeContainerRunner(
            new(0, versionText, "", false, false, false),
            new(exitCode, output, stderr, timedOut, false, false));
        IScannerAdapter adapter = adapterName switch
        {
            "checkov" => new CheckovAdapter(fakeRunner),
            "trivy" => new TrivyAdapter(fakeRunner),
            "opa" => new OpaAdapter(fakeRunner),
            _ => throw new InvalidOperationException(adapterName)
        };

        var owners = adapterName switch
        {
            "checkov" => new Dictionary<string, RuleEngine> { ["CKV_AWS_1"] = RuleEngine.Checkov },
            "trivy" => new Dictionary<string, RuleEngine> { ["AVD-AWS-0001"] = RuleEngine.Trivy },
            _ => new Dictionary<string, RuleEngine> { ["ORG-001"] = RuleEngine.Opa }
        };
        var configuration = adapterName == "opa"
            ? new Dictionary<string, string> { ["bundle"] = Path.Combine(adapterDirectory, "bundle") }
            : new Dictionary<string, string>();
        var request = new ScannerAdapterRequest
        {
            InputPath = Path.Combine(FixtureRoot, "input"),
            Resources = [],
            ExpectedVersion = "3.2.0",
            ContainerImage = PinnedImage,
            Configuration = configuration,
            RuleOwners = owners
        };

        var result = await adapter.RunAsync(request);

        Assert.Equal(expectedState, result.ExitState);
        Assert.Equal(adapter.Engine, result.Engine);
        Assert.Equal("3.2.0", result.EngineVersion);
        Assert.Equal(PinnedImage, result.Configuration["containerImage"]);
        Assert.Equal("none", result.Configuration["containerNetwork"]);
        Assert.Equal("read-only", result.Configuration["containerRootFilesystem"]);
        Assert.Equal("1.5", result.Configuration["containerCpuCount"]);
        Assert.Equal(2, fakeRunner.Requests.Count);
        Assert.All(fakeRunner.Requests, invocation => Assert.Equal(PinnedImage, invocation.Image));
        Assert.All(fakeRunner.MountSourcesExistedAtRun, existed => Assert.True(existed));
        if (expectedState == AdapterExitState.Findings)
        {
            var expectedRule = adapterName switch { "checkov" => "CKV_AWS_1", "trivy" => "AVD-AWS-0001", _ => "ORG-001" };
            Assert.Contains(result.Findings, finding => finding.EngineRuleId == expectedRule && finding.Severity == Severity.High);
        }
        if (scenarioName == "malformed") Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == "MalformedOutput");
    }

    [Fact]
    public async Task Platform_adapter_emits_matches_and_marks_indeterminate_results()
    {
        var baselinePath = Path.Combine(AppContext.BaseDirectory, "rules", "aws", "baseline.v1.0.4.json");
        var baseline = new RulePackRepository().LoadFile(baselinePath);
        var owners = baseline.Baseline.Rules.Where(rule => rule.Status == RuleStatus.Active)
            .ToDictionary(rule => rule.RuleId, rule => rule.Metadata.Owner, StringComparer.Ordinal);
        var adapter = new PlatformRuleAdapter(baseline);
        var complete = await adapter.RunAsync(PlatformRequest(baseline.BaselineVersion, owners,
            "{\"blockPublicAcls\":false,\"blockPublicPolicy\":false,\"ignorePublicAcls\":false,\"restrictPublicBuckets\":false}"));
        var incomplete = await adapter.RunAsync(PlatformRequest(baseline.BaselineVersion, owners, "{}"));

        Assert.Equal(AdapterExitState.Findings, complete.ExitState);
        Assert.Contains(complete.Findings, finding => finding.EngineRuleId == "AWS-S3-001" && finding.Engine == RuleEngine.Platform);
        Assert.Equal(AdapterExitState.Incomplete, incomplete.ExitState);
        Assert.Contains(incomplete.Diagnostics, diagnostic => diagnostic.Code == "RuleIndeterminate");
    }

    private static ScannerAdapterRequest PlatformRequest(string version, IReadOnlyDictionary<string, RuleEngine> owners, string attributes)
    {
        using var document = JsonDocument.Parse(attributes);
        return new()
        {
            InputPath = Path.Combine(FixtureRoot, "input"),
            Resources = [new InfrastructureResource
            {
                ResourceId = "aws_s3_bucket_public_access_block.example",
                Provider = CloudProvider.Aws,
                ResourceType = "aws_s3_bucket_public_access_block",
                SourceFormat = IaCFormat.Terraform,
                Location = new SourceLocation { FilePath = "main.tf", StartLine = 1, ResourceAddress = "aws_s3_bucket_public_access_block.example" },
                Attributes = document.RootElement.Clone()
            }],
            ExpectedVersion = version,
            RuleOwners = owners
        };
    }

    private sealed class FakeContainerRunner : IContainerToolRunner
    {
        private readonly Queue<ContainerToolResult> _results;
        public FakeContainerRunner(params ContainerToolResult[] results) => _results = new(results);
        public List<ContainerToolRequest> Requests { get; } = [];
        public List<bool> MountSourcesExistedAtRun { get; } = [];

        public Task<ContainerToolResult> RunAsync(ContainerToolRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Requests.Add(request);
            MountSourcesExistedAtRun.Add(request.Mounts.All(mount => File.Exists(mount.HostPath) || Directory.Exists(mount.HostPath)));
            return Task.FromResult(_results.Dequeue());
        }
    }
}

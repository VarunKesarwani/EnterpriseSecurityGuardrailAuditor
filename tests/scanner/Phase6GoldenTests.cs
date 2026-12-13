using System.Text.Json;
using SecurityAuditor.Compliance;
using SecurityAuditor.Domain;
using SecurityAuditor.PolicyEngine;
using SecurityAuditor.Scanner.Common;
using Xunit;

namespace SecurityAuditor.Scanner.Tests;

public sealed class Phase6GoldenTests
{
    private static readonly string FixtureRoot = Path.Combine(AppContext.BaseDirectory, "fixtures", "phase6");

    [Fact]
    public void Canonicalization_merges_reviewed_cross_engine_aliases_and_preserves_observations()
    {
        var scanId = Guid.Parse("4d439d79-5090-4ba7-89a6-f09e2e76e7dd");
        var checkov = Adapter(RuleEngine.Checkov, "CKV_TEST_1", "bucket-a", "infra\\main.tf", 8,
            "{\"b\":2,\"a\":1}", Severity.High);
        var opa = Adapter(RuleEngine.Opa, "ORG-TEST-1", " bucket-a ", "infra/main.tf", 8,
            "{\"a\":1,\"b\":2}", Severity.Critical);

        var result = FindingNormalizer.Normalize(scanId, [checkov, opa], (_, ruleId) => ruleId switch
        {
            "CKV_TEST_1" or "ORG-TEST-1" => "AWS-TEST-001",
            _ => ruleId
        });

        var finding = Assert.Single(result.Findings);
        Assert.Empty(result.Diagnostics);
        Assert.Equal("AWS-TEST-001", finding.RuleId);
        Assert.Equal(Severity.Critical, finding.Severity);
        Assert.Equal("infra/main.tf", finding.Location.FilePath);
        Assert.Equal(2, finding.Observations.Count);
        Assert.Equal(2, finding.Observations.Select(observation => observation.Engine).Distinct().Count());

        var reordered = FindingNormalizer.Normalize(scanId, [opa, checkov], (_, ruleId) => ruleId switch
        {
            "CKV_TEST_1" or "ORG-TEST-1" => "AWS-TEST-001",
            _ => ruleId
        });
        Assert.Equal(finding.DeduplicationKey, Assert.Single(reordered.Findings).DeduplicationKey);
        Assert.Equal(finding.FindingId, Assert.Single(reordered.Findings).FindingId);
    }

    [Fact]
    public void Canonicalization_keeps_distinct_evidence_and_reports_malformed_observations()
    {
        var valid = Adapter(RuleEngine.Trivy, "RULE-1", "bucket-a", "main.tf", 4, "{\"value\":1}", Severity.Medium);
        var differentEvidence = Adapter(RuleEngine.Trivy, "RULE-1", "bucket-a", "main.tf", 4, "{\"value\":2}", Severity.Medium);
        var malformed = new AdapterFinding
        {
            Engine = RuleEngine.Trivy,
            EngineRuleId = "RULE-BAD",
            ResourceId = "bucket-a",
            Severity = null,
            Evidence = JsonDocument.Parse("{}").RootElement.Clone()
        };
        var nullEvidence = new AdapterFinding
        {
            Engine = RuleEngine.Trivy,
            EngineRuleId = "RULE-NULL-EVIDENCE",
            ResourceId = "bucket-a",
            Severity = Severity.Low,
            Evidence = null
        };
        var noIdentity = Adapter(RuleEngine.Trivy, "RULE-NO-RESOURCE", null, null, null, "{}", Severity.Low);
        var result = FindingNormalizer.Normalize(Guid.NewGuid(),
            [Result(RuleEngine.Trivy, [valid.Findings[0], differentEvidence.Findings[0], malformed, nullEvidence, noIdentity.Findings[0]])]);

        Assert.Equal(2, result.Findings.Count);
        Assert.Equal(3, result.Diagnostics.Count(diagnostic => diagnostic.Severity == ScanDiagnosticSeverity.Warning));
        Assert.Equal(2, result.Findings.Select(finding => finding.DeduplicationKey).Distinct().Count());
    }

    [Fact]
    public void Compliance_golden_states_are_pass_fail_and_indeterminate()
    {
        var catalog = SingleRuleCatalog();
        var rule = catalog.MappingCatalog.Mappings[0];
        var location = Location("main.tf", 4);

        var pass = ComplianceEvaluator.Evaluate(Guid.NewGuid(), catalog,
            [Check(rule.RuleId, rule.RuleVersion, location, EvaluationOutcome.NoMatch)]);
        var fail = ComplianceEvaluator.Evaluate(Guid.NewGuid(), catalog,
            [Check(rule.RuleId, rule.RuleVersion, location, EvaluationOutcome.Match)]);
        var notEvaluated = ComplianceEvaluator.Evaluate(Guid.NewGuid(), catalog,
            [new(rule.RuleId, rule.RuleVersion, ComplianceRuleCheckDisposition.NotEvaluated, [])]);
        var pendingCatalog = catalog with
        {
            MappingCatalog = catalog.MappingCatalog with
            {
                Mappings = [rule with { ReviewStatus = ComplianceMappingReviewStatus.PendingReview, ReviewedBy = null, ReviewedAt = null }]
            }
        };
        var pendingMapping = ComplianceEvaluator.Evaluate(Guid.NewGuid(), pendingCatalog,
            [Check(rule.RuleId, rule.RuleVersion, location, EvaluationOutcome.NoMatch)]);

        Assert.Equal(ComplianceControlStatus.Pass, Assert.Single(pass.Controls).Status);
        Assert.Equal(ComplianceControlStatus.Fail, Assert.Single(fail.Controls).Status);
        Assert.Equal(ComplianceControlStatus.Indeterminate, Assert.Single(notEvaluated.Controls).Status);
        Assert.Equal(ComplianceControlStatus.Indeterminate, Assert.Single(pendingMapping.Controls).Status);
    }

    [Theory]
    [InlineData(FindingStatus.Suppressed)]
    [InlineData(FindingStatus.AcceptedRisk)]
    [InlineData(FindingStatus.Resolved)]
    [InlineData(FindingStatus.FalsePositive)]
    public void Compliance_keeps_workflow_dispositions_as_failure_evidence(FindingStatus status)
    {
        var catalog = SingleRuleCatalog();
        var mapping = catalog.MappingCatalog.Mappings[0];
        var location = Location("main.tf", 4);
        var scanId = Guid.NewGuid();
        var normalized = FindingNormalizer.Normalize(scanId,
            [Adapter(RuleEngine.Platform, mapping.RuleId, "bucket-a", "main.tf", 4, "{\"public\":true}", Severity.High, mapping.RuleVersion)]);
        var disposition = Assert.Single(normalized.Findings) with { Status = status };
        var completeChecks = new[] { Check(mapping.RuleId, mapping.RuleVersion, location, EvaluationOutcome.NoMatch) };

        var merged = ComplianceFindingAdapter.Merge(completeChecks, [disposition]);
        var assessment = ComplianceEvaluator.Evaluate(scanId, catalog, merged);

        Assert.Equal(ComplianceControlStatus.Fail, Assert.Single(assessment.Controls).Status);
    }

    [Fact]
    public void Pipeline_produces_findings_compliance_and_versioned_risk_snapshot_together()
    {
        var catalog = SingleRuleCatalog();
        var mapping = catalog.MappingCatalog.Mappings[0];
        var scanId = Guid.NewGuid();
        var location = Location("main.tf", 4);
        var result = ScanAssessmentPipeline.EvaluateCompletedScan(scanId,
            [Adapter(RuleEngine.Platform, mapping.RuleId, "bucket-a", "main.tf", 4, "{\"public\":true}", Severity.High, mapping.RuleVersion)],
            [Check(mapping.RuleId, mapping.RuleVersion, location, EvaluationOutcome.NoMatch)],
            catalog, assessedResourceCount: 2,
            riskModel: null);

        Assert.Equal(scanId, result.ScanExecutionId);
        Assert.Equal(ComplianceControlStatus.Fail, Assert.Single(result.Compliance.Controls).Status);
        Assert.Equal(35m, result.RiskScore.Score);
        Assert.Equal("risk-v1", result.RiskScore.ModelVersion);
        Assert.Single(result.RiskScore.FindingInputs);
        Assert.Single(result.RuleChecks);
        var replayedCompliance = ComplianceEvaluator.Evaluate(scanId, catalog, result.RuleChecks);
        Assert.Equal(JsonSerializer.Serialize(result.Compliance.Controls),
            JsonSerializer.Serialize(replayedCompliance.Controls));
    }

    [Fact]
    public void Pipeline_rejects_incomplete_adapter_runs()
    {
        var result = Result(RuleEngine.Platform, [], AdapterExitState.Incomplete);
        Assert.Throws<InvalidOperationException>(() => ScanAssessmentPipeline.EvaluateCompletedScan(
            Guid.NewGuid(), [result], [], SingleRuleCatalog(), assessedResourceCount: 0));
    }

    [Fact]
    public void Pipeline_rejects_successful_adapter_results_with_discarded_malformed_findings()
    {
        var malformed = new AdapterFinding
        {
            Engine = RuleEngine.Platform,
            EngineRuleId = "AWS-S3-001",
            ResourceId = "bucket-a",
            Severity = null,
            Evidence = JsonDocument.Parse("{}").RootElement.Clone()
        };
        var adapter = Result(RuleEngine.Platform, [malformed]);

        var exception = Assert.Throws<InvalidOperationException>(() => ScanAssessmentPipeline.EvaluateCompletedScan(
            Guid.NewGuid(), [adapter], [], SingleRuleCatalog(), assessedResourceCount: 1));

        Assert.Contains("MalformedFinding", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Risk_golden_examples_match_v1_weights_exclusions_cap_and_snapshot_versioning()
    {
        var scanId = Guid.NewGuid();
        var examples = LoadRiskGoldenExamples();
        foreach (var example in examples)
        {
            var findings = example.Findings.Select((finding, index) => Finding(scanId,
                $"sha256:golden-{example.Name}-{index}", finding.Severity, finding.Status)).ToArray();
            var score = RiskScoreCalculator.Calculate(scanId, findings, example.AssessedResources,
                calculatedAt: DateTimeOffset.Parse("2026-01-01T00:00:00Z"));
            Assert.Equal(example.ExpectedScore, score.Score);
            Assert.Equal(example.ExpectedPoints, score.RawRiskPoints);
            Assert.Equal(example.ExpectedMaximumPoints, score.MaximumRiskPoints);
            foreach (var excludedStatus in new[] { FindingStatus.AcceptedRisk, FindingStatus.Suppressed,
                         FindingStatus.Resolved, FindingStatus.FalsePositive })
                Assert.Equal(example.Findings.Count(item => item.Status == excludedStatus),
                    score.ExcludedFindingCounts[excludedStatus]);
            Assert.All(score.FindingInputs.Where(input => input.Status != FindingStatus.Open),
                input => Assert.False(input.IncludedInScore));
            foreach (var severity in Enum.GetValues<Severity>())
                Assert.Equal(example.Findings.Count(item => item.Status == FindingStatus.Open && item.Severity == severity),
                    score.SeverityCounts[severity]);
        }

        var oneHigh = new[] { Finding(scanId, "sha256:model-version", Severity.High, FindingStatus.Open) };
        var versionTwo = new RiskScoringModel("risk-v2", new Dictionary<Severity, int>
        {
            [Severity.Critical] = 10, [Severity.High] = 9, [Severity.Medium] = 4,
            [Severity.Low] = 1, [Severity.Informational] = 0
        });
        var snapshotOne = RiskScoreCalculator.Calculate(scanId, oneHigh, 1);
        var storedSnapshot = JsonSerializer.Deserialize<RiskScore>(JsonSerializer.Serialize(snapshotOne))!;
        var snapshotTwo = RiskScoreCalculator.Recalculate(storedSnapshot, versionTwo);
        Assert.Equal(70m, snapshotOne.Score);
        Assert.Equal(90m, snapshotTwo.Score);
        Assert.NotEqual(snapshotOne.SnapshotId, snapshotTwo.SnapshotId);
        Assert.Equal(9, snapshotTwo.FindingInputs[0].AppliedWeight);
    }

    private static (string Name, int AssessedResources, (Severity Severity, FindingStatus Status)[] Findings,
        decimal ExpectedScore, decimal ExpectedPoints, decimal ExpectedMaximumPoints)[] LoadRiskGoldenExamples()
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(FixtureRoot, "risk-v1.golden.json")));
        return document.RootElement.GetProperty("examples").EnumerateArray().Select(example =>
        (
            example.GetProperty("name").GetString()!,
            example.GetProperty("assessedResources").GetInt32(),
            example.GetProperty("findings").EnumerateArray().Select(item =>
                (Enum.Parse<Severity>(item.GetProperty("severity").GetString()!),
                    Enum.Parse<FindingStatus>(item.GetProperty("status").GetString()!))).ToArray(),
            example.GetProperty("expectedScore").GetDecimal(),
            example.GetProperty("expectedPoints").GetDecimal(),
            example.GetProperty("expectedMaximumPoints").GetDecimal()
        )).ToArray();
    }

    private static LoadedComplianceCatalog SingleRuleCatalog()
    {
        var root = Path.Combine(AppContext.BaseDirectory, "compliance");
        var baseline = new RulePackRepository().LoadFile(Path.Combine(AppContext.BaseDirectory, "rules", "aws", "baseline.v1.0.4.json"));
        var loaded = new ComplianceCatalogRepository().Load(
            Path.Combine(root, "catalog.v1.json"),
            Path.Combine(root, "cis", "aws-foundations-5.0.0.json"),
            Path.Combine(root, "mappings", "aws-cis-foundations-5.0.0.v1.0.4.json"), baseline);
        var originalMapping = loaded.MappingCatalog.Mappings.Single(mapping => mapping.RuleId == "AWS-S3-001");
        var originalRule = loaded.RulePack.Baseline.Rules.Single(rule => rule.RuleId == originalMapping.RuleId
            && rule.Version == originalMapping.RuleVersion);
        var supportsMapping = originalMapping with { MappingType = ComplianceMappingType.Supports };
        var ruleMapping = originalRule.ComplianceMappings.Single(mapping => mapping.ControlId == supportsMapping.ControlId);
        var rule = originalRule with { ComplianceMappings = [ruleMapping with { MappingType = ComplianceMappingType.Supports }] };
        return loaded with
        {
            ControlCatalog = loaded.ControlCatalog with
            {
                Controls = loaded.ControlCatalog.Controls.Where(control => control.ControlId == supportsMapping.ControlId).ToArray()
            },
            MappingCatalog = loaded.MappingCatalog with { Mappings = [supportsMapping] },
            RulePack = loaded.RulePack with
            {
                Baseline = loaded.RulePack.Baseline with { Rules = [rule], RuleIds = [rule.RuleId] }
            }
        };
    }

    private static ComplianceRuleCheck Check(string ruleId, string version, SourceLocation location, EvaluationOutcome outcome) =>
        new(ruleId, version, ComplianceRuleCheckDisposition.Evaluated,
            [new("bucket-a", location, outcome, ["$.public"], null)]);

    private static ScannerAdapterResult Adapter(RuleEngine engine, string ruleId, string? resourceId,
        string? filePath, int? line, string? evidence, Severity? severity, string? ruleVersion = null)
    {
        var findings = new List<AdapterFinding>();
        if (evidence is not null)
        {
            using var document = JsonDocument.Parse(evidence);
            findings.Add(new AdapterFinding
            {
                Engine = engine, EngineRuleId = ruleId, RuleVersion = ruleVersion,
                ResourceId = resourceId, Title = ruleId, Description = "Golden finding",
                Severity = severity, FilePath = filePath, Line = line, Evidence = document.RootElement.Clone()
            });
        }
        return Result(engine, findings);
    }

    private static ScannerAdapterResult Result(RuleEngine engine, IReadOnlyList<AdapterFinding> findings,
        AdapterExitState state = AdapterExitState.Findings) => new()
    {
        Engine = engine, EngineVersion = "1.0.0", Configuration = new Dictionary<string, string>(),
        ExitState = state, Findings = findings, Diagnostics = []
    };

    private static SecurityFinding Finding(Guid scanId, string key, Severity severity, FindingStatus status) => new()
    {
        FindingId = Guid.NewGuid(), ScanExecutionId = scanId, ResourceId = "bucket-a", RuleId = "AWS-TEST-001",
        RuleVersion = "1.0.0", Severity = severity, Title = "Golden", Description = "Golden",
        Evidence = JsonDocument.Parse("{}").RootElement.Clone(), Location = Location("main.tf", 1),
        ComplianceMappings = [], DeduplicationKey = key, Status = status
    };

    private static SourceLocation Location(string path, int line) => new() { FilePath = path, StartLine = line };
}

using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using SecurityAuditor.Domain;
using SecurityAuditor.PolicyEngine;
using SecurityAuditor.Scanner.CloudFormation;
using SecurityAuditor.Scanner.Common;
using SecurityAuditor.Scanner.Terraform;

public sealed record DemoScanRequest(string Format, string Source);
public sealed record DemoFinding(string Id, string RuleId, string RuleVersion, string Title, string Severity,
    string Description, string Rationale, string Remediation, string FilePath, int? Line, string ResourceId,
    string Evidence, string ReviewStatus);
public sealed record DemoScanResponse(Guid ScanId, string BaselineVersion, int ResourceCount, int FindingCount,
    int RiskScore, bool IsComplete, IReadOnlyList<DemoFinding> Findings, IReadOnlyList<ScanDiagnostic> Diagnostics);
public sealed record DemoReviewRequest(string Decision, string Reason, string Reviewer);
public sealed record DemoReview(string Decision, string Reason, string Reviewer, DateTimeOffset ReviewedAt);
public sealed record DemoAiRequest(DemoFinding Finding);
public sealed record DemoAiResponse(string Explanation, string SuggestedRemediation, string Model,
    IReadOnlyList<string>? Sources = null, IReadOnlyList<string>? UnavailableContext = null, string? PromptVersion = null);

public sealed class DemoWorkflow(IWebHostEnvironment environment)
{
    private readonly ConcurrentDictionary<string, DemoReview> _reviews = new(StringComparer.Ordinal);
    private readonly HttpClient _http = new();

    public async Task<DemoScanResponse> ScanAsync(DemoScanRequest request, CancellationToken ct)
    {
        if (request.Source is null || request.Source.Length is < 1 or > 100_000)
            throw new ArgumentException("Provide between 1 and 100,000 characters of IaC source.");
        var extension = request.Format.ToLowerInvariant() switch
        {
            "terraform" => ".tf",
            "cloudformation" => ".yaml",
            _ => throw new ArgumentException("Format must be terraform or cloudformation.")
        };
        var root = Path.Combine(Path.GetTempPath(), "security-auditor-demo", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            await File.WriteAllTextAsync(Path.Combine(root, "input" + extension), request.Source, ct);
            IIacScanner scanner = extension == ".tf" ? new TerraformScanner() : new CloudFormationScanner();
            var parsed = await scanner.ScanAsync(root, cancellationToken: ct);
            var baselineFile = FindRepositoryFile("rules", "aws", "baseline.v1.0.4.json");
            var pack = new RulePackRepository().LoadFile(baselineFile);
            var findings = new List<DemoFinding>();
            foreach (var resource in parsed.Resources)
            foreach (var rule in pack.Baseline.Rules.Where(r => r.Status == RuleStatus.Active))
            {
                var result = RuleEvaluator.Evaluate(rule, resource);
                if (result.Outcome != EvaluationOutcome.Match) continue;
                var id = Guid.NewGuid().ToString("N");
                findings.Add(new(id, rule.RuleId, rule.Version, rule.Metadata.Name, rule.Metadata.Severity.ToString(),
                    rule.Metadata.Description, rule.Metadata.Rationale, rule.Remediation.Guidance,
                    resource.Location.FilePath, resource.Location.StartLine, resource.ResourceId,
                    resource.Attributes.GetRawText(), "Pending"));
            }
            var risk = Math.Clamp(findings.Sum(f => f.Severity switch { "Critical" => 35, "High" => 20, "Medium" => 10, "Low" => 4, _ => 1 }), 0, 100);
            return new(Guid.NewGuid(), pack.BaselineVersion, parsed.Resources.Count, findings.Count, risk,
                parsed.IsComplete, findings, parsed.Diagnostics);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
        }
    }

    public DemoReview Review(string id, DemoReviewRequest request)
    {
        if (request.Decision is not ("Approved" or "Rejected")) throw new ArgumentException("Decision must be Approved or Rejected.");
        if (string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Length > 1000) throw new ArgumentException("A review reason of 1–1000 characters is required.");
        if (string.IsNullOrWhiteSpace(request.Reviewer) || request.Reviewer.Length > 120) throw new ArgumentException("Reviewer name is required.");
        var review = new DemoReview(request.Decision, request.Reason.Trim(), request.Reviewer.Trim(), DateTimeOffset.UtcNow);
        _reviews[id] = review;
        return review;
    }

    public async Task<DemoAiResponse> ExplainAsync(DemoFinding finding, CancellationToken ct)
    {
        var endpoint = Environment.GetEnvironmentVariable("AI_ASSISTANT_URL");
        var token = Environment.GetEnvironmentVariable("AI_ASSISTANT_TOKEN");
        if (string.IsNullOrWhiteSpace(endpoint) || string.IsNullOrWhiteSpace(token))
            throw new InvalidOperationException("AI is not configured. Set AI_ASSISTANT_URL and AI_ASSISTANT_TOKEN for the LangChain assistant service.");
        using var message = new HttpRequestMessage(HttpMethod.Post, endpoint.TrimEnd('/') + "/v1/explain");
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        message.Content = JsonContent.Create(new { finding });
        using var response = await _http.SendAsync(message, ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        if (!response.IsSuccessStatusCode) throw new HttpRequestException($"AI assistant returned {(int)response.StatusCode}: {body[..Math.Min(body.Length, 400)]}");
        using var doc = JsonDocument.Parse(body);
        var result = doc.RootElement;
        return new(result.GetProperty("explanation").GetString() ?? "",
            result.GetProperty("suggestedRemediation").GetString() ?? "",
            result.GetProperty("model").GetString() ?? "unknown",
            result.TryGetProperty("sources", out var sources) ? sources.Deserialize<string[]>() ?? [] : [],
            result.TryGetProperty("unavailableContext", out var missing) ? missing.Deserialize<string[]>() ?? [] : [],
            result.TryGetProperty("promptVersion", out var prompt) ? prompt.GetString() : null);
    }

    private string FindRepositoryFile(params string[] parts)
    {
        for (var directory = new DirectoryInfo(environment.ContentRootPath); directory is not null; directory = directory.Parent)
        {
            var path = Path.Combine([directory.FullName, .. parts]);
            if (File.Exists(path)) return path;
        }
        throw new FileNotFoundException("Could not locate the checked-in AWS baseline. Start the API from the repository or configure its content root.");
    }
}

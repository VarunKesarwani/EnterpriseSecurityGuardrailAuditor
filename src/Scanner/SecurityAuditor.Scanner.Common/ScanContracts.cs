using SecurityAuditor.Domain;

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

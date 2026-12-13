using System.Globalization;
using System.Text.RegularExpressions;

namespace SecurityAuditor.Scanner.Common;

public sealed record ContainerBindMount(string HostPath, string ContainerPath);

public sealed record ContainerToolRequest
{
    public required string Image { get; init; }
    public required string Command { get; init; }
    public required IReadOnlyList<string> Arguments { get; init; }
    public required IReadOnlyList<ContainerBindMount> Mounts { get; init; }
    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(5);
    public ContainerResourceLimits Limits { get; init; } = new();
}

public sealed record ContainerToolResult(int ExitCode, string StandardOutput, string StandardError, bool TimedOut,
    bool OutputTruncated, bool CleanupFailed);

public interface IContainerToolRunner
{
    Task<ContainerToolResult> RunAsync(ContainerToolRequest request, CancellationToken cancellationToken = default);
}

public sealed class DockerContainerToolRunner : IContainerToolRunner
{
    public Task<ContainerToolResult> RunAsync(ContainerToolRequest request, CancellationToken cancellationToken = default)
        => ContainerToolRunner.RunAsync(request, cancellationToken);
}

/// <summary>Runs a tool in a new, digest-pinned Docker container with no network or writable host mounts.</summary>
public static class ContainerToolRunner
{
    private const string RuntimeExecutable = "docker";
    private static readonly Regex PinnedImage = new(@"^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}$", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private const long MaximumMemoryBytes = 8_589_934_592;
    private const long MaximumTmpfsBytes = 1_073_741_824;
    private const int MaximumProcessCount = 1024;
    private const decimal MaximumCpuCount = 8m;
    private static readonly TimeSpan MaximumTimeout = TimeSpan.FromMinutes(30);
    private static readonly Regex ContainerExecutable = new(@"^(?:[A-Za-z0-9_.-]+|/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+)$", RegexOptions.Compiled);
    private static readonly HashSet<string> AllowedMountTargets = new(StringComparer.Ordinal) { "/scan", "/bundle", "/input" };

    public static async Task<ContainerToolResult> RunAsync(ContainerToolRequest request, CancellationToken cancellationToken = default)
    {
        Validate(request);
        var name = "security-auditor-" + Guid.NewGuid().ToString("N");
        var arguments = new List<string>
        {
            "run", "--pull=never", "--name", name,
            "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--pids-limit", request.Limits.ProcessCount.ToString(CultureInfo.InvariantCulture),
            "--memory", request.Limits.MemoryBytes.ToString(CultureInfo.InvariantCulture) + "b",
            "--memory-swap", request.Limits.MemoryBytes.ToString(CultureInfo.InvariantCulture) + "b",
            "--cpus", request.Limits.CpuCount.ToString(CultureInfo.InvariantCulture),
            "--user", "65532:65532", "--env", "HOME=/tmp", "--env", "XDG_CACHE_HOME=/tmp/.cache",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=" + request.Limits.TemporaryFilesystemBytes.ToString(CultureInfo.InvariantCulture) + ",mode=1777",
            "--workdir", "/", "--entrypoint", request.Command
        };
        foreach (var mount in request.Mounts)
            arguments.AddRange(["--mount", $"type=bind,source={Path.GetFullPath(mount.HostPath)},target={mount.ContainerPath},readonly"]);
        arguments.Add(request.Image);
        arguments.AddRange(request.Arguments);

        ExternalToolResult execution;
        try
        {
            execution = await ExternalToolRunner.RunAsync(RuntimeExecutable, arguments, request.Timeout, cancellationToken);
        }
        catch
        {
            await RemoveContainerAsync(name);
            throw;
        }

        var cleanup = await RemoveContainerAsync(name);
        return new(execution.ExitCode, execution.StandardOutput, execution.StandardError, execution.TimedOut,
            execution.OutputTruncated, cleanup);
    }

    private static void Validate(ContainerToolRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.Image) || !PinnedImage.IsMatch(request.Image)) throw new ArgumentException("Container image must be pinned by a sha256 digest.", nameof(request));
        if (string.IsNullOrWhiteSpace(request.Command) || !ContainerExecutable.IsMatch(request.Command)
            || request.Command.Split('/').Any(segment => segment is ".." or "."))
            throw new ArgumentException("Container command must be an executable name or normalized absolute path inside the container.", nameof(request));
        if (request.Timeout <= TimeSpan.Zero || request.Timeout > MaximumTimeout) throw new ArgumentOutOfRangeException(nameof(request.Timeout), $"Container timeout must be positive and no more than {MaximumTimeout}.");
        var limits = request.Limits ?? throw new ArgumentException("Container resource limits are required.", nameof(request));
        if (limits.CpuCount <= 0 || limits.CpuCount > MaximumCpuCount || limits.MemoryBytes <= 0 || limits.MemoryBytes > MaximumMemoryBytes
            || limits.ProcessCount <= 0 || limits.ProcessCount > MaximumProcessCount
            || limits.TemporaryFilesystemBytes <= 0 || limits.TemporaryFilesystemBytes > MaximumTmpfsBytes || limits.TemporaryFilesystemBytes > limits.MemoryBytes)
            throw new ArgumentException("Container CPU, memory, process, and temporary filesystem limits are invalid.", nameof(request));
        if (request.Arguments is null || request.Mounts is null) throw new ArgumentException("Container arguments and mounts are required.", nameof(request));
        var targets = new HashSet<string>(StringComparer.Ordinal);
        foreach (var mount in request.Mounts)
        {
            if (mount is null) throw new ArgumentException("Container mount entries cannot be null.", nameof(request));
            if (!File.Exists(mount.HostPath) && !Directory.Exists(mount.HostPath))
                throw new DirectoryNotFoundException($"Container mount source does not exist: {mount.HostPath}");
            if (mount.HostPath.Contains(',')) throw new ArgumentException("Container mount paths cannot contain commas.", nameof(request));
            if (!AllowedMountTargets.Contains(mount.ContainerPath) || !targets.Add(mount.ContainerPath)
                || !mount.ContainerPath.StartsWith("/", StringComparison.Ordinal)
                || mount.ContainerPath.Split('/').Any(segment => segment is ".." or "."))
                throw new ArgumentException("Container mount targets must use unique, approved scanner paths.", nameof(request));
        }
    }

    private static async Task<bool> RemoveContainerAsync(string name)
    {
        try
        {
            var result = await ExternalToolRunner.RunAsync(RuntimeExecutable, ["rm", "--force", name], TimeSpan.FromSeconds(15), CancellationToken.None);
            if (result.ExitCode == 0) return false;
            var inspect = await ExternalToolRunner.RunAsync(RuntimeExecutable, ["inspect", name], TimeSpan.FromSeconds(10), CancellationToken.None);
            if (inspect.ExitCode == 0) return true;
            return !inspect.StandardError.Contains("No such object", StringComparison.OrdinalIgnoreCase)
                && !inspect.StandardError.Contains("No such container", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException or OperationCanceledException)
        { return true; }
    }
}

public sealed class StagedContainerInput : IAsyncDisposable
{
    private readonly string _cleanupPath;
    private StagedContainerInput(string path, string cleanupPath) { HostPath = path; _cleanupPath = cleanupPath; }
    public string HostPath { get; }
    public ContainerBindMount ReadOnlyMount(string target = "/scan") => new(HostPath, target);

    public static async Task<StagedContainerInput> CreateAsync(string inputPath, CancellationToken cancellationToken = default)
    {
        var (files, diagnostics) = await InputCollector.CollectAsync(inputPath, new ScanOptions(), cancellationToken);
        if (diagnostics.Count > 0) throw new ContainerInputException(diagnostics);
        if (files.Count == 0) throw new ContainerInputException([new(ScanDiagnosticSeverity.Error, "NoIaCFiles", "No supported IaC files were found for container scanning.", inputPath)]);
        var (root, cleanupPath) = ContainerTempWorkspace.Create("security-auditor-input-");
        try
        {
            foreach (var file in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var destination = Path.GetFullPath(Path.Combine(root, file.RelativePath.Replace('/', Path.DirectorySeparatorChar)));
                var prefix = Path.GetFullPath(root) + Path.DirectorySeparatorChar;
                if (!destination.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("An input path escaped the staging directory.");
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                await File.WriteAllTextAsync(destination, file.Content, cancellationToken);
            }
            return new(root, cleanupPath);
        }
        catch
        {
            ContainerTempWorkspace.Delete(cleanupPath);
            throw;
        }
    }

    public ValueTask DisposeAsync()
    {
        ContainerTempWorkspace.Delete(_cleanupPath);
        return ValueTask.CompletedTask;
    }
}

/// <summary>Copies a caller-approved policy bundle into a bounded, symlink-free temporary directory.</summary>
public sealed class StagedContainerDirectory : IAsyncDisposable
{
    private const int MaximumFiles = 500;
    private const long MaximumFileBytes = 2_000_000;
    private const long MaximumTotalBytes = 20_000_000;
    private readonly string _root;

    private readonly string _cleanupPath;
    private StagedContainerDirectory(string root, string cleanupPath) { _root = root; _cleanupPath = cleanupPath; }
    public string HostPath => _root;
    public ContainerBindMount ReadOnlyMount(string target) => new(_root, target);

    public static async Task<StagedContainerDirectory> CreateFromDirectoryAsync(string source, CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(source)) throw new DirectoryNotFoundException(source);
        var (root, cleanupPath) = ContainerTempWorkspace.Create("security-auditor-bundle-");
        try
        {
            var pending = new Stack<string>(); pending.Push(Path.GetFullPath(source));
            var count = 0; long total = 0;
            while (pending.Count > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var directory = pending.Pop();
                if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0) throw new IOException("Policy bundle contains a linked directory.");
                foreach (var child in Directory.EnumerateDirectories(directory, "*", SearchOption.TopDirectoryOnly)) pending.Push(child);
                foreach (var file in Directory.EnumerateFiles(directory, "*", SearchOption.TopDirectoryOnly))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0) throw new IOException("Policy bundle contains a linked file.");
                    var info = new FileInfo(file);
                    if (info.Length > MaximumFileBytes) throw new IOException($"Policy bundle file exceeds the {MaximumFileBytes}-byte limit.");
                    total += info.Length;
                    if (++count > MaximumFiles || total > MaximumTotalBytes) throw new IOException("Policy bundle exceeds the container staging limits.");
                    var relative = Path.GetRelativePath(source, file);
                    var destination = Path.GetFullPath(Path.Combine(root, relative));
                    if (!destination.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                        throw new IOException("A policy bundle path escaped the staging directory.");
                    Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                    await using var input = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
                    await using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true);
                    await input.CopyToAsync(output, cancellationToken);
                }
            }
            if (count == 0) throw new IOException("Policy bundle directory contains no files.");
            return new(root, cleanupPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ContainerTempWorkspace.Delete(cleanupPath);
            throw new ContainerBundleException(ex.Message, ex);
        }
        catch
        {
            ContainerTempWorkspace.Delete(cleanupPath);
            throw;
        }
    }

    public static Task<StagedContainerDirectory> CreateWithFileAsync(string fileName, string contents, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(fileName) || Path.IsPathRooted(fileName) || fileName.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Any(segment => segment is ".." or "."))
            throw new ArgumentException("Staged file name must be a relative path beneath the workspace.", nameof(fileName));
        cancellationToken.ThrowIfCancellationRequested();
        var (root, cleanupPath) = ContainerTempWorkspace.Create("security-auditor-input-");
        var path = Path.GetFullPath(Path.Combine(root, fileName));
        if (!path.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Staged file path escaped its workspace.", nameof(fileName));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        try
        {
            File.WriteAllText(path, contents);
            return Task.FromResult(new StagedContainerDirectory(root, cleanupPath));
        }
        catch
        {
            ContainerTempWorkspace.Delete(cleanupPath);
            throw;
        }
    }

    public ValueTask DisposeAsync()
    {
        ContainerTempWorkspace.Delete(_cleanupPath);
        return ValueTask.CompletedTask;
    }
}

internal static class ContainerTempWorkspace
{
    public static (string MountPath, string CleanupPath) Create(string prefix)
    {
        var cleanupPath = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(cleanupPath);
        try
        {
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(cleanupPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var mountPath = Path.Combine(cleanupPath, "mount");
            Directory.CreateDirectory(mountPath);
            return (mountPath, cleanupPath);
        }
        catch
        {
            Delete(cleanupPath);
            throw;
        }
    }

    public static void Delete(string path)
    {
        try { Directory.Delete(path, recursive: true); }
        catch (DirectoryNotFoundException) { }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

public sealed class ContainerBundleException(string message, Exception? innerException = null) : IOException(message, innerException);

public sealed class ContainerInputException(IReadOnlyList<ScanDiagnostic> diagnostics)
    : Exception(string.Join("; ", diagnostics.Select(diagnostic => diagnostic.Message)))
{
    public IReadOnlyList<ScanDiagnostic> Diagnostics { get; } = diagnostics;
}

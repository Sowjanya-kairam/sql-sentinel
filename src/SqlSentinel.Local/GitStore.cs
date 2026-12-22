using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace SqlSentinel.Local;

internal sealed class InputError(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

internal sealed class GitStore
{
    internal static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly string root;
    private readonly CancellationToken cancellation;
    internal string Format { get; }
    internal int IdLength => Format == "sha1" ? 40 : 64;

    internal GitStore(string path, CancellationToken cancellation = default)
    {
        this.cancellation = cancellation;
        if (!OperatingSystem.IsLinux() || !Path.IsPathFullyQualified(path) || path.StartsWith("//") ||
            path.Split('/').Any(p => p is "." or ".."))
            throw new InputError("repository-path", "Select an absolute ordinary local Linux repository.");
        root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var metadata = Path.Combine(root, ".git");
        for (var dir = new DirectoryInfo(metadata); dir != null; dir = dir.Parent)
            if (!dir.Exists || dir.LinkTarget != null)
                throw new InputError("repository-layout", "Select a repository with local metadata and ordinary ancestors.");
        // Check metadata before Git can traverse a ref, alternate or redirected object directory.
        var pending = new Stack<string>();
        pending.Push(metadata);
        int count = 0;
        while (pending.TryPop(out var directory))
        {
            cancellation.ThrowIfCancellationRequested();
            foreach (var item in new DirectoryInfo(directory).EnumerateFileSystemInfos())
            {
                if (++count > 8192 || item.LinkTarget != null)
                    throw new InputError("repository-layout", "Use a bounded standalone repository without metadata links.");
                if (item is DirectoryInfo) pending.Push(item.FullName);
            }
        }
        foreach (var name in new[] { "commondir", "objects/info/alternates", "objects/info/http-alternates", "info/grafts", "shallow" })
            if (Path.Exists(Path.Combine(metadata, name)))
                throw new InputError("repository-layout", "Supply a complete standalone object store.");
        // Only the reviewed synthetic init profile. Reject includes, remote helpers and custom settings.
        var config = new FileInfo(Path.Combine(metadata, "config"));
        if (!config.Exists || config.Length > 16384)
            throw new InputError("repository-config", "Use the trusted synthetic repository configuration.");
        string section = "";
        foreach (var line in File.ReadLines(config.FullName).Select(s => s.Trim().ToLowerInvariant()))
        {
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line is "[core]" or "[extensions]") { section = line; continue; }
            if (section == "[core]" && Regex.IsMatch(line,
                @"^(repositoryformatversion\s*=\s*[01]|filemode\s*=\s*(true|false)|bare\s*=\s*false|logallrefupdates\s*=\s*(true|false))$")) continue;
            if (section == "[extensions]" && Regex.IsMatch(line, @"^objectformat\s*=\s*sha256$")) continue;
            throw new InputError("repository-config", "Import the trusted bundle into a fresh ordinary local repository.");
        }
        if (Text("rev-parse", "--is-bare-repository") != "false")
            throw new InputError("repository-layout", "Select a non-bare repository.");
        Format = Text("rev-parse", "--show-object-format=storage");
        if (Format is not ("sha1" or "sha256")) throw new InputError("object-format", "Supply a supported Git object format.");
    }

    internal string Resolve(string selector)
    {
        if (selector.StartsWith("refs/heads/", StringComparison.Ordinal) || selector.StartsWith("refs/tags/", StringComparison.Ordinal))
        {
            Text("check-ref-format", selector);
            // show-ref --verify requires the exact ref even when another ref has a matching suffix.
            selector = Text("show-ref", "--verify", "--hash", selector);
        }
        else
        {
            if (!IsId(selector) || Text("cat-file", "-t", selector) != "commit")
                throw new InputError("revision-invalid", "Select a full commit ID or exact local branch/tag ref.");
        }
        var commit = Text("rev-parse", "--verify", "--end-of-options", selector + "^{commit}");
        if (!IsId(commit)) throw new InputError("revision-invalid", "Provide an available commit.");
        return commit;
    }

    internal bool IsId(string id) => id.Length == IdLength && id.All(c => char.IsAsciiHexDigitLower(c));
    internal string Text(params string[] args) => Utf8.GetString(Read(8192, args)).TrimEnd('\n');

    internal byte[] Blob(string id, int limit)
    {
        if (!IsId(id) || !int.TryParse(Text("cat-file", "-s", id), out int size) || size < 0 || size > limit)
            throw new InputError("blob-limit", "Reduce the selected input size.");
        byte[] frame = ReadCommand(size + 128, id, "cat-file", "--batch");
        byte[] header = Encoding.ASCII.GetBytes(FormattableString.Invariant($"{id} blob {size}\n"));
        if (frame.Length != header.Length + size + 1 || !frame.AsSpan().StartsWith(header) || frame[^1] != 10)
            throw new InputError("object-frame", "Restore a complete Git object response.");
        byte[] data = frame.AsSpan(header.Length, size).ToArray();
        using var hash = IncrementalHash.CreateHash(Format == "sha1" ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256);
        hash.AppendData(Encoding.ASCII.GetBytes(FormattableString.Invariant($"blob {size}\0")));
        hash.AppendData(data);
        if (size != data.Length || Convert.ToHexStringLower(hash.GetHashAndReset()) != id)
            throw new InputError("object-integrity", "Restore the original Git blob.");
        return data;
    }

    internal byte[] Read(int limit, params string[] args) => ReadCommand(limit, null, args);

    private byte[] ReadCommand(int limit, string? input, params string[] args)
    {
        var start = new ProcessStartInfo("/usr/bin/git")
        {
            WorkingDirectory = root, UseShellExecute = false, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        start.Environment.Clear();
        foreach (var (key, value) in new Dictionary<string,string> {
            ["LC_ALL"]="C", ["GIT_CONFIG_NOSYSTEM"]="1", ["GIT_CONFIG_GLOBAL"]="/dev/null",
            ["GIT_OPTIONAL_LOCKS"]="0", ["GIT_NO_LAZY_FETCH"]="1", ["GIT_ALLOW_PROTOCOL"]="",
            ["GIT_TERMINAL_PROMPT"]="0", ["GIT_DIR"]=Path.Combine(root, ".git"), ["GIT_WORK_TREE"]=root })
            start.Environment[key] = value;
        foreach (var arg in new[] { "--no-pager", "--no-replace-objects" }.Concat(args)) start.ArgumentList.Add(arg);
        cancellation.ThrowIfCancellationRequested();
        using var process = Process.Start(start) ?? throw new InputError("git-start", "Check the system Git installation.");
        if (input != null) process.StandardInput.WriteLine(input);
        process.StandardInput.Close();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        async Task<byte[]> Drain(Stream stream, int max)
        {
            using var output = new MemoryStream();
            byte[] buffer = new byte[8192];
            while (true)
            {
                int n = await stream.ReadAsync(buffer, timeout.Token);
                if (n == 0) return output.ToArray();
                if (output.Length + n > max)
                {
                    timeout.Cancel();
                    throw new InputError("git-output-limit", "Reduce the repository inventory or blob size.");
                }
                output.Write(buffer, 0, n);
            }
        }
        var stdout = Drain(process.StandardOutput.BaseStream, limit);
        try
        {
            Task.WhenAll(stdout, Drain(process.StandardError.BaseStream, 16384),
                process.WaitForExitAsync(timeout.Token)).GetAwaiter().GetResult();
            if (process.ExitCode != 0) throw new InputError("git-read", $"Verify the object or ref required by git {args[0]}.");
            return stdout.Result;
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { throw new InputError("git-limit", "Check Git availability and input limits."); }
        finally { if (!process.HasExited) process.Kill(true); }
    }
}

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal static class BindingSupervisor
{
    private static readonly JsonSerializerOptions Strict = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };

    internal static async Task<string> Bounded(TextReader reader, int limit)
    {
        var data = new StringBuilder();
        var block = new char[4096];
        int count;
        while ((count = await reader.ReadAsync(block)) > 0)
        {
            if (data.Length + count > limit) throw new InvalidDataException();
            data.Append(block, 0, count);
        }
        return data.ToString();
    }

    internal static async Task<BindingResult> Bind(SnapshotSession session, RevisionInventory side,
        CancellationToken cancellation, string? verificationWorker = null, int seconds = 180, string? servicing = null, bool recover = false,
        bool fourRules = false)
    {
        var profile = TrustedProfile.Load(session.Manifest.RepositoryKey);
        string identity = profile?.ProfileId ?? TrustedProfile.Id;
        BindingResult Failure(string code, string subject) => BindingResult.Failure(side, code, subject, identity);
        if (profile == null || session.Manifest.ObjectFormat != "sha1" || !profile.Admits(side))
            return Failure("profile-denied", side.Selection.Project);
        if (profile.Consolidated != null && servicing != null)
            return Failure("qualification-denied", servicing);
        var scratch = Directory.CreateTempSubdirectory("sql-sentinel-bind-");
        try
        {
            if (profile.Consolidated?.SqlBytesMatch(session.DirectoryPath, side) == false)
                return Failure("snapshot-integrity", side.Selection.Procedures);
            var inputs = profile.Revisions[side.Role].Files.Keys.ToDictionary(path => path,
                path => File.ReadAllBytes(Path.Combine(session.DirectoryPath, side.Role, path)));
            if (inputs.Any(p => TrustedProfile.Digest(p.Value) != profile.Revisions[side.Role].Files[p.Key]))
                return Failure("snapshot-integrity", side.Selection.Project);
            SdkProvenance? expected = null;
            if (servicing != null)
            {
                try { expected = SdkServicing.Load(servicing).Select(inputs["global.json"]); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    return Failure("qualification-denied", "T05.1");
                }
            }
            var request = new WorkRequest(session.Manifest.RepositoryKey, side, inputs, Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget/packages"), servicing, recover, fourRules);
            var start = new ProcessStartInfo(TrustedProfile.Dotnet) {
                WorkingDirectory = scratch.FullName, RedirectStandardInput = true,
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false
            };
            start.ArgumentList.Add(verificationWorker ?? typeof(BindingSupervisor).Assembly.Location);
            start.ArgumentList.Add(verificationWorker != null && recover ? "state-verification-worker" : "binding-worker");
            start.Environment.Clear();
            start.Environment["DOTNET_ROOT"] = TrustedProfile.DotnetRoot;
            start.Environment["PATH"] = TrustedProfile.DotnetRoot + ":/usr/bin:/bin";
            start.Environment["HOME"] = start.Environment["DOTNET_CLI_HOME"] = Path.Combine(scratch.FullName, "profile");
            start.Environment["NUGET_PACKAGES"] = Path.Combine(scratch.FullName, "packages");
            start.Environment["TMPDIR"] = scratch.FullName;
            start.Environment["LC_ALL"] = "C";
            start.Environment["DOTNET_NOLOGO"] = start.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
            start.Environment["DOTNET_EnableDiagnostics"] = "0";
            start.Environment["MSBUILDDISABLENODEREUSE"] = "1";
            start.Environment["DOTNET_PROCESSOR_COUNT"] = "2";
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(seconds));
            deadline.Token.ThrowIfCancellationRequested();
            using var process = Process.Start(start)!;
            try
            {
                var output = Bounded(process.StandardOutput, 1_000_000);
                var errors = Bounded(process.StandardError, 16384);
                await JsonSerializer.SerializeAsync(process.StandardInput.BaseStream, request, cancellationToken: deadline.Token);
                process.StandardInput.Close();
                var exited = process.WaitForExitAsync(deadline.Token);
                while (!exited.IsCompleted)
                {
                    await Task.WhenAny(exited, Task.Delay(500, deadline.Token));
                    if (!exited.IsCompleted && OverBudget(process.Id, scratch))
                        return Failure("resource-limit", side.Selection.Project);
                }
                await exited;
                var result = JsonSerializer.Deserialize<BindingResult>(await output, Strict)!;
                if ((await errors).Length != 0 || process.ExitCode != (result.Gaps.Length == 0 ? 0 : 1) ||
                    result.Role != side.Role || result.Commit != side.Commit || result.Tree != side.Tree ||
                    result.Profile != identity || !Valid(result, inputs, recover) ||
                    (result.Projects.Length > 0 && result.Servicing != expected))
                    throw new InvalidDataException();
                return result;
            }
            finally
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    if (!process.WaitForExit(5000)) throw new InvalidOperationException("Worker termination unconfirmed.");
                }
            }
        }
        catch (OperationCanceledException)
        {
            return Failure(cancellation.IsCancellationRequested ? "cancelled" : "timeout", side.Selection.Project);
        }
        catch (Exception ex) when (ex is JsonException or IOException or InvalidDataException or
            UnauthorizedAccessException or System.ComponentModel.Win32Exception or NullReferenceException)
        {
            return Failure("worker-integrity", side.Selection.Project);
        }
        finally
        {
            foreach (var path in Directory.EnumerateDirectories(scratch.FullName, "*", SearchOption.AllDirectories))
                if (OperatingSystem.IsLinux()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            scratch.Delete(true);
        }
    }

    // Sample only this worker and its descendants. The trusted profile runs one side at a time.
    private static bool OverBudget(int pid, DirectoryInfo scratch)
    {
        try
        {
            long bytes = 0;
            var pending = new Stack<int>();
            pending.Push(pid);
            var seen = new HashSet<int>();
            while (pending.TryPop(out int current))
            {
                if (!seen.Add(current)) continue;
                using var child = Process.GetProcessById(current);
                bytes += child.WorkingSet64;
                if (bytes > 2L * 1024 * 1024 * 1024 || seen.Count > 16) return true;
                foreach (string task in Directory.EnumerateDirectories($"/proc/{current}/task"))
                    foreach (string id in File.ReadAllText(task + "/children").Split(' ', StringSplitOptions.RemoveEmptyEntries))
                        pending.Push(int.Parse(id));
            }
            return scratch.EnumerateFiles("*", SearchOption.AllDirectories).Sum(f => f.Length) > 512L * 1024 * 1024;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or ArgumentException or InvalidOperationException)
        {
            // Short-lived processes, threads and temporary files can vanish between samples.
            return false;
        }
    }

    private static bool Valid(BindingResult result, Dictionary<string, byte[]> inputs, bool recover)
    {
        if (result.Projects.Length == 0) return result.Gaps.Length != 0;
        if (!result.Projects.Select(p => p.Project).SequenceEqual([TrustedProfile.Data, TrustedProfile.App])) return false;
        foreach (var project in result.Projects)
        {
            if (project.Framework != TrustedProfile.Target || !inputs.TryGetValue(project.Document, out var bytes) ||
                !project.Sources.Any(s => s.Path == project.Document && s.Sha256 == TrustedProfile.Digest(bytes))) return false;
            var text = Microsoft.CodeAnalysis.Text.SourceText.From(Encoding.UTF8.GetString(bytes));
            bool ValidSpan(Anchor span) => span.Offset >= 0 && span.Length > 0 && span.Offset <= text.Length - span.Length &&
                Anchor.From(text, new(span.Offset, span.Length)) == span;
            if ((project.ExecutionState != null) != recover) return false;
            foreach (var method in project.ExecutionState ?? [])
                if (method.AllSites().Any(s => !ValidSpan(s.Span)) ||
                    method.Executions.Any(e => !project.Metadata.Any(r => r.Assembly == e.Provider)) ||
                    method.Reads.Any(r => r.ExecutionId != null && !method.Executions.Any(e => e.Site.Id == r.ExecutionId)))
                    return false;
            foreach (var site in project.Sites)
                if (!ValidSpan(site.Span) || !ValidSpan(site.Declaration) ||
                    site.ReceiverDeclaration != null && !ValidSpan(site.ReceiverDeclaration) ||
                    site.Arguments.Any(a => !ValidSpan(a)) ||
                    site.Disposition == "provider" && !project.Metadata.Any(r => r.Assembly == site.Assembly)) return false;
        }
        return true;
    }
}

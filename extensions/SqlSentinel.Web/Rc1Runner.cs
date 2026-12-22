using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace SqlSentinel.Web;

internal sealed record ReportFiles(byte[] Html, byte[] Json);

internal sealed class Rc1Runner
{
    private const string DotNet = "/usr/lib/dotnet/dotnet";
    private const int ReportLimit = 8 * 1024 * 1024;
    private static readonly TimeSpan Deadline = TimeSpan.FromMinutes(8);
    private static readonly TimeSpan InterruptGrace = TimeSpan.FromSeconds(5);
    private readonly string root;
    private readonly string cli;
    private readonly string runnerHome;

    internal Rc1Runner(string? root)
    {
        if (!OperatingSystem.IsLinux() || root is null || !Path.IsPathFullyQualified(root))
            throw new InvalidOperationException("Prepare the Linux preview with prepare.sh and set SQL_SENTINEL_WEB_HOME.");
        this.root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        cli = Path.Combine(this.root, "rc1/runtime/SqlSentinel.Local.dll");
        runnerHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var rootMode = File.GetUnixFileMode(this.root);
        const UnixFileMode otherAccess = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if ((rootMode & otherAccess) != 0 || runnerHome.Length == 0 || !File.Exists(cli) ||
            !File.Exists(DotNet) || !File.Exists("/usr/bin/setsid") || !File.Exists("/usr/bin/env"))
        {
            throw new InvalidOperationException("The preview requires a private prepared directory and the qualified Linux runtime.");
        }

        for (var directory = new DirectoryInfo(this.root); directory is not null; directory = directory.Parent)
        {
            if (directory.LinkTarget is not null)
                throw new InvalidOperationException("The prepared directory requires a physical path.");
        }
    }

    internal async Task<(int ExitCode, ReportFiles? Files)> RunAsync(OrderFlowProfile profile,
        CancellationToken cancellation)
    {
        bool r01 = profile.Id == "r01";
        string repository = Path.Combine(root, r01 ? "inputs/r01" : "inputs/pair/orderflow");
        // The frozen acquisition and binding worker retain their qualified /tmp behavior.
        var scratch = Directory.CreateTempSubdirectory("sql-sentinel-web-run.");
        try
        {
            string json = Path.Combine(scratch.FullName, "report.json");
            string html = Path.Combine(scratch.FullName, "report.html");
            var start = new ProcessStartInfo("/usr/bin/setsid")
            {
                WorkingDirectory = scratch.FullName,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            // A detached launcher can inherit SIGINT ignored or blocked. Restore it before .NET starts.
            foreach (string argument in new[] { "/usr/bin/env", "--default-signal=INT",
                         DotNet, cli, r01 ? "dashboard-r01" : "report-consolidated", repository, json, html })
                start.ArgumentList.Add(argument);
            if (r01)
            {
                start.ArgumentList.Add("--sdk-servicing");
                start.ArgumentList.Add("T05.1");
            }
            start.Environment.Clear();
            start.Environment["HOME"] = runnerHome;
            start.Environment["DOTNET_CLI_HOME"] = scratch.FullName;
            start.Environment["DOTNET_ROOT"] = "/usr/lib/dotnet";
            start.Environment["PATH"] = "/usr/lib/dotnet:/usr/bin:/bin";
            start.Environment["TMPDIR"] = "/tmp";
            start.Environment["LC_ALL"] = "C";
            start.Environment["DOTNET_NOLOGO"] = "1";
            start.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
            start.Environment["DOTNET_EnableDiagnostics"] = "0";

            cancellation.ThrowIfCancellationRequested();
            using var process = Process.Start(start) ?? throw new InvalidOperationException("RC1 could not start.");
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(Deadline);
            process.StandardInput.Close();

            // Drain both pipes and discard CLI diagnostics. Browser responses only use fixed messages.
            using var drains = new CancellationTokenSource();
            Task output = Task.WhenAll(process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, drains.Token),
                process.StandardError.BaseStream.CopyToAsync(Stream.Null, drains.Token));
            try
            {
                await process.WaitForExitAsync(deadline.Token);
                await output.WaitAsync(deadline.Token);
            }
            catch (OperationCanceledException)
            {
                await InterruptAsync(process);
                await drains.CancelAsync();
                try { await output; }
                catch (OperationCanceledException) { }
                if (cancellation.IsCancellationRequested)
                    return (process.ExitCode, null);
                throw new TimeoutException("RC1 exceeded the preview time limit.");
            }

            int exit = process.ExitCode;
            if (exit is not (0 or 1))
                return (exit, null);

            return (exit, new ReportFiles(await ReadReportAsync(html, cancellation),
                await ReadReportAsync(json, cancellation)));
        }
        finally
        {
            scratch.Delete(recursive: true);
        }
    }

    private static async Task<byte[]> ReadReportAsync(string path, CancellationToken cancellation)
    {
        await using var stream = File.OpenRead(path);
        if (stream.Length is <= 0 or > ReportLimit)
            throw new InvalidDataException("RC1 produced an empty or oversized report.");
        byte[] bytes = new byte[stream.Length];
        await stream.ReadExactlyAsync(bytes, cancellation);
        return bytes;
    }

    private static async Task InterruptAsync(Process process)
    {
        const int sigint = 2;
        const int sigkill = 9;
        if (!process.HasExited)
        {
            // Signal RC1 alone first so its Console.CancelKeyPress handler can clean up workers.
            _ = Kill(process.Id, sigint);
            using var grace = new CancellationTokenSource(InterruptGrace);
            try { await process.WaitForExitAsync(grace.Token); }
            catch (OperationCanceledException) { }
        }

        // setsid owns a fresh process group. Also cover interruption before setsid has executed.
        _ = Kill(-process.Id, sigkill);
        if (!process.HasExited)
        {
            try { process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) when (process.HasExited) { }
            catch (Win32Exception) when (process.HasExited) { }
        }
        using var reap = new CancellationTokenSource(InterruptGrace);
        try { await process.WaitForExitAsync(reap.Token); }
        catch (OperationCanceledException error)
        {
            throw new InvalidOperationException("RC1 process termination was not confirmed.", error);
        }
    }

    [DllImport("libc", EntryPoint = "kill")]
    private static extern int Kill(int pid, int signal);
}

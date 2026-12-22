using System.Diagnostics;
using System.Text.Json;

namespace SqlSentinel.Web.Impact;

internal sealed class ImpactProcess(IHostApplicationLifetime application, ILogger<ImpactProcess> logger)
{
    private const int OutputLimit = 256 * 1024;
    private readonly SemaphoreSlim singleRun = new(1);

    internal async Task<ImpactResult?> ValidateAsync(ImpactProcedure procedure, byte[] bytes, CancellationToken request)
    {
        if (!singleRun.Wait(0))
            return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(request, application.ApplicationStopping);
            deadline.CancelAfter(TimeSpan.FromSeconds(12));
            var start = new ProcessStartInfo("/usr/lib/dotnet/dotnet")
            {
                WorkingDirectory = AppContext.BaseDirectory,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            start.Environment.Clear();
            start.Environment["DOTNET_EnableDiagnostics"] = "0";
            start.Environment["DOTNET_ROOT"] = "/usr/lib/dotnet";
            start.Environment["LC_ALL"] = "C";
            start.Environment["SQL_SENTINEL_WEB_HOME"] = Environment.GetEnvironmentVariable("SQL_SENTINEL_WEB_HOME");
            start.ArgumentList.Add(typeof(ImpactProcess).Assembly.Location);
            start.ArgumentList.Add("--impact-worker");
            start.ArgumentList.Add(procedure.Id);

            deadline.Token.ThrowIfCancellationRequested();
            using var process = Process.Start(start) ?? throw new InvalidOperationException();
            try
            {
                var output = ReadBoundedAsync(process.StandardOutput.BaseStream, OutputLimit, deadline.Token);
                var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, deadline.Token);
                await process.StandardInput.BaseStream.WriteAsync(bytes, deadline.Token);
                process.StandardInput.Close();
                // If bounded reading faults, terminate the worker before waiting for an exit blocked on its pipe.
                byte[] result = await output;
                await Task.WhenAll(errors, process.WaitForExitAsync(deadline.Token));
                if (process.ExitCode != 0)
                    throw new InvalidDataException("The offline impact worker failed.");
                return JsonSerializer.Deserialize<ImpactResult>(result) ?? throw new InvalidDataException();
            }
            finally
            {
                if (!process.HasExited)
                {
                    try { process.Kill(entireProcessTree: true); }
                    catch (InvalidOperationException) when (process.HasExited) { }
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    try { await process.WaitForExitAsync(cleanup.Token); }
                    catch (OperationCanceledException error)
                    {
                        throw new InvalidOperationException("Offline worker termination could not be confirmed.", error);
                    }
                    logger.LogInformation("Offline impact worker terminated and reaped for {Procedure}", procedure.Id);
                }
            }
        }
        finally
        {
            singleRun.Release();
        }
    }

    internal static async Task<byte[]> ReadBoundedAsync(Stream stream, int limit, CancellationToken cancellation)
    {
        using var destination = new MemoryStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(buffer, cancellation)) > 0)
        {
            if (destination.Length + read > limit)
                throw new InvalidDataException("The input exceeded the byte limit.");
            destination.Write(buffer.AsSpan(0, read));
        }
        return destination.ToArray();
    }
}

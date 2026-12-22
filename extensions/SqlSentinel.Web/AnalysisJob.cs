using System.Diagnostics;

namespace SqlSentinel.Web;

internal sealed record AnalysisStatus(string State, string Message, string? Profile, Guid? Id, int ElapsedSeconds);

internal sealed class AnalysisJob(Rc1Runner runner, ILogger<AnalysisJob> logger) : IHostedService
{
    private readonly object gate = new();
    private Task? run;
    private CancellationTokenSource? cancellation;
    private AnalysisStatus status = new("ready", "Choose a reference profile to begin.", null, null, 0);
    private Stopwatch? elapsed;
    private ReportFiles? result;
    private bool stopping;

    internal AnalysisStatus Status()
    {
        lock (gate)
            return status with { ElapsedSeconds = (int)(elapsed?.Elapsed.TotalSeconds ?? 0) };
    }

    internal bool TryStart(OrderFlowProfile profile)
    {
        lock (gate)
        {
            if (cancellation is not null || stopping)
                return false;

            result = null;
            status = new("running", "Analyzing the pinned revisions with RC1.", profile.Name, Guid.NewGuid(), 0);
            elapsed = Stopwatch.StartNew();
            cancellation = new CancellationTokenSource();
            var source = cancellation;
            run = Task.Run(() => ExecuteAsync(profile, source));
            return true;
        }
    }

    internal void Cancel(Guid id)
    {
        lock (gate)
        {
            if (status.Id != id || status.State != "running")
                return;
            status = status with { State = "cancelling", Message = "Stopping the analysis and cleaning up." };
            cancellation?.Cancel();
        }
    }

    internal ReportFiles? GetReport(Guid id)
    {
        lock (gate)
            return status.Id == id ? result : null;
    }

    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken)
    {
        lock (gate)
        {
            stopping = true;
            cancellation?.Cancel();
            return run?.WaitAsync(cancellationToken) ?? Task.CompletedTask;
        }
    }

    private async Task ExecuteAsync(OrderFlowProfile profile, CancellationTokenSource source)
    {
        string state;
        string message;
        ReportFiles? files = null;
        try
        {
            (int exit, files) = await runner.RunAsync(profile, source.Token);
            (state, message) = (source.IsCancellationRequested ? 130 : exit) switch
            {
                0 => ("completed", "Analysis completed for the scoped checks."),
                1 => ("incomplete", "Analysis completed with incomplete coverage. Review the gaps in the report."),
                130 => ("cancelled", "Analysis cancelled. Start a new run to generate a report."),
                _ => ("failed", "RC1 could not generate both reports. Check the pinned inputs and preview setup.")
            };
            logger.LogInformation("RC1 finished for {Profile} with exit {ExitCode}", profile.Id, exit);
        }
        catch (OperationCanceledException) when (source.IsCancellationRequested)
        {
            (state, message) = ("cancelled", "Analysis cancelled. Start a new run to generate a report.");
            logger.LogInformation("RC1 was interrupted for {Profile}", profile.Id);
        }
        catch (TimeoutException)
        {
            (state, message) = ("failed", "Analysis exceeded the preview time limit. Check the runner and try again.");
            logger.LogWarning("RC1 exceeded the deadline for {Profile}", profile.Id);
        }
        catch (Exception error)
        {
            (state, message) = ("failed", "The analysis runner could not deliver both reports. Check the preview setup.");
            logger.LogError("RC1 preview failed for {Profile} ({ErrorType})", profile.Id, error.GetType().Name);
        }

        lock (gate)
        {
            if (source.IsCancellationRequested && state is "completed" or "incomplete" or "cancelled")
                (state, message, files) = ("cancelled", "Analysis cancelled. Start a new run to generate a report.", null);
            result = files;
            elapsed?.Stop();
            status = status with { State = state, Message = message };
            cancellation = null;
            source.Dispose();
        }
    }
}

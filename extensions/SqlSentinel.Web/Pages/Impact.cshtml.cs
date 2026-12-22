using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SqlSentinel.Web.Impact;

namespace SqlSentinel.Web.Pages;

public sealed record ProcedureReference(ImpactProcedure Procedure, string Definition, string Sha256);

public sealed class ImpactModel(IServiceProvider services, ILogger<ImpactModel> logger) : PageModel
{
    private ImpactCatalog Catalog => services.GetRequiredService<ImpactCatalog>();
    public string BaselineCommit => Catalog.Facts.Application.Commit!;
    public string BaselineTree => Catalog.Facts.Application.Tree!;
    public IReadOnlyList<ImpactSample> Samples => ImpactCatalog.Samples;

    public IEnumerable<ProcedureReference> Originals => ImpactCatalog.Procedures.Select(procedure =>
    {
        var file = Catalog.OriginalFile(procedure);
        return new ProcedureReference(procedure, ImpactCatalog.Decode(Catalog.Read(file)), file.Sha256);
    });

    public IActionResult OnGetOriginal(string? procedure)
    {
        if (FindProcedure(procedure) is not { } selected)
            return NotFound();
        return File(Catalog.Read(Catalog.OriginalFile(selected)), "text/plain; charset=utf-8", selected.Id + ".sql");
    }

    public IActionResult OnGetSample(string? id)
    {
        var sample = Samples.SingleOrDefault(candidate => candidate.Id == id);
        if (sample is null)
            return NotFound();
        return File(ImpactCatalog.Resource($"Impact.Samples.{sample.Id}.sql"), "text/plain; charset=utf-8",
            $"{sample.Procedure}-{sample.Id}.sql");
    }

    public async Task<IActionResult> OnPostValidateAsync()
    {
        var form = await Request.ReadFormAsync(HttpContext.RequestAborted);
        if (form.Count != 2 || form["procedure"].Count != 1 || form["__RequestVerificationToken"].Count != 1 ||
            form.Files.Count != 1 || form.Files[0].Name != "modifiedSql" ||
            FindProcedure(form["procedure"]) is not { } procedure)
            return BadRequest(new { message = "Choose one qualified procedure and one modified SQL file." });

        var file = form.Files[0];
        if (file.Length is <= 0 or > ImpactCatalog.UploadLimit)
            return BadRequest(new { message = "Upload one nonempty SQL file up to 64 KiB." });
        try
        {
            using var stream = file.OpenReadStream();
            var bytes = await ImpactProcess.ReadBoundedAsync(stream, ImpactCatalog.UploadLimit, HttpContext.RequestAborted);
            var result = await services.GetRequiredService<ImpactProcess>()
                .ValidateAsync(procedure, bytes, HttpContext.RequestAborted);
            if (result is null)
                return StatusCode(StatusCodes.Status409Conflict, new { message = "A validation is already running. Try again shortly." });
            return new JsonResult(result);
        }
        catch (OperationCanceledException) when (HttpContext.RequestAborted.IsCancellationRequested)
        {
            return new EmptyResult();
        }
        catch (OperationCanceledException)
        {
            return StatusCode(StatusCodes.Status504GatewayTimeout, new { message = "Validation exceeded the time limit. Try again." });
        }
        catch (Exception error) when (error is InvalidDataException or IOException or InvalidOperationException or
                                       System.ComponentModel.Win32Exception or System.Text.Json.JsonException)
        {
            logger.LogWarning("Impact worker failed for {Procedure} ({ErrorType})", procedure.Id, error.GetType().Name);
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { message = "The offline validator could not return verified evidence. Try again." });
        }
    }

    private static ImpactProcedure? FindProcedure(string? id) =>
        ImpactCatalog.Procedures.SingleOrDefault(procedure => procedure.Id == id);
}

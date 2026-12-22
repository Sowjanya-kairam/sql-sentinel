using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SqlSentinel.Web.Pages;

public sealed class IndexModel : PageModel
{
    private readonly AnalysisJob jobs;

    public IndexModel(IServiceProvider services) => jobs = services.GetRequiredService<AnalysisJob>();

    public IReadOnlyList<OrderFlowProfile> Profiles => OrderFlowProfile.All;

    public IActionResult OnGetStatus() => new JsonResult(jobs.Status());

    public IActionResult OnPostAnalyze(string? profile)
    {
        var selected = Profiles.SingleOrDefault(candidate => candidate.Id == profile);
        if (selected is null || !HasOnlyField("profile"))
            return BadRequest();
        return jobs.TryStart(selected) ? RedirectToPage(new { profile = selected.Id }) : StatusCode(StatusCodes.Status409Conflict);
    }

    public IActionResult OnPostCancel(Guid id)
    {
        if (id == Guid.Empty || !HasOnlyField("id"))
            return BadRequest();
        jobs.Cancel(id);
        return RedirectToPage();
    }

    public IActionResult OnGetReport(Guid id, string format)
    {
        if (jobs.GetReport(id) is not { } report)
            return NotFound();

        switch (format)
        {
            case "view":
                Response.Headers.ContentSecurityPolicy =
                    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox";
                return File(report.Html, "text/html; charset=utf-8");
            case "html":
                return File(report.Html, "text/html; charset=utf-8", "sql-sentinel-report.html");
            case "json":
                return File(report.Json, "application/json", "sql-sentinel-report.json");
            default:
                return NotFound();
        }
    }

    private bool HasOnlyField(string name) =>
        Request.Form.Count == 2 && Request.Form[name].Count == 1 &&
        Request.Form["__RequestVerificationToken"].Count == 1;
}

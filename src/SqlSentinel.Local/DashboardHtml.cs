using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;

namespace SqlSentinel.Local;

internal static class DashboardHtml
{
    internal static byte[] Render(DashboardCore report, string digest, IReadOnlyDictionary<DashboardAnchor, string> excerpts)
    {
        var page = new StringBuilder();
        void Add(string markup) => page.AppendLine(markup);
        string H(string? value) => HtmlEncoder.Default.Encode(value ?? "—");
        string Link(string id, string label) => $"<a href=\"#{H(id)}\">{H(label)}</a>";
        void Field(string name, string? value) => Add($"<dt>{H(name)}</dt><dd>{H(value)}</dd>");
        string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

        string ObservationSummary(DashboardCell cell)
        {
            int confirmed = cell.Counts.Confirmed, affected = cell.ConfirmedAffectedExecutionSites;
            string observations = confirmed == 1 ? "confirmed observation" : "confirmed observations";
            string sites = affected == 1 ? "distinct affected execution site" : "distinct affected execution sites";
            return $"{Number(confirmed)} {observations} · {Number(affected)} {sites}";
        }

        void Evidence(DashboardAnchor anchor, string id)
        {
            var range = anchor.Range;
            string position = FormattableString.Invariant($"{range.Line}:{range.Column}–{range.EndLine}:{range.EndColumn}");
            Add($"<section class=\"anchor\" id=\"{H(id)}\" tabindex=\"-1\"><h5>{H(anchor.Layer)} · {H(anchor.Role)}</h5>");
            Add($"<p><strong>{H(anchor.Verification)}</strong> · <code>{H(anchor.Path)}:{H(position)}</code><br>");
            Add($"Commit <code>{H(anchor.Commit)}</code></p>");
            if (excerpts.TryGetValue(anchor, out string? excerpt))
                Add($"<pre><code>{H(excerpt)}</code></pre>");
            Add("</section>");
        }

        Add("""
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>SQL Sentinel · Release compatibility</title>
            <style>
            :root{color-scheme:light;--ink:#17263b;--muted:#465a70;--line:#c8d6e3;--teal:#07666b;--wash:#f0f6fa;--risk:#952e28;--risk-wash:#fff5f2}
            *{box-sizing:border-box}body{margin:0;color:var(--ink);background:#f7fafc;font:1rem/1.55 system-ui,sans-serif}
            header{background:#10273e;color:white;border-bottom:5px solid #35aaa4}header .frame{padding-block:1.85rem}
            .frame{width:min(100% - 2rem,72rem);margin-inline:auto}main{padding-block:1.5rem 4rem}
            h1,h2,h3,h4,h5,p{margin:0 0 .65rem}h1{font-size:clamp(1.9rem,5.5vw,3.25rem);line-height:1.1}
            h2{font-size:1.55rem;line-height:1.25}h3{font-size:1.22rem}h4{font-size:1.02rem}h5{font-size:.93rem}
            .brand{font-weight:750;color:#bcefeb;margin-bottom:.15rem}.tagline{color:#e0ebf2;margin-bottom:1rem}.scope{max-width:70ch;color:#e0ebf2}
            .status{display:inline-block;padding:.2rem .65rem;border:1px solid #82c7c4;border-radius:.3rem;color:#fff;font-weight:650}
            nav{padding:.85rem 0;border-bottom:1px solid var(--line)}nav ul,.links{display:flex;flex-wrap:wrap;gap:.35rem 1rem;list-style:none;margin:0;padding:0}
            a{color:var(--teal);text-underline-offset:.17em}a:focus-visible,[tabindex]:focus-visible{outline:3px solid #08727a;outline-offset:3px}
            :target{scroll-margin-top:1rem;outline:2px solid #08727a;outline-offset:2px}
            section.panel{margin:1.1rem 0 1.6rem}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,23rem),1fr));gap:1rem}
            .card,.finding,.anchor{background:white;border:1px solid var(--line);border-radius:.45rem;padding:.85rem 1rem;min-width:0}
            .risk{color:var(--risk)}.risk-panel,.risk-row th{border-inline-start:4px solid var(--risk)}
            .risk-panel,.risk-row th,.risk-row td{background:var(--risk-wash)}
            .summary-lead{font-weight:750;font-size:1.14rem}.note{color:var(--muted)}.callout{padding:.85rem 1rem;background:var(--wash);border-left:4px solid var(--teal)}
            dl{margin:.35rem 0;display:grid;grid-template-columns:minmax(0,max-content) minmax(0,1fr);gap:.2rem .75rem}
            dt{font-weight:650}dd{margin:0;overflow-wrap:anywhere}code{font: .9em ui-monospace,monospace;overflow-wrap:anywhere}
            table{width:100%;border-collapse:collapse;table-layout:fixed;background:white}
            caption{text-align:left;padding-bottom:.5rem;color:var(--muted)}
            th,td{text-align:left;vertical-align:top;border:1px solid var(--line);padding:.65rem;overflow-wrap:anywhere}
            th{background:var(--wash)}td p{margin:0}.assessment{font-weight:750}.counts{color:var(--muted);font-size:.93rem}
            .cell{margin:1.2rem 0 1.9rem}.finding{margin:.65rem 0}.anchor{background:var(--wash)}
            .evidence{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,22rem),1fr));gap:.55rem;margin-top:.55rem}
            pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;color:#18304d}ul.gaps{padding-left:1.35rem}
            li{margin-bottom:.28rem}
            .coverage{font-weight:650}.footer{border-top:1px solid var(--line);padding-top:1rem}
            @media(max-width:38rem){.frame{width:calc(100% - 1.25rem)}th,td{padding:.35rem}table{font-size:.86rem}
              dl{grid-template-columns:1fr}dd{margin-bottom:.25rem}header .frame{padding-block:1.5rem}}
            @page{margin:13mm}
            @media print{body,header,.card,.anchor,th,.callout,.risk-panel,.risk-row th,.risk-row td{background:white;color:#111}
              .risk-panel,.risk-row th{border-inline-start-color:#111}.summary-lead{font-size:11pt}
              .frame{width:100%}main,header .frame{padding-block:.5rem}.brand,.tagline,.scope,.note,.counts,.risk,.status{color:#111}
              nav{display:none}h1{font-size:24pt}body{font-size:10pt}a{color:#111}h2,h3,h4,h5{break-after:avoid}
              table{font-size:9pt}.evidence{grid-template-columns:repeat(2,minmax(0,1fr))}
              thead{display:table-header-group}tr,.anchor{break-inside:avoid}.grid{display:block}.card{margin-bottom:.5rem}
              :target{outline:none}}
            </style></head><body>
            <header><div class="frame"><p class="brand">SQL Sentinel</p>
            <p class="tagline">Know What Breaks Before You Deploy.</p><h1>Release compatibility</h1>
            """);
        Add($"<p class=\"scope\">{H(report.Scope)}</p><p class=\"status\">{H(report.Status)}</p></div></header>");
        Add("""
            <nav class="frame" aria-label="Report sections"><ul>
            <li><a href="#summary">Executive summary</a></li><li><a href="#matrix">Compatibility matrix</a></li>
            <li><a href="#order">Deployment order</a></li><li><a href="#inputs">Revision identities</a></li>
            <li><a href="#findings">Findings and gaps</a></li><li><a href="#replay">Replay</a></li></ul></nav>
            <main class="frame">
            <section class="panel" aria-labelledby="summary"><h2 id="summary" tabindex="-1">Executive compatibility summary</h2>
            """);
        var confirmedCells = report.Cells.Where(cell => cell.Counts.Confirmed > 0).ToArray();
        if (confirmedCells.Length == 0)
        {
            Add("<p class=\"summary-lead\">The evaluated checks found no confirmed structural risks.</p>");
        }
        else
        {
            string pairings = confirmedCells.Length == 1 ? "pairing" : "pairings";
            Add($"<p class=\"summary-lead risk\">Confirmed structural risks in {Number(confirmedCells.Length)} of " +
                $"{Number(report.Cells.Length)} {pairings}.</p><div class=\"grid\">");
            foreach (var cell in confirmedCells)
            {
                Add($"<section class=\"card risk-panel\"><h3>{Link(cell.Id, cell.Slot)}</h3>" +
                    $"<p>{H(ObservationSummary(cell))}</p></section>");
            }
            Add("</div>");
        }
        if (report.Cells.Any(cell => cell.CoverageIncomplete))
            Add("<p class=\"note\">Unresolved coverage remains in the pairings marked incomplete below.</p>");
        Add("</section>");
        Add("""
            <section class="panel" aria-labelledby="matrix"><h2 id="matrix" tabindex="-1">Compatibility matrix</h2>
            <table><caption>Each row evaluates its application and database pairing independently. Multiple confirmed observations can share one execution site.</caption>
            <thead><tr><th scope="col">Pairing</th><th scope="col">Application / database</th><th scope="col">Assessment and coverage</th></tr></thead><tbody>
            """);
        foreach (var cell in report.Cells)
        {
            string risk = cell.Counts.Confirmed > 0 ? " risk" : "";
            string rowClass = cell.Counts.Confirmed > 0 ? " class=\"risk-row\"" : "";
            Add($"<tr data-slot=\"{H(cell.Slot)}\"{rowClass}><th scope=\"row\">{Link(cell.Id, cell.Slot)}</th>" +
                $"<td>{H(cell.Application.Role)} / {H(cell.Database.Role)}</td><td><p class=\"assessment{risk}\">{H(cell.Assessment)}</p>");
            Add($"<p class=\"coverage\">{(cell.CoverageIncomplete ? "Incomplete coverage" : "Coverage complete within scope")}</p>");
            var counts = cell.Counts;
            Add($"<p class=\"counts\">{H(ObservationSummary(cell))}</p>");
            Add($"<p class=\"counts\">{Number(counts.Potential)} potential · " +
                $"{Number(counts.Unresolved)} unresolved · {Number(counts.Compatible)} compatible · {Number(counts.NotApplicable)} outside check</p>");
            Add($"<p>{Number(cell.GapIds.Length)} linked gaps · {Number(cell.EvaluatedExecutions)} of {Number(cell.ObservedExecutions)} executions evaluated</p></td></tr>");
        }
        Add("</tbody></table></section><section class=\"panel\" aria-labelledby=\"order\"><h2 id=\"order\" tabindex=\"-1\">Deployment order</h2>");
        Add($"<p>{H(report.Coexistence)}</p><div class=\"grid\">");
        foreach (var order in report.Order)
        {
            string emphasis = confirmedCells.Any(cell => cell.Id == order.CellId) ? " risk-panel" : "";
            Add($"<section class=\"card{emphasis}\"><h3>{Link(order.CellId, order.Slot)}</h3><p><strong>{H(order.Assessment)}</strong></p>" +
                $"<p>{H(order.Guidance)}</p></section>");
        }
        Add($"</div><p class=\"callout\"><strong>Release authorization.</strong> {H(report.ReleaseAuthority)}</p></section>");

        Add("""
            <section class="panel" aria-labelledby="inputs"><h2 id="inputs" tabindex="-1">Revision identities</h2><div class="grid">
            """);
        foreach (var side in report.Sides)
        {
            Add($"<section class=\"card\"><h3>{(side.Role == "old" ? "Baseline revision" : "Proposed revision")}</h3><dl>");
            Field("Requested commit", side.ExpectedCommit);
            Field("Resolved commit", side.Commit ?? "Unavailable");
            Field("Tree", side.Tree ?? "Unavailable");
            Field("Application", $"{side.Selection.Project} · {side.Selection.Framework}");
            Field("Effective SQL", side.Selection.Procedures);
            Field("SQL inventory", side.SqlInventoryComplete ? "Complete" : "Incomplete");
            Field("Binding profile", side.BindingProfile);
            if (side.SdkQualification != null) Field("SDK qualification", side.SdkQualification);
            Add("</dl></section>");
        }
        Add("""
            </div></section>
            """);

        Add("<section class=\"panel\" aria-labelledby=\"findings\"><h2 id=\"findings\">Findings and coverage gaps</h2>");
        Add("<p class=\"note\">Verified excerpts show the pinned physical range. Literal values and comments are redacted and long ranges are shortened for display.</p>");
        var gaps = report.Gaps.ToDictionary(gap => gap.Id);
        foreach (var cell in report.Cells)
        {
            Add($"<section class=\"cell\" id=\"{H(cell.Id)}\" tabindex=\"-1\"><h3>{H(cell.Slot)} · {H(cell.Assessment)}</h3>");
            if (cell.GapIds.Length > 0)
            {
                Add("<h4>Linked gaps</h4><ul class=\"gaps\">");
                foreach (string id in cell.GapIds)
                {
                    var gap = gaps[id];
                    Add($"<li>{Link(id, $"{gap.Layer} · {gap.Code}")} <span class=\"note\">{H(gap.Subject)}</span></li>");
                }
                Add("</ul>");
            }
            var exposures = cell.Findings.Where(finding => finding.Certainty is "Confirmed" or "Potential").ToArray();
            if (exposures.Length > 0)
            {
                Add("<h4>Structural exposures</h4><ul>");
                foreach (var finding in exposures)
                    Add($"<li>{Link(finding.Id, $"{finding.Certainty} · {finding.Check} {finding.Member}")} " +
                        $"<span class=\"note\">{H(FormattableString.Invariant($"{finding.Path}:{finding.Occurrence.Line}"))}</span></li>");
                Add("</ul>");
            }
            if (cell.Findings.Length == 0) Add("<p>No rule-level observations for this pairing.</p>");
            foreach (var finding in cell.Findings)
            {
                string member = finding.Member == null ? "" : $" · {H(finding.Member)}";
                Add($"<article class=\"finding\" id=\"{H(finding.Id)}\" tabindex=\"-1\"><h4>{H(finding.Rule)} · {H(finding.Check)}{member}</h4><dl>");
                Field("Certainty", finding.Certainty);
                Field("Severity", finding.Severity ?? "—");
                Field("Procedure", finding.Procedure);
                Field("Occurrence", FormattableString.Invariant($"{finding.Method} · {finding.Path}:{finding.Occurrence.Line}:{finding.Occurrence.Column}"));
                if (finding.ExecutionId != null) Field("Execution offset", finding.ExecutionId);
                if (finding.ReaderId != null) Field("Reader origin", finding.ReaderId);
                Field("Reason", finding.Reason);
                if (finding.MissingEvidence != null) Field("Missing evidence", finding.MissingEvidence);
                Field("Attribution", finding.Attribution);
                if (finding.AttributionReason != null) Field("Attribution evidence needed", finding.AttributionReason);
                Add("</dl>");
                Add("<ul class=\"links\" aria-label=\"Source evidence\">");
                for (int i = 0; i < finding.Evidence.Length; i++)
                    Add($"<li>{Link(finding.Id + "-source-" + Number(i), finding.Evidence[i].Layer)}</li>");
                Add("</ul>");
                Add("<div class=\"evidence\">");
                for (int i = 0; i < finding.Evidence.Length; i++)
                    Evidence(finding.Evidence[i], finding.Id + "-source-" + Number(i));
                Add("</div></article>");
            }
            Add("</section>");
        }
        if (report.Gaps.Length > 0)
        {
            Add("<section class=\"panel\" aria-labelledby=\"gap-index\"><h3 id=\"gap-index\">Gap details</h3>");
            foreach (var gap in report.Gaps)
            {
                Add($"<article class=\"finding\" id=\"{H(gap.Id)}\" tabindex=\"-1\"><h4>{H(gap.Code)} · Unresolved</h4><dl>");
                Field("Affected scope", $"{gap.Layer} · {gap.Scope} · {gap.Subject}");
                Field("Revision", $"{gap.Revision.Role} · {gap.Revision.Commit ?? gap.Revision.RequestedCommit}");
                Field("Missing evidence", gap.MissingEvidence);
                Add("</dl>");
                if (gap.FindingId != null) Add($"<p>{Link(gap.FindingId, "Related finding")}</p>");
                if (gap.Evidence != null) Evidence(gap.Evidence, gap.Id + "-source");
                Add("</div></article>");
            }
            Add("</section>");
        }
        Add("</section>");
        Add("<section class=\"footer\" aria-labelledby=\"replay\"><h2 id=\"replay\">Replay</h2>");
        Add("<p>Use the same analyzer build, qualified profile and pinned revisions. Choose new output paths outside the source checkout.</p><dl>");
        Field("Repository profile", report.RepositoryKey);
        Field("Command", report.Replay);
        Field("Report schema", Number(report.SchemaVersion));
        Field("Rule set", report.RuleSet);
        Field("Core SHA-256", digest);
        Field("Analysis SHA-256", report.AnalysisSha256);
        Field("Local SHA-256", report.LocalSha256);
        Add("</dl></section></main></body></html>");
        return Encoding.UTF8.GetBytes(page.ToString());
    }
}

using SqlSentinel.Analysis;
using SqlSentinel.Web.Impact;

if (args is not [var prepared])
    throw new ArgumentException("Supply the qualified, disposable preview directory.");

var catalog = new ImpactCatalog(prepared);
var procedure = ImpactCatalog.Procedures.Single(candidate => candidate.Id == "sales.ReadOrder");
var file = catalog.OriginalFile(procedure);
var original = catalog.Read(file);
var document = catalog.Facts.Documents.Single(candidate => candidate.Methods.Length > 0);
var method = document.Methods.Select(candidate => candidate.State).Single(candidate =>
    candidate.Executions.Any(execution => execution.Procedure == procedure.Id));
var execution = method.Executions.Single();

var noSites = ImpactWorker.Evaluate(catalog, procedure, original, []);
Require(noSites.State == "no-applicable-evidence" && noSites.Sites.Length == 0 &&
    noSites.Findings.Length == 0 && noSites.Gaps.Length == 0, "No applicable evidence");
Console.WriteLine("PASS no-applicable-evidence outcome for a controlled empty execution inventory");

var unassigned = method with { Executions = [execution with { Procedure = null }] };
var unresolved = ImpactWorker.Evaluate(catalog, procedure, original, [document with { Methods = [new(unassigned)] }]);
Require(unresolved.State == "incomplete" && unresolved.Sites.Length == 0 &&
    unresolved.Findings.Any(check => check.Certainty == "Unresolved") &&
    unresolved.Gaps.Any(gap => gap.Scope == "Unassigned C# execution"), "Unassigned execution coverage");
Console.WriteLine("PASS unattributed C# execution stays visible as an unresolved coverage gap");

using var sample = ImpactCatalog.Resource("Impact.Samples.add-required-input.sql");
using var buffer = new MemoryStream();
sample.CopyTo(buffer);
var testSql = SqlContractExtractor.ExtractProcedureReplacement(catalog.Facts.Application, file,
    buffer.ToArray(), catalog.Read);
var persisting = StructuralRules.Evaluate(testSql, testSql, "new", "old", method, method,
    StructuralRules.Compare(testSql, testSql));
Require(persisting.Any(check => check.Member == "@CustomerId" && check.Certainty == "Confirmed" &&
    check.Attribution == "Persisting mismatch" && check.Change == null), "Persisting mismatch");
Console.WriteLine("PASS existing mismatch remains persisting in a separate synthetic before/after control");

var invalidLocation = execution.Site with { Span = execution.Site.Span with { Offset = -1 } };
var invalid = method with { Executions = [execution with { Site = invalidLocation }] };
try
{
    ImpactWorker.Evaluate(catalog, procedure, original, [document with { Methods = [new(invalid)] }]);
    throw new InvalidOperationException("Unverified source range was accepted.");
}
catch (InvalidDataException)
{
    Console.WriteLine("PASS unverifiable C# evidence suppresses report publication");
}

static void Require(bool condition, string scope)
{
    if (!condition)
        throw new InvalidOperationException(scope);
}

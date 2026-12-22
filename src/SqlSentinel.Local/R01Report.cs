using System.Text.Json;
using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal static class R01Report
{
    private const int SchemaVersion = 1;
    private const int RuleVersion = 1;
    private sealed record SourceIdentity(string Id, string Role, string Commit, SourceFile File);
    private sealed record ReportAnchor(string SourceId, Anchor Range);

    internal static async Task<int> Run(SnapshotSession session, string destination, CancellationToken cancellation)
    {
        var (matrix, old, proposed) = await ReleaseMatrix.RunWithBinding(session, cancellation);
        cancellation.ThrowIfCancellationRequested();
        var report = Encode(session.Manifest, matrix, old, proposed);
        Save(destination, report, cancellation);
        return matrix.Cells.Any(cell => cell.InputCheckCoverageIncomplete) ? 1 : 0;
    }

    internal static byte[] Encode(Acquisition manifest, MatrixResult matrix, BindingResult old, BindingResult proposed)
    {
        var sides = new[] { manifest.Old, manifest.New };
        var sources = sides.Where(side => side.Commit != null)
            .SelectMany(side => side.Files.Select(file => new SourceIdentity(
                Identity("source", manifest.RepositoryKey, manifest.ObjectFormat, side.Commit, file.Path,
                    file.Mode, file.Blob, file.Sha256), side.Role, side.Commit!, file)))
            .ToDictionary(source => (source.Role, source.File.Path));

        SourceIdentity ResolveSource(string role, string path) =>
            sources.TryGetValue((role, path), out var source) ? source : throw new InvalidDataException();

        SourceIdentity Source(string role, string? commit, SourceFile file)
        {
            var source = ResolveSource(role, file.Path);
            if (source.Commit != commit || source.File != file) throw new InvalidDataException();
            return source;
        }

        ReportAnchor Witness(string role, string? commit, SqlWitness witness)
        {
            if (witness.Commit != commit) throw new InvalidDataException();
            return new(Source(role, commit, witness.Source).Id, witness.Span);
        }

        var builds = new
        {
            AnalysisSha256 = TrustedProfile.Hash(typeof(OptionalInputCheck).Assembly.Location),
            LocalSha256 = TrustedProfile.Hash(typeof(R01Report).Assembly.Location)
        };
        var bindings = new[] { old, proposed }.ToDictionary(binding => binding.Role, binding =>
        {
            var side = sides.Single(side => side.Role == binding.Role);
            if (side.Commit != binding.Commit || side.Tree != binding.Tree) throw new InvalidDataException();
            var sdk = binding.Servicing;
            // The worker retains the checked SDK configuration bytes. The report keeps their fingerprints.
            var servicing = sdk == null ? null : new
            {
                sdk.Qualification, sdk.EvidenceSha256, sdk.BindingSha256, sdk.Reason, sdk.RequestedSdk,
                sdk.EffectiveSdk, sdk.Runtime, sdk.MSBuild, sdk.OriginalSha256, sdk.EffectiveSha256
            };
            return new
            {
                binding.Role, binding.Commit, binding.Tree, binding.Profile, Configuration = "Debug", Servicing = servicing,
                binding.Tools, binding.Gaps,
                Projects = binding.Projects.Select(project =>
                {
                    var inputs = new
                    {
                        project.Project, project.Framework, project.Assembly, project.ProjectReferences, project.Language,
                        project.Defines, project.Nullable, project.Output, project.Optimization, project.Platform,
                        project.WarningLevel, project.Cs1701Policy, project.Sources, project.Configs, project.Analyzers,
                        project.Metadata
                    };
                    string inputDigest = TrustedProfile.Digest(CanonicalJson.Encode(inputs));
                    return new
                    {
                        Id = Identity("compilation", manifest.RepositoryKey, binding.Commit, project.Project, project.Framework,
                            "Debug", servicing, binding.Tools, inputDigest),
                        InputSha256 = inputDigest, project.Project, project.Framework, project.Assembly, project.ProjectReferences,
                        DocumentSourceId = ResolveSource(side.Role, project.Document).Id,
                        ProviderReferences = project.Metadata.Where(reference => reference.Assembly.StartsWith(
                            "Microsoft.Data.SqlClient,", StringComparison.Ordinal)),
                        project.Diagnostics
                    };
                }).OrderBy(project => project.Project, StringComparer.Ordinal).ToArray()
            };
        });

        var cells = matrix.Cells.Select(cell =>
        {
            var app = cell.Application;
            var db = cell.Database;
            var binding = bindings[app.Role];
            string cellId = Identity("cell", manifest.RepositoryKey, cell.Slot, app, db);
            var documents = cell.Documents.Select(document =>
            {
                string sourceId = Source(app.Role, app.Commit, document.Source).Id;
                var compilation = binding.Projects.Single(project => project.Project == document.Project &&
                    project.Framework == document.Framework && project.DocumentSourceId == sourceId);
                return new
                {
                    SourceId = sourceId, CompilationId = compilation.Id,
                    Methods = document.Methods.Select(method => new
                    {
                        method.Method, Declaration = method.Declaration.Span,
                        Executions = method.Executions.Select(execution =>
                        {
                            var site = execution.Snapshot;
                            return new
                            {
                                Span = site.Site.Span, site.Provider, site.Api, site.Procedure, site.Membership,
                                site.Status, site.Reasons,
                                Checks = execution.Checks.Select(check => new
                                {
                                    Id = Identity("check", cellId, builds, RuleVersion, compilation.Id, sourceId,
                                        method.Declaration.Span, site.Site.Span, site.Procedure, check.Kind, check.Member),
                                    check.Kind, check.Member, check.Certainty, check.Severity, check.Attribution, check.Reason,
                                    Application = check.Application.Select(anchor => new ReportAnchor(sourceId, anchor.Span)),
                                    Sql = check.Sql.Select(witness => Witness(db.Role, db.Commit, witness)),
                                    Change = check.Change is not { } change ? null : new
                                    {
                                        change.Rule, change.Procedure, change.Member,
                                        OldProcedure = Witness("old", manifest.Old.Commit, change.OldProcedure),
                                        NewParameter = Witness("new", manifest.New.Commit, change.NewParameter),
                                        Default = Witness("new", manifest.New.Commit, change.Default)
                                    }
                                })
                            };
                        })
                    })
                };
            });
            return new
            {
                Id = cellId, cell.Slot, Application = app, Database = db, cell.Assessment, cell.InputCheckCoverageIncomplete,
                cell.ObservedExecutions, cell.EvaluatedExecutions, cell.Counts, cell.KnownGapCount, Documents = documents,
                Gaps = cell.Gaps.Select(gap => new
                {
                    gap.Layer, gap.Scope, gap.Subject, gap.Code, gap.Resolution, gap.BlocksInputChecks, gap.ParserCode,
                    gap.Certainty, Anchor = gap.Span == null ? null : new ReportAnchor(
                        ResolveSource(gap.Layer == "application" ? app.Role : db.Role, gap.Subject).Id, gap.Span)
                })
            };
        }).ToArray();

        byte[] core = CanonicalJson.Encode(new
        {
            SchemaVersion, Engine = builds, Rule = new { Id = "SP-004", Version = RuleVersion },
            manifest.RepositoryKey, manifest.ObjectFormat, Parser = SqlContractExtractor.Parser,
            SourceCoordinates = "Physical UTF-16 offsets and lengths, 1-based lines and columns, end exclusive",
            matrix.CheckScope, matrix.Coexistence, matrix.Limitations,
            Status = cells.Any(cell => cell.InputCheckCoverageIncomplete) ? "Incomplete" : "Completed for input checks",
            Replay = new
            {
                Command = "report-r01 REPOSITORY REPORT --sdk-servicing T05.1",
                Sides = sides.Select(side => new { side.Role, ExpectedCommit = side.Selection.Selector, side.Commit,
                    side.Tree, side.Selection.Solution, side.Selection.Project, side.Selection.Framework, side.Selection.Procedures })
            },
            Sources = sources.Values.OrderBy(source => source.Id, StringComparer.Ordinal),
            Bindings = new[] { bindings["old"], bindings["new"] },
            Sql = new[] { matrix.OldSql, matrix.NewSql }.Select(sql => new
            {
                sql.Role, sql.Commit, sql.Tree, sql.InventoryComplete, sql.Gaps,
                Documents = sql.Documents.Select(document => new
                {
                    SourceId = Source(sql.Role, sql.Commit, document.Source).Id, document.Encoding, document.BomLength
                })
            }),
            Order = cells.Where(cell => cell.Slot is "DB-first" or "App-first")
                .Select(cell => new { CellId = cell.Id, cell.Slot, cell.Assessment, cell.InputCheckCoverageIncomplete,
                    Implication = cell.Assessment switch
                    {
                        "Confirmed mismatch" => "This intermediate pairing exposes a structural mismatch at an observed call if reached.",
                        "Compatible for evaluated checks" => "The evaluated input checks found no mismatch in this intermediate pairing.",
                        _ => "Available evidence leaves this intermediate pairing uncertain."
                    }
                }),
            Cells = cells
        });
        using var payload = JsonDocument.Parse(core);
        return CanonicalJson.Encode(new { Core = payload.RootElement, CoreSha256 = TrustedProfile.Digest(core) });
    }

    private static string Identity(params object?[] parts) => TrustedProfile.Digest(CanonicalJson.Encode(parts));

    internal static string ValidateDestination(string repository, string destination)
    {
        var file = new FileInfo(destination);
        string relative = Path.GetRelativePath(Path.GetFullPath(repository), file.FullName);
        if (relative == "." || (!Path.IsPathRooted(relative) && !relative.StartsWith("../", StringComparison.Ordinal)) ||
            Path.Exists(file.FullName) || file.LinkTarget != null)
            throw new IOException();
        for (var directory = file.Directory; directory != null; directory = directory.Parent)
            if (!directory.Exists || directory.LinkTarget != null) throw new IOException();
        return file.FullName;
    }

    internal static void Save(string destination, byte[] report, CancellationToken cancellation)
    {
        if (!OperatingSystem.IsLinux()) throw new IOException();
        string temporary = Path.Combine(Path.GetDirectoryName(destination)!, Path.GetRandomFileName());
        using (var stream = new FileStream(temporary, new FileStreamOptions
        {
            Mode = FileMode.CreateNew, Access = FileAccess.Write, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        }))
        {
            try
            {
                stream.Write(report);
                stream.Flush(flushToDisk: true);
                stream.Dispose();
                cancellation.ThrowIfCancellationRequested();
                File.Move(temporary, destination);
            }
            finally { File.Delete(temporary); }
        }
    }
}

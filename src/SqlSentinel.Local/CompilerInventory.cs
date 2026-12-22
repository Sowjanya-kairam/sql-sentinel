using System.Reflection;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using SqlSentinel.Analysis;
using static SqlSentinel.Local.TrustedProfile;

namespace SqlSentinel.Local;

internal static class CompilerInventory
{
    private static string Logical(string file)
    {
        string path = Path.GetFullPath(file);
        foreach (var prefix in new[] { "source", "artifacts", "packages", DotnetRoot })
        {
            string root = Path.GetFullPath(prefix) + "/";
            if (path.StartsWith(root, StringComparison.Ordinal))
                return (prefix == "source" ? "" : Path.GetFileName(prefix) + "/") + path[root.Length..];
        }
        throw new InvalidDataException();
    }

    private static Asset Describe(string path) => new(Logical(path), Hash(path));

    private static Asset Config(string file)
    {
        var path = Logical(file);
        if (!path.EndsWith(".GeneratedMSBuildEditorConfig.editorconfig", StringComparison.Ordinal)) return Describe(file);
        // ProjectDir is a physical path. Keep all other settings in the comparable fingerprint.
        string config = File.ReadAllText(file).Replace(Path.GetFullPath("source") + "/", "source/", StringComparison.Ordinal);
        return new(path, Digest(System.Text.Encoding.UTF8.GetBytes(config)));
    }

    private static CompilerIssue[] Diagnostics(CSharpCompilation compilation)
    {
        using var output = new MemoryStream();
        return compilation.Emit(output).Diagnostics.Where(d => d.Severity >= DiagnosticSeverity.Warning)
            .Select(d => new CompilerIssue("emit", d.Id, d.Severity.ToString(),
                d.Location.SourceTree is { } tree ? Logical(tree.FilePath) : null,
                d.Location.SourceTree is { } source ? Anchor.From(source.GetText(), d.Location.SourceSpan) : null))
            .OrderBy(d => d.Document, StringComparer.Ordinal).ThenBy(d => d.Span?.Offset).ThenBy(d => d.Id, StringComparer.Ordinal).ToArray();
    }

    internal static BoundProject Read(Project project, CSharpCompilation compilation, HashSet<string> assets,
        string sdk, BindingWorker.Control? verify, bool recover, bool fourRules)
    {
        string directory = Path.GetDirectoryName(project.FilePath!)!;
        string capture = Directory.GetFiles("artifacts/obj/" + project.Name, "compiler.txt", SearchOption.AllDirectories).Single();
        var csc = CSharpCommandLineParser.Default.Parse(File.ReadAllLines(capture), directory, sdk, null);
        var parse = (CSharpParseOptions)project.ParseOptions!;
        var options = compilation.Options;
        if (csc.Errors.Any(d => d.Severity == DiagnosticSeverity.Error) ||
            !parse.PreprocessorSymbolNames.Order().SequenceEqual(csc.ParseOptions.PreprocessorSymbolNames.Order()) ||
            !parse.PreprocessorSymbolNames.Contains("NET10_0") || parse.LanguageVersion != csc.ParseOptions.LanguageVersion ||
            options.OutputKind != csc.CompilationOptions.OutputKind || options.Platform != csc.CompilationOptions.Platform ||
            options.NullableContextOptions != csc.CompilationOptions.NullableContextOptions ||
            options.OptimizationLevel != csc.CompilationOptions.OptimizationLevel || project.AdditionalDocuments.Any())
            throw new InvalidDataException("options");

        var sources = compilation.SyntaxTrees.Select(t => Describe(t.FilePath)).ToArray();
        if (!sources.Select(f => f.Path).SequenceEqual(csc.SourceFiles.Select(f => Logical(f.Path))) ||
            compilation.SyntaxTrees.Any(t => t.GetText().ToString() != File.ReadAllText(t.FilePath)))
            throw new InvalidDataException("sources");
        var source = compilation.SyntaxTrees.Single(t => Logical(t.FilePath).StartsWith("src/", StringComparison.Ordinal));
        if (sources.Any(s => s.Path != Logical(source.FilePath) && (!s.Path.StartsWith("artifacts/obj/" + project.Name + "/",
            StringComparison.Ordinal) || !(s.Path.EndsWith(".AssemblyInfo.cs") || s.Path.EndsWith(".AssemblyAttributes.cs")))))
            throw new InvalidDataException("generated");
        var metadata = compilation.References.OfType<PortableExecutableReference>().ToArray();
        var paths = metadata.Select(r => r.FilePath!).ToList();
        if (!assets.SetEquals(paths.Where(p => Logical(p).StartsWith("packages/", StringComparison.Ordinal))))
            throw new InvalidDataException("package-assets");
        var captured = csc.MetadataReferences.Select(r => Path.GetFullPath(r.Reference, directory)).ToArray();
        var edges = compilation.References.OfType<CompilationReference>().ToArray();
        if (Logical(project.FilePath!) == App)
        {
            var built = captured.Single(p => p.EndsWith("/OrderFlow.Data.dll", StringComparison.Ordinal));
            if (!Logical(built).StartsWith("artifacts/obj/OrderFlow.Data/", StringComparison.Ordinal) ||
                AssemblyName.GetAssemblyName(built).FullName != edges.Single().Compilation.Assembly.Identity.ToString())
                throw new InvalidDataException("edge");
            paths.Add(built);
        }
        else if (edges.Length != 0) throw new InvalidDataException("edge");
        if (!paths.Order(StringComparer.Ordinal).SequenceEqual(captured.Order(StringComparer.Ordinal)))
            throw new InvalidDataException("references");
        var references = metadata.Select(r => new ReferenceAsset(Describe(r.FilePath!),
            compilation.GetAssemblyOrModuleSymbol(r)!.ToDisplayString(), r.Properties.Aliases.ToArray(),
            r.Properties.EmbedInteropTypes)).ToArray();
        var provider = metadata.Single(r => assets.Contains(r.FilePath!) &&
            Path.GetFileName(r.FilePath) == "Microsoft.Data.SqlClient.dll");
        var sites = SemanticBinding.Inspect(compilation, source, provider);
        var specific = options.SpecificDiagnosticOptions;
        var visible = compilation.WithOptions(options.WithSpecificDiagnosticOptions(
            specific.SetItem("CS1701", ReportDiagnostic.Warn).SetItem("CS1702", ReportDiagnostic.Warn)));
        var probe = Diagnostics(visible);
        if (!sites.Select(s => (s.Signature, s.Assembly)).SequenceEqual(
            SemanticBinding.Inspect(visible, source, provider).Select(s => (s.Signature, s.Assembly))))
            throw new InvalidDataException("warning-probe");
        verify?.Invoke(compilation, source, provider);
        var configs = project.AnalyzerConfigDocuments.Select(d => Config(d.FilePath!)).OrderBy(a => a.Path, StringComparer.Ordinal).ToArray();
        var analyzers = project.AnalyzerReferences.Select(a => Describe(a.FullPath!)).OrderBy(a => a.Path, StringComparer.Ordinal).ToArray();
        return new(Logical(project.FilePath!), compilation.Assembly.Identity.ToString(), Target,
            edges.Select(e => e.Compilation.Assembly.Identity.ToString()).ToArray(), parse.LanguageVersion.ToString(),
            parse.PreprocessorSymbolNames.Order(StringComparer.Ordinal).ToArray(), options.NullableContextOptions.ToString(),
            options.OutputKind.ToString(), options.OptimizationLevel.ToString(), options.Platform.ToString(), options.WarningLevel,
            specific.GetValueOrDefault("CS1701").ToString(), sources, configs, analyzers, references, Logical(source.FilePath),
            sites, Diagnostics(compilation), probe)
        {
            ExecutionState = recover ? ExecutionRecovery.Inspect(compilation, source, provider, fourRules) : null
        };
    }
}

# Third-party notices

The [SQL Sentinel MIT license](LICENSE) covers creator-owned SQL Sentinel source and associated documentation. Third-party components retain their own copyright, licenses and notices. Keep the applicable copyright and permission notices with redistributed copies or substantial portions. Preserve each supplier's additional notices and follow any terms that apply to the components those notices identify.

**RC1** below covers the standalone CLI and the exact frozen RC1 archive included in Web Preview. **Web** means files in the separate Web runtime outside that nested archive. The archives carry the original `notices/runtime-packages.csv` and `notices/web-runtime-packages.csv` inventories, respectively. RC1's inventory identifies the supplying NuGet archive. The BuildHost table below identifies the underlying components when Roslyn's archive supplies another package's DLL. Keep this file, `docs/release/licenses/`, and the bundled `notices/` directories with any redistribution. If redistributing the frozen RC1 ZIP extracted from Web Preview, accompany it with the supplemental notices from the outer ZIP.

## Direct and transitive NuGet packages

Each row is MIT. The authors column records upstream copyright attribution, with the package author named when different. Existing archive notices remain at their original paths. Paths under `notices/<package>/<version>/` belong to frozen RC1, and paths under `notices/<package>/` without a version belong to the outer Web publish.

| Component | Version | Where | Authors or copyright attribution | License and notices |
| --- | --- | --- | --- | --- |
| Humanizer.Core | 2.14.1 | RC1 | .NET Foundation and Contributors. Package authors Mehdi Khalili and Claire Novotny | [Humanizer MIT](docs/release/licenses/Humanizer.LICENSE.txt) |
| Microsoft.Build.Locator | 1.11.2 | RC1 | Microsoft Corporation | [MSBuild Locator MIT](docs/release/licenses/MSBuildLocator-1.11.2.LICENSE.txt) |
| Microsoft.CodeAnalysis.CSharp | 5.0.0 | RC1, Web | .NET Foundation and Contributors. Package attribution Microsoft Corporation | [Roslyn MIT](docs/release/licenses/Roslyn.LICENSE.txt) and the package's bundled `ThirdPartyNotices.rtf` |
| Microsoft.CodeAnalysis.CSharp.Workspaces | 5.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Roslyn MIT and the package's bundled `ThirdPartyNotices.rtf` |
| Microsoft.CodeAnalysis.Common | 5.0.0 | RC1, Web | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Roslyn MIT and the package's bundled `ThirdPartyNotices.rtf` |
| Microsoft.CodeAnalysis.Workspaces.Common | 5.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Roslyn MIT and the package's bundled `ThirdPartyNotices.rtf` |
| Microsoft.CodeAnalysis.Workspaces.MSBuild | 5.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Roslyn MIT and the package's bundled `ThirdPartyNotices.rtf`. See the BuildHost inventory below |
| Microsoft.Extensions.DependencyInjection | 9.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Package `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` |
| Microsoft.Extensions.DependencyInjection.Abstractions | 10.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | [.NET runtime MIT](docs/release/licenses/dotnet-runtime-10.0.0.LICENSE.txt) and package `THIRD-PARTY-NOTICES.TXT` |
| Microsoft.Extensions.Logging | 9.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Package `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` |
| Microsoft.Extensions.Logging.Abstractions | 10.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | .NET runtime MIT and package `THIRD-PARTY-NOTICES.TXT` |
| Microsoft.Extensions.Options | 9.0.21 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Package `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` |
| Microsoft.Extensions.Primitives | 9.0.21 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Package `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` |
| Microsoft.SqlServer.TransactSql.ScriptDom | 180.154.0 | RC1, Web | Microsoft Corporation | [SqlScriptDOM MIT](docs/release/licenses/SqlScriptDOM.LICENSE.txt) and [Microsoft's third-party notice](docs/release/licenses/SqlScriptDOM.NOTICE.txt), obtained from the public upstream source. See the ANTLR entry below |
| Microsoft.VisualStudio.SolutionPersistence | 1.0.52 | RC1 | Microsoft Corporation | [SolutionPersistence MIT](docs/release/licenses/SolutionPersistence.LICENSE.txt) and package `NOTICE` |
| Newtonsoft.Json | 13.0.3 | RC1 | James Newton-King, 2008 | Package `LICENSE.md`, including for the two BuildHost copies |
| System.Composition.AttributedModel | 9.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Package `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` |
| System.Composition.Convention | 9.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Package `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` |
| System.Composition.Hosting | 9.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Package `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` |
| System.Composition.Runtime | 9.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Package `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` |
| System.Composition.TypedParts | 9.0.0 | RC1 | .NET Foundation and Contributors. Package attribution Microsoft Corporation | Package `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` |

## Components inside Roslyn's BuildHost payload

The directories `runtime/BuildHost-net472/` and `runtime/BuildHost-netcore/` come from `Microsoft.CodeAnalysis.Workspaces.MSBuild` 5.0.0. They contain the Roslyn host, its generated configuration and satellite assemblies, and the separate MIT components below. Package attribution for Microsoft dependencies is Microsoft Corporation. The .NET license texts also credit .NET Foundation and Contributors.

| Underlying component | Version | BuildHost | License and existing or supplemental notices |
| --- | --- | --- | --- |
| Microsoft.CodeAnalysis.Workspaces.MSBuild.BuildHost | 5.0.0-2.25567.12 | Both | Roslyn MIT and the parent package's `ThirdPartyNotices.rtf` |
| Microsoft.Build.Locator | 1.10.2 | Both | [MSBuild Locator MIT](docs/release/licenses/MSBuildLocator-1.10.2.LICENSE.txt) |
| Microsoft.IO.Redist | 6.1.0 | .NET Framework | [.NET maintenance packages MIT](docs/release/licenses/dotnet-maintenance-packages.LICENSE.txt) |
| Newtonsoft.Json | 13.0.3 | Both | James Newton-King, 2008. Existing RC1 `notices/Newtonsoft.Json/13.0.3/LICENSE.md` |
| System.Buffers | 4.6.0 | .NET Framework | .NET maintenance packages MIT |
| System.Collections.Immutable | 9.0.0 | Both | [Package MIT](docs/release/licenses/System.Collections.Immutable.LICENSE.TXT) and [package third-party notices](docs/release/licenses/System.Collections.Immutable.THIRD-PARTY-NOTICES.TXT) |
| System.CommandLine | 2.0.0-rtm.25509.106 | Both | [MIT from the .NET source revision recorded by the package](docs/release/licenses/System.CommandLine.LICENSE.txt) |
| System.Memory | 4.6.0 | .NET Framework | .NET maintenance packages MIT |
| System.Numerics.Vectors | 4.6.0 | .NET Framework | .NET maintenance packages MIT |
| System.Runtime.CompilerServices.Unsafe | 6.1.0 | .NET Framework | .NET maintenance packages MIT |
| System.Threading.Tasks.Extensions | 4.6.0 | .NET Framework | .NET maintenance packages MIT |

## Incorporated components and generated assets

| Component | Where | Attribution and terms |
| --- | --- | --- |
| ANTLR 2 runtime and parser material incorporated by ScriptDom | RC1, Web | Terence Parr, 1989–2004, with University of San Francisco and jGuru.com acknowledged. Microsoft reproduces ANTLR's public-domain statement and requests credit and preservation of source headers in [its ScriptDom notice](docs/release/licenses/SqlScriptDOM.NOTICE.txt). The embedded runtime types were observed in the shipped DLL. The exact embedded ANTLR minor version and the package's unpublished source revision remain unverified. |
| .NET Linux x64 apphost | RC1 | Apphost template from Ubuntu `dotnet-apphost-pack-10.0` version `10.0.16-0ubuntu1~24.04.1`, with the SDK's managed DLL binding. The existing `notices/dotnet/LICENSE.txt` and `ThirdPartyNotices.txt` come from that qualified .NET installation. Ubuntu calls the upstream MIT terms Expat and credits .NET Foundation and Contributors and Microsoft Corporation. The native system libraries named by the ELF binary are obtained from the host. |
| SQL Sentinel source, assemblies, symbols, setup scripts, Web CSS/JavaScript, generated Razor and endpoint/configuration records, gzip/Brotli asset variants, and synthetic HTML/JSON outputs | As applicable to each archive | Project source and product output from the recorded build and replays. The Web assets use browser/system fonts. No separate font, image library, browser, or third-party front-end bundle is shipped. Terms for dependencies already incorporated in their own shipped binaries are documented above. |

The SDK, shared .NET/ASP.NET Core framework, developer build tools, and 24 worker cache archives (including the SqlClient provider and its dependencies) are separate installation inputs. The SQL/C# fixture packages carry source and project locks. The licenses for software and data obtained separately continue to apply to those materials.

## License text sources

- [Humanizer](https://github.com/Humanizr/Humanizer/blob/3ebc38de585fc641a04b0e78ed69468453b0f8a1/LICENSE), [MSBuild Locator 1.10.2](https://github.com/microsoft/MSBuildLocator/blob/694ff392b2dcf6ac58fe865afd1c982eb9449014/LICENSE), [MSBuild Locator 1.11.2](https://github.com/microsoft/MSBuildLocator/blob/89a9d0858a83930f5066e4fa0bf0d154e24095d7/LICENSE), [Roslyn](https://github.com/dotnet/roslyn/blob/6c4a46a31302167b425d5e0a31ea83c9a9aa1d09/License.txt), and [SolutionPersistence](https://github.com/microsoft/vs-solutionpersistence/blob/19c3ca7dc997dba2b3a86f6c666e9f717f34c8fe/LICENSE)
- [.NET runtime](https://github.com/dotnet/dotnet/blob/b0f34d51fccc69fd334253924abd8d6853fad7aa/src/runtime/LICENSE.TXT), [.NET maintenance packages](https://github.com/dotnet/maintenance-packages/blob/d0c2a5a83211e271826172a6b0510c25a52dbd53/LICENSE), [.NET source for the System.CommandLine package](https://github.com/dotnet/dotnet/blob/f448387a0e80f2fdeaec2d2f99ace7284fe37aac/LICENSE.TXT), and [System.Collections.Immutable 9.0.0](https://www.nuget.org/packages/System.Collections.Immutable/9.0.0)
- [ScriptDom 180.154.0 package](https://www.nuget.org/packages/Microsoft.SqlServer.TransactSql.ScriptDom/180.154.0), [Microsoft's public ScriptDom MIT text](https://raw.githubusercontent.com/microsoft/SqlScriptDOM/3ea69b6fc1ed76b63eca6df868f3d1347b92e9fb/LICENSE), and [ScriptDom ANTLR 2 notice](https://raw.githubusercontent.com/microsoft/SqlScriptDOM/3ea69b6fc1ed76b63eca6df868f3d1347b92e9fb/NOTICE.txt)

# Third-party materials in the RC1 review bundle

The runtime uses binaries supplied by pinned NuGet archives and the qualified Ubuntu .NET build. The package locks fix build versions and content hashes. The release bundle's `notices/runtime-packages.csv` maps each redistributed NuGet runtime file to packages whose archive members have identical bytes, and records the MIT expressions declared by those packages. The `notices/` tree carries the license and notice files found in those exact archives, plus the .NET license and third-party notices from the qualified installation for the .NET apphost.

The Ubuntu SDK and runtime and the 24 worker prerequisite archives are obtained separately. The review bundle does not redistribute those archives or the SDK/runtime. The only embedded Git bundle is the pinned two-revision synthetic OrderFlow R01 fixture used by the documented replay.

This inventory documents provenance and observed upstream license metadata. The project license, attribution for dependencies whose archive supplies no standalone license or notice, and permission to distribute the final bundle remain for creator approval before release.

The publication projection adds the [project MIT license](../../LICENSE) and [redistribution notices](../../THIRD-PARTY-NOTICES.md). This earlier RC1 review remains a description of the original package.

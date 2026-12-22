# Install and replay frozen RC1

RC1 is a framework-dependent Debug build. Candidate source commit is `d05e724e2bd5786c3a01d67fd2ebc4ba0c2c68df`, tree `ad07644d6e1e933c603ac8ca5557a24f69ca30c0`. The separate qualified clean host reproduced all 66 source fingerprints and all 153 runtime fingerprints. The packaged source includes exactly the frozen inputs needed to repeat the build. Extract outside any Git checkout so the source archive build uses the recorded revision.

## Verify and qualify

Obtain the approved release ZIP and its SHA-256 from the release owner. Verify the ZIP before extracting it into a new directory. Run from the extracted root. `SHA256SUMS` covers the payload. The separate input and artifact manifests identify the frozen candidate bytes.

```bash
set -eu
umask 077
export TMPDIR=/tmp LC_ALL=C DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_OPTIONAL_LOCKS=0 GIT_ALLOW_PROTOCOL=file
sha256sum -c SHA256SUMS
sha256sum -c docs/release/inputs.sha256
(cd runtime && sha256sum -c ../docs/release/artifacts.sha256)
python3 -B scripts/verify-workflow.py toolchain --servicing T05.1
scratch=$(mktemp -d /tmp/sql-sentinel-rc1.XXXXXXXX)
dotnet_path=/usr/lib/dotnet/dotnet
local_cli="$PWD/runtime/SqlSentinel.Local.dll"
```

Use an ordinary Ubuntu 24.04.5 LTS x64 installation with the qualified Ubuntu .NET installation at `/usr/lib/dotnet` (SDK 10.0.116, runtime 10.0.16, MSBuild 18.0.38.57010), Git, Python 3, Bash, GNU coreutils, procfs, `libseccomp.so.2`, `lsb_release`, `dpkg` and `dpkg-query`. The exact Ubuntu package versions are recorded in `evidence/implementation/T05.1/system.txt`. Obtain them from signed Ubuntu archives. Stop if toolchain qualification fails.

Populate the standard NuGet cache from an authorized copy of the verified archives, or seed it from NuGet.org before offline replay. Use the normal layout `lowercase-package-id/version/lowercase-package-id.version.nupkg`. The three `packages.lock.json` files specify build versions and content hashes. `src/SqlSentinel.Local/OrderFlowProfile.json` lists 24 raw worker archive hashes used by both profiles. A cache seeded from the build lock alone can lack worker archives.

For an online seed with approval to retrieve public packages, use the prepared source archive and a separate fresh copy so generated files do not affect the optional locked build below. Pass NuGet.org explicitly to the seed restore, then retrieve every worker archive listed in the profile from the NuGet package content endpoint and verify its raw SHA-512 before use. The qualified worker independently checks all 24. [NuGet package content documentation](https://learn.microsoft.com/en-us/nuget/api/package-base-address-resource)

```bash
mkdir "$scratch/seed-source"
while IFS= read -r entry; do
    path=${entry#*  }
    install -D "$path" "$scratch/seed-source/$path"
done < docs/release/inputs.sha256
(
    cd "$scratch/seed-source"
    export DOTNET_CLI_HOME="$scratch/seed-cli" NUGET_HTTP_CACHE_PATH="$scratch/seed-http"
    export NUGET_PACKAGES="$HOME/.nuget/packages"
    "$dotnet_path" restore SqlSentinel.slnx --locked-mode --configfile experiments/q2-qualification/NuGet.Config \
        --source https://api.nuget.org/v3/index.json -p:NuGetAudit=false
)
python3 -B docs/release/seed-worker-cache.py
```

## Optional locked build

The supplied runtime already matches the frozen artifact manifest. To reproduce it from the bundled source, run this from the extracted root after qualification. The separate archive provenance target reproduces the SDK-generated source embedding normally supplied by the checkout build.

```bash
candidate=d05e724e2bd5786c3a01d67fd2ebc4ba0c2c68df
test -z "$(find src tests -type d \( -name bin -o -name obj \) -print)"
cp docs/release/archive-provenance.targets "$scratch/archive-provenance.targets"
(
    export DOTNET_CLI_HOME="$scratch/build-cli" NUGET_PACKAGES="$scratch/build-packages"
    export NUGET_HTTP_CACHE_PATH="$scratch/build-http"
    "$dotnet_path" restore SqlSentinel.slnx --locked-mode --configfile experiments/q2-qualification/NuGet.Config \
        --source "$HOME/.nuget/packages" -p:NuGetAudit=false
    "$dotnet_path" build SqlSentinel.slnx --no-restore -p:PathMap="$PWD=/_/sql-sentinel" \
        -p:SourceRevisionId="$candidate" -p:CustomAfterMicrosoftCommonTargets="$scratch/archive-provenance.targets"
)
(
    cd src/SqlSentinel.Local/bin/Debug/net10.0
    find . -type f -print0 | sort -z | xargs -0 sha256sum
) > "$scratch/rebuilt-artifacts.sha256"
cmp docs/release/artifacts.sha256 "$scratch/rebuilt-artifacts.sha256"
local_cli="$PWD/src/SqlSentinel.Local/bin/Debug/net10.0/SqlSentinel.Local.dll"
```

## Generate and inspect reports

Use a fresh scratch directory per walkthrough. Keep `TMPDIR=/tmp` and write exports outside input repositories. Leave one qualified run at a time when measuring scratch or worker cleanup.

```bash
python3 -B reference/orderflow-consolidated/materialize.py "$scratch/pair"
git -c init.defaultBranch=workspace init --quiet --template= --object-format=sha1 "$scratch/r01"
git -C "$scratch/r01" fetch --quiet --no-tags \
    "$PWD/reference/orderflow-r01/orderflow-r01.bundle" refs/heads/main:refs/heads/main

for run in first replay; do
    "$dotnet_path" "$local_cli" report-consolidated "$scratch/pair/orderflow" \
        "$scratch/consolidated-$run.json" "$scratch/consolidated-$run.html"
    "$dotnet_path" "$local_cli" dashboard-r01 "$scratch/r01" \
        "$scratch/r01-$run.json" "$scratch/r01-$run.html" --sdk-servicing T05.1
done
for pair in consolidated r01; do
    for format in json html; do
        cmp "$scratch/$pair-first.$format" "$scratch/$pair-replay.$format"
        cmp "$scratch/$pair-first.$format" "demo/$pair.$format"
    done
done

git -c init.defaultBranch=workspace init --quiet --template= --object-format=sha1 "$scratch/old-only"
git -C "$scratch/old-only" fetch --quiet --no-tags \
    "$scratch/pair/orderflow" 4c0856dc0f3f930997b7921ae29ee22199e799cd:refs/heads/main
missing_exit=0
"$dotnet_path" "$local_cli" report-consolidated "$scratch/old-only" \
    "$scratch/missing.json" "$scratch/missing.html" || missing_exit=$?
test "$missing_exit" -eq 1
cmp "$scratch/missing.json" demo/missing.json
cmp "$scratch/missing.html" demo/missing.html
```

| Report | Canonical core SHA-256 |
| --- | --- |
| Consolidated OrderFlow | `fe4af3e50f14063d54e8aeb21454163d1f4bd24c9e07d5bffaca16848e7e015d` |
| OrderFlow R01 | `e126e9cadcf914b5a532f67c608eaecd83d4d03a63cc1e2dcd6be717c96c606f` |
| Missing proposed revision | `ea774b089b721ba6c873ff9f396b99566523b6db7fef1e122adc5d1918c3091c` |

Open the consolidated HTML, visit both intermediate cells, and follow a C# and a SQL anchor. Compare the exact paths, ranges and revisions with JSON. Open the missing-revision report and follow a visible gap. Try keyboard navigation and print preview. Record a test or rollout prerequisite based on the evidence, for example an old-app/new-DB regression at `sales.ReadOrder`. A human release authority decides whether to proceed.

Exit `0` completes scoped analysis. Exit `1` reports incomplete coverage with exports. Exit `2` indicates invalid invocation or export failure. Exit `130` indicates cancellation.

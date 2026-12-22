"""Read-only parent Git checks and trusted local verification. Run with python3 -B."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import runpy
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence/implementation"
DOTNET = "/usr/lib/dotnet/dotnet"
RECEIPT = ROOT / "src/SqlSentinel.Local/OrderFlowServicing.json"
SUITES = {"ingestion": [], "sql-contracts": ["--sql-contracts"],
          "binding": ["--binding"], "execution-state": ["--execution-state"]}
GIT_ENV = {**os.environ, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
           "GIT_OPTIONAL_LOCKS": "0"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(*args, cwd=ROOT, env=GIT_ENV):
    return subprocess.check_output(["git", *args], cwd=cwd, env=env)


def execute(*args, cwd=ROOT, env=None):
    print("+", shlex.join(map(str, args)), flush=True)
    subprocess.run(args, cwd=cwd, env=env, check=True)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def paths(data):
    return set(data.decode().split("\0")[:-1])


def inventory(file):
    entries = file.read_text().splitlines()
    for entry in entries:
        path = PurePosixPath(entry)
        require(entry and entry == entry.strip() and path.as_posix() == entry and not path.is_absolute()
                and all(part not in (".", "..", ".git") for part in path.parts),
                f"Invalid allowlist path {entry!r}")
    require(entries and len(entries) == len(set(entries)), "Empty or duplicate allowlist")
    return set(entries)


def touched():
    return (paths(git("diff", "--no-renames", "--name-only", "-z"))
            | paths(git("diff", "--cached", "--no-renames", "--name-only", "-z"))
            | paths(git("ls-files", "--others", "--exclude-standard", "-z")))


def exact(actual, expected):
    require(actual == expected, f"Path mismatch. Missing {sorted(expected - actual)!r}. "
            f"Unexpected {sorted(actual - expected)!r}.")


def head(branch, revision):
    require(git("branch", "--show-current").decode().strip() == branch, f"Expected branch {branch}")
    require(git("rev-parse", "HEAD").decode().strip() == revision, f"Expected full HEAD {revision}")


def check_staged(allowlist):
    exact(touched(), allowlist)
    exact(paths(git("diff", "--cached", "--no-renames", "--name-only", "-z")), allowlist)
    require(not git("diff", "--name-only", "-z"), "Unstaged changes remain")
    for name in sorted(allowlist):
        parts = PurePosixPath(name).parts
        require(not set(parts) & {"bin", "obj", ".nuget", "node_modules", ".dotnet", "artifacts"}
                and parts[:2] != ("evidence", "private"), f"Excluded path {name!r}")
        entry = git("--literal-pathspecs", "ls-files", "--stage", "--", name)
        require(not entry or (len(entry.splitlines()) == 1 and
                             entry.split(b" ", 1)[0] in (b"100644", b"100755")),
                f"Non-regular index entry (symlink or gitlink) {name!r}")
    require(all(not line.startswith(b"-\t") for line in git("diff", "--cached", "--numstat").splitlines()),
            "Binary staged diff requires separate review")
    execute("git", "diff", "--cached", "--check")


def history(revision):
    # The archived verifier expects main, an unchanged HEAD and an empty index.
    module = runpy.run_path(str(EVIDENCE / "T01/verify.py"))
    verify = module["verify_preservation"]
    verify.__globals__["BASELINE"] = revision
    verify()

    record = EVIDENCE / "T01"
    pin = json.loads((record / "pinned-revisions.json").read_bytes())
    bundle = ROOT / pin["bundle"]["path"]
    require(bundle.is_file() and not bundle.is_symlink(), "T01 bundle must be a regular file")
    require(digest(bundle.read_bytes()) == pin["bundle"]["sha256"], "T01 bundle SHA-256 mismatch")
    files = module["verify_drafts"](module["DRAFT"])
    env = {**GIT_ENV, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    with tempfile.TemporaryDirectory(prefix="sql-sentinel-verify-") as scratch:
        execute("git", "init", "--quiet", "--template=", cwd=scratch, env=env)
        execute("git", "fetch", "--quiet", "--no-tags", str(bundle),
                "refs/heads/main:refs/heads/main", cwd=scratch, env=env)
        module["verify_commits"](Path(scratch), pin["old"]["commit"], pin["new"]["commit"], files)
        for role in ("old", "new"):
            tree = git("rev-parse", pin[role]["commit"] + "^{tree}", cwd=scratch, env=env).decode().strip()
            require(tree == pin[role]["tree"], f"T01 {role} tree mismatch")
    execute(sys.executable, "-B", EVIDENCE / "T05.2/recheck.py")


def toolchain(authorization):
    receipt = json.loads(RECEIPT.read_bytes())
    require(authorization == receipt["qualification"], "Explicit qualified servicing identifier required")
    system = (EVIDENCE / receipt["qualification"] / "system.txt").read_text()
    architecture = system.split("$ uname -m\n", 1)[1].splitlines()[0]
    distro = system.split("$ lsb_release -ds\n", 1)[1].splitlines()[0]
    require(platform.machine() == architecture and subprocess.check_output(["lsb_release", "-ds"]).decode().strip() == distro,
            "Host differs from servicing qualification")
    packages = dict(re.findall(r" upgrade ([^:\s]+):\S+ \S+ (\S+)$", system, re.MULTILINE))
    require(packages, "No qualified package inventory")
    for name, version in packages.items():
        installed = subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", name]).decode()
        require(installed == version, f"{name} installed {installed}, qualified {version}")
    require(not subprocess.check_output(["dpkg", "--verify", *packages]), "Package integrity mismatch")
    for name, expected in receipt["tools"].items():
        require(digest((Path(DOTNET).parent / name).read_bytes()) == expected, f"Tool SHA-256 mismatch for {name}")
    for args, field in [(["--version"], "effectiveSdk"), (["msbuild", "-nologo", "-version"], "msBuild")]:
        actual = subprocess.check_output([DOTNET, *args], cwd=ROOT).decode().strip()
        require(actual == receipt[field], f"{field} observed {actual}, qualified {receipt[field]}")
    require(f"Microsoft.NETCore.App {receipt['runtime']} " in
            subprocess.check_output([DOTNET, "--list-runtimes"], cwd=ROOT).decode(), "Qualified runtime missing")


def regress(args):
    toolchain(args.servicing)
    execute(DOTNET, "restore", "SqlSentinel.slnx", "--locked-mode", "--configfile",
            "experiments/q2-qualification/NuGet.Config")
    execute(DOTNET, "build", "SqlSentinel.slnx", "--no-restore")
    for suite in dict.fromkeys(args.suites):
        switches = ["--sdk-servicing", args.servicing] if suite in ("binding", "execution-state") else []
        execute(DOTNET, "tests/SqlSentinel.Verification/bin/Debug/net10.0/SqlSentinel.Verification.dll",
                *SUITES[suite], *switches)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    kinds = parser.add_subparsers(dest="check", required=True)
    for check in ("start", "history", "finish"):
        command = kinds.add_parser(check)
        command.add_argument("branch")
        command.add_argument("revision")
    for check in ("inventory", "staged"):
        kinds.add_parser(check).add_argument("allowlist", type=Path)
    kinds.add_parser("toolchain").add_argument("--servicing", required=True)
    regression = kinds.add_parser("regress")
    regression.add_argument("--servicing", required=True)
    regression.add_argument("suites", nargs="+", choices=SUITES)
    args = parser.parse_args()
    if args.check in ("start", "history", "finish"):
        head(args.branch, args.revision)
    if args.check in ("start", "finish"):
        exact(touched(), set())
        if args.check == "finish":
            execute("git", "status", "--short", "--branch", "--ignored=matching")
    elif args.check == "history":
        history(args.revision)
    elif args.check == "inventory":
        exact(touched(), inventory(args.allowlist))
    elif args.check == "staged":
        check_staged(inventory(args.allowlist))
    elif args.check == "toolchain":
        toolchain(args.servicing)
    else:
        regress(args)
    print(f"PASS {args.check}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError, subprocess.CalledProcessError) as error:
        sys.exit(f"Verification failed: {error}")

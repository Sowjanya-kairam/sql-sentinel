"""Reconstruct the frozen synthetic Git objects in a fresh disposable repository."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
R01 = ROOT / "evidence/implementation/T01/pinned-revisions.json"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1",
       "GIT_OPTIONAL_LOCKS": "0", "GIT_ALLOW_PROTOCOL": "file",
       "GIT_TERMINAL_PROMPT": "0"}
INHERITED = (".gitattributes", ".gitignore", "OrderFlow.sln",
             "src/OrderFlow.App/OrderFlow.App.csproj", "src/OrderFlow.App/packages.lock.json",
             "src/OrderFlow.Data/OrderFlow.Data.csproj", "src/OrderFlow.Data/packages.lock.json")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(repo, *args, data=None):
    return subprocess.check_output(
        ["/usr/bin/git", *args], cwd=repo, env=ENV, input=data, stderr=subprocess.PIPE)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def store_tree(repo, files, records, prefix=""):
    entries = []
    directories = {}
    for path, content in files.items():
        name, slash, rest = path.partition("/")
        if slash:
            directories.setdefault(name, {})[rest] = content
            continue
        blob = git(repo, "hash-object", "-w", "--stdin", data=content).decode().strip()
        entries.append(f"100644 blob {blob}\t{name}\n")
        records[prefix + name] = {"mode": "100644", "blob": blob,
                                  "length": len(content), "sha256": sha256(content)}
    for name, nested in directories.items():
        tree = store_tree(repo, nested, records, prefix + name + "/")
        entries.append(f"040000 tree {tree}\t{name}\n")
    return git(repo, "mktree", data="".join(entries).encode()).decode().strip()


def prepare(repo, base_repo):
    r01 = json.loads(R01.read_text())
    bundle = ROOT / r01["bundle"]["path"]
    require(sha256(bundle.read_bytes()) == r01["bundle"]["sha256"], "R01 bundle digest")
    for path in (repo, base_repo):
        path.mkdir(mode=0o700)
        git(path, "init", "--quiet", "--template=", "--object-format=sha1", "--initial-branch=main")
    git(base_repo, "bundle", "unbundle", str(bundle))
    base = r01["old"]["commit"]
    shared = {path: git(base_repo, "cat-file", "blob", f"{base}:{path}") for path in INHERITED}
    for path, content in shared.items():
        require(sha256(content) == r01["old"]["files"][path]["sha256"], path)

    revisions = {}
    parent = None
    for role in ("old", "new"):
        files = shared.copy()
        for layer in ("common", role):
            overlay = HERE / layer
            for path in sorted(overlay.rglob("*")):
                if path.is_file():
                    require(not path.is_symlink(), f"Symlink {path.name}")
                    relative = path.relative_to(overlay).as_posix()
                    require(relative not in files, f"Duplicate fixture path {relative}")
                    files[relative] = path.read_bytes()

        records = {}
        tree = store_tree(repo, files, records)
        identity = "SQL Sentinel Fixture <fixture@example.invalid> 1797465600 +0000"
        header = f"tree {tree}\n" + (f"parent {parent}\n" if parent else "")
        payload = f"{header}author {identity}\ncommitter {identity}\n\nOrderFlow consolidated {role}\n"
        commit = git(repo, "hash-object", "-t", "commit", "-w", "--stdin",
                     data=payload.encode()).decode().strip()
        revisions[role] = {"commit": commit, "tree": tree, "parents": [parent] if parent else [],
                           "files": dict(sorted(records.items()))}
        parent = commit
    return revisions


def reread(repo, role, record):
    commit = record["commit"]
    require(git(repo, "rev-list", "--parents", "-n", "1", commit).decode().split()
            == [commit, *record["parents"]], f"{role} ancestry")
    require(git(repo, "rev-parse", f"{commit}^{{tree}}").decode().strip() == record["tree"],
            f"{role} tree")
    rows = git(repo, "ls-tree", "-r", "-z", commit).decode().split("\0")[:-1]
    files = {}
    for row in rows:
        metadata, path = row.split("\t")
        mode, kind, blob = metadata.split(" ")
        require(kind == "blob", f"{role} {path} object type")
        data = git(repo, "cat-file", "blob", f"{commit}:{path}")
        files[path] = {"mode": mode, "blob": blob, "length": len(data), "sha256": sha256(data)}
    require(files == record["files"], f"{role} original Git file inventory and digests")
    print(f"PASS {role} {commit} tree {record['tree']} and {len(files)} Git blobs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new scratch directory")
    scratch = parser.parse_args().directory.resolve()
    scratch.mkdir(mode=0o700)
    revisions = prepare(scratch / "orderflow", scratch / "r01-source")
    pins = json.loads((HERE / "proposed-trust.json").read_text())
    require(revisions == pins["revisions"], "Reconstructed revisions differ from frozen pins")
    for role, record in pins["revisions"].items():
        reread(scratch / "orderflow", role, record)


if __name__ == "__main__":
    main()

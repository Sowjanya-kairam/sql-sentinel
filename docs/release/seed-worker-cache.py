import base64
import hashlib
import json
from pathlib import Path
import re
from urllib.request import urlopen

worker = json.loads(Path("src/SqlSentinel.Local/OrderFlowProfile.json").read_text())["archives"]
endpoint = None
cache = Path.home() / ".nuget/packages"
limit = 64 * 1024 * 1024
for filename, digest in sorted(worker.items()):
    match = re.fullmatch(r"(.+)\.(\d+\.\d+\.\d+)\.nupkg", filename)
    if match is None:
        raise SystemExit(f"Unrecognized frozen archive name {filename}")
    name, version = match.groups()
    path = f"{name}/{version}/{filename}"
    target = cache / path
    exists = target.is_file()
    if exists:
        with target.open("rb") as archive_file:
            archive = archive_file.read(limit + 1)
    else:
        if endpoint is None:
            with urlopen("https://api.nuget.org/v3/index.json", timeout=30) as response:
                index = json.load(response)
            endpoint = next(row["@id"] for row in index["resources"] if row["@type"] == "PackageBaseAddress/3.0.0")
            if endpoint != "https://api.nuget.org/v3-flatcontainer/":
                raise SystemExit(f"Unapproved archive endpoint {endpoint}")
        with urlopen(endpoint + path, timeout=90) as response:
            archive = response.read(limit + 1)
    if len(archive) > limit or base64.b64encode(hashlib.sha512(archive).digest()).decode() != digest:
        raise SystemExit(f"Archive SHA-512 or size mismatch for {path}")
    if not exists:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(archive)
    print(f"Verified SHA-512 {digest}  {path}", flush=True)
print(f"PASS {len(worker)} raw worker archive fingerprints")

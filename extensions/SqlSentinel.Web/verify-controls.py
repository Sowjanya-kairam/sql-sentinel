"""Exercise RC1 partial-report and export-failure behavior using a disposable prepared directory."""

import http.cookiejar
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener


ORIGIN = "http://127.0.0.1:5181/"


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("Usage: python3 -B verify-controls.py DISPOSABLE_PREPARED_DIRECTORY [CHROMIUM_EXECUTABLE]")

    prepared = Path(sys.argv[1]).resolve(strict=True)
    repository = prepared / "inputs/pair/orderflow"
    parent = repository.parent
    original = parent / "original-orderflow"
    baseline = "4c0856dc0f3f930997b7921ae29ee22199e799cd"
    if (
        prepared.parent != Path("/tmp")
        or not prepared.name.startswith("sql-sentinel-web.")
        or prepared != Path(os.environ["SQL_SENTINEL_WEB_HOME"])
        or repository.is_symlink()
        or not repository.is_dir()
        or original.exists()
    ):
        sys.exit("The control requires a disposable prepared directory in use by the preview.")

    client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
    with client.open(ORIGIN) as response:
        page = response.read().decode("utf-8")
    token = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', page)[1]

    def get(handler, **parameters):
        return client.open(ORIGIN + "?" + urlencode({"handler": handler, **parameters}), timeout=10)

    def state():
        with get("Status") as response:
            return json.load(response)

    def analyze(expected):
        previous = state()["id"]
        data = urlencode({"profile": "consolidated", "__RequestVerificationToken": token}).encode()
        with client.open(Request(ORIGIN + "?handler=Analyze", data=data), timeout=10):
            pass
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            job = state()
            if job["id"] != previous and job["state"] != "running":
                assert job["state"] == expected, job["state"]
                return job["id"]
            time.sleep(0.25)
        raise AssertionError(f"Timed out waiting for {expected}.")

    def browser(mode):
        if len(sys.argv) == 3:
            test = Path(__file__).with_name("verify-preview.mjs")
            subprocess.run(["node", test, sys.argv[2], prepared, mode], check=True)

    git = {
        "LC_ALL": "C", "PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_ALLOW_PROTOCOL": "file"
    }
    mode = parent.stat().st_mode & 0o777
    parent.chmod(mode | 0o200)
    try:
        repository.rename(original)
        try:
            with tempfile.TemporaryDirectory(prefix="baseline-only-", dir=parent) as workspace:
                clone = Path(workspace) / "repo"
                subprocess.run(["/usr/bin/git", "-c", "init.defaultBranch=workspace", "init", "--quiet",
                                "--template=", "--object-format=sha1", clone], env=git, check=True)
                subprocess.run(["/usr/bin/git", "-C", clone, "fetch", "--quiet", "--no-tags", original,
                                baseline + ":refs/heads/main"], env=git, check=True)
                clone.rename(repository)
                try:
                    job = analyze("incomplete")
                    for format in ("view", "html", "json"):
                        suffix = "html" if format == "view" else format
                        with get("Report", id=job, format=format) as response:
                            assert response.read() == (prepared / f"rc1/demo/missing.{suffix}").read_bytes()
                    print("PASS actual RC1 partial run exposes original incomplete HTML and JSON", flush=True)
                    browser("--report")
                finally:
                    repository.rename(clone)

            # RC1 refuses linked input roots during destination validation, before any export.
            repository.symlink_to(original, target_is_directory=True)
            try:
                job = analyze("failed")
                try:
                    with get("Report", id=job, format="view"):
                        raise AssertionError("A failed job published a report.")
                except HTTPError as error:
                    assert error.code == 404
                print("PASS actual RC1 export rejection surfaces a failure with no report", flush=True)
                browser("--failed")
            finally:
                repository.unlink()
        finally:
            original.rename(repository)
    finally:
        parent.chmod(mode)


if __name__ == "__main__":
    main()

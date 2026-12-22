"""Check the published worker against frozen RC1 and exercise the loopback upload boundary."""

import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import sys
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener

HERE = Path(__file__).resolve().parent
DOTNET = "/usr/lib/dotnet/dotnet"
ORIGIN = "http://127.0.0.1:5181"
PROCEDURES = ("billing.ReadInvoice", "sales.ReadOrder", "sales.ReadOrderStatus")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def original_file(root, side, procedure):
    return root / "rc1/reference/orderflow-consolidated" / side / "sql/procedures" / (procedure + ".sql")


def sample(name):
    return (HERE / "Samples" / (name + ".sql")).read_bytes()


def worker(dll, root, procedure, upload, expected_exit=0):
    # Match the preview's restricted environment. No web application path or credentials are inherited.
    completed = subprocess.run([DOTNET, dll, "--impact-worker", procedure], input=upload,
                               capture_output=True, check=False, timeout=12,
                               env={"SQL_SENTINEL_WEB_HOME": str(root), "DOTNET_EnableDiagnostics": "0"})
    assert completed.returncode == expected_exit, (procedure, completed.returncode)
    assert not completed.stderr
    return completed.stdout


def row(row):
    return (row["Method"], row["Kind"], row["Member"], row["Certainty"], row["Attribution"],
            row["Severity"], row["Explanation"], row["MissingEvidence"], row["Occurrence"]["Location"])


def prior_report(raw, procedure):
    for document in raw["Documents"]:
        for method in document["Methods"]:
            for check in method["Checks"]:
                if check["Procedure"] != procedure:
                    continue
                yield (method["State"]["Method"], check["Kind"], check["Member"], check["Certainty"],
                       check["Attribution"], check["Severity"], check["Reason"], check["MissingEvidence"],
                       check["Site"]["Span"])


def assert_range(text, span):
    # Calculate positions independently using physical UTF-16 units.
    def point(offset):
        units = text.encode("utf-16-le")
        prefix = units[:offset * 2].decode("utf-16-le")
        assert not (prefix.endswith("\r") and units[offset * 2:offset * 2 + 2] == b"\n\x00")
        lines = re.split(r"\r\n|\r|\n", prefix)
        return len(lines), len(lines[-1].encode("utf-16-le")) // 2 + 1

    assert 0 <= span["Offset"] <= span["Offset"] + span["Length"] <= len(text.encode("utf-16-le")) // 2
    assert point(span["Offset"]) == (span["Line"], span["Column"])
    assert point(span["Offset"] + span["Length"]) == (span["EndLine"], span["EndColumn"])


def assert_provenance(root, procedure, result, modified):
    app = root / "rc1/reference/orderflow-consolidated"
    assert result["UploadSha256"] == digest(modified)
    assert result["OriginalSha256"] == digest(original_file(root, "old", procedure).read_bytes())
    assert result["FactsSha256"] == digest((HERE / "ImpactFacts.json").read_bytes())
    for observation in result["BaselineChecks"] + result["Findings"]:
        for entry in [observation["Occurrence"], *observation["Evidence"]]:
            if entry["Origin"] == "Uploaded SQL":
                assert entry["Commit"] is None and entry["Excerpt"] is None
                assert entry["Path"] == f"sql/procedures/{procedure}.sql"
                data = modified
            else:
                assert entry["Commit"] == result["BaselineCommit"]
                path = app / "old" / entry["Path"]
                if not path.exists():
                    path = app / "common" / entry["Path"]
                data = path.read_bytes()
            assert entry["Sha256"] == digest(data)
            assert_range(data.decode("utf-8-sig"), entry["Location"])


def verify_worker(dll, root, baseline_path, db_first_path):
    expected_old, expected_new = (json.loads(Path(path).read_bytes()) for path in (baseline_path, db_first_path))
    for procedure in PROCEDURES:
        proposed = original_file(root, "new", procedure).read_bytes()
        output = worker(dll, root, procedure, proposed)
        assert output == worker(dll, root, procedure, proposed)
        result = json.loads(output)
        assert result["State"] == "completed" and len(result["Sites"]) == 1 and not result["Gaps"]
        assert [row(item) for item in result["BaselineChecks"]] == list(prior_report(expected_old, procedure))
        assert [row(item) for item in result["Findings"]] == list(prior_report(expected_new, procedure))
        assert_provenance(root, procedure, result, proposed)
        unmodified = original_file(root, "old", procedure).read_bytes()
        baseline = json.loads(worker(dll, root, procedure, unmodified))
        assert [row(item) for item in baseline["Findings"]] == list(prior_report(expected_old, procedure))
        print(f"PASS {procedure}: baseline and DB-first parity, deterministic worker bytes and verified ranges")

    cases = [
        ("sales.ReadOrder", "add-required-input", "@CustomerId", "SP-001", "Confirmed", "Newly introduced mismatch"),
        ("sales.ReadOrderStatus", "remove-input", "@IncludeCancelled", "SP-002", "Confirmed", "Newly introduced mismatch"),
        ("billing.ReadInvoice", "add-optional-input", "@CustomerId", "SP-004", "Compatible for this check", "Not applicable"),
        ("billing.ReadInvoice", "remove-named-column", "CustomerId", "SP-008", "Confirmed", "Newly introduced mismatch"),
    ]
    for procedure, name, member, rule, certainty, attribution in cases:
        known = sample(name)
        result = json.loads(worker(dll, root, procedure, known))
        findings = [check for check in result["Findings"] if check["Member"] == member and check["Rule"] == rule]
        assert findings and all((check["Certainty"], check["Attribution"]) == (certainty, attribution) for check in findings)
        assert_provenance(root, procedure, result, known)
        print(f"PASS {rule}: {member} · {certainty} · {attribution}")

    billing = original_file(root, "old", "billing.ReadInvoice").read_bytes()
    unresolved = billing.replace(b"@InvoiceId AS InvoiceId, 100 AS CustomerId", b"* FROM dbo.Invoices")
    result = json.loads(worker(dll, root, "billing.ReadInvoice", unresolved))
    assert result["State"] == "incomplete" and any(gap["Reason"] == "wildcard" for gap in result["Gaps"])
    assert any(row["Certainty"] == "Unresolved" for row in result["Findings"])
    assert not any(row["Rule"] == "SP-008" and row["Certainty"] == "Confirmed" for row in result["Findings"])
    assert_provenance(root, "billing.ReadInvoice", result, unresolved)
    print("PASS wildcard leaves named reads unresolved and preserves independently supported checks")

    for invalid in (b"", b"\xff\xfe\x00", b"CREATE PROCEDURE", billing.replace(b"billing.", b"other."),
                    billing + b"\nGO\n" + billing, billing + b"\nGO\nSELECT 1;", billing + b"\n:r missing.sql\n",
                    billing + b"\nGO 2\n"):
        result = json.loads(worker(dll, root, "billing.ReadInvoice", invalid))
        assert result["State"] == "invalid" and not result["Findings"] and result["Gaps"], result["State"]
    assert not worker(dll, root, "billing.ReadInvoice", b"x" * 65537, expected_exit=2)
    assert not worker(dll, root, "../../outside", billing, expected_exit=2)
    print("PASS malformed/duplicate/renamed definitions, extra statements, SQLCMD and oversized or unknown input rejected")

    marker = b"DO_NOT_ECHO_85A31"
    checked = worker(dll, root, "billing.ReadInvoice", billing + b"\n-- " + marker + b"\n")
    assert marker not in checked and json.loads(checked)["State"] == "completed"
    print("PASS uploaded source comments stay out of worker response")

    unicode_sql = b"\xef\xbb\xbf" + "-- synthetic supplementary character 🙂\r\n".encode() + sample("remove-named-column")
    result = json.loads(worker(dll, root, "billing.ReadInvoice", unicode_sql))
    assert any(check["Rule"] == "SP-008" and check["Certainty"] == "Confirmed" for check in result["Findings"])
    assert_provenance(root, "billing.ReadInvoice", result, unicode_sql)
    print("PASS UTF-8 BOM, CRLF and supplementary scalar preserve uploaded source ranges")


def verify_integrity(dll, root):
    with tempfile.TemporaryDirectory(prefix="sql-sentinel-impact-integrity.") as directory:
        scratch = Path(directory)
        altered = scratch / "publish"
        shutil.copytree(dll.parent, altered)
        copied = altered / dll.name
        bundle = (HERE / "ImpactFacts.json").read_bytes()
        product = copied.read_bytes()
        assert product.count(bundle) == 1
        modified = bundle.replace(b"ExecuteReader", b"ExecuteReadeX", 1)
        assert modified != bundle and len(modified) == len(bundle)
        copied.write_bytes(product.replace(bundle, modified, 1))
        assert not worker(copied, root, "sales.ReadOrder", sample("add-required-input"), expected_exit=2)

        relative = Path("rc1/reference/orderflow-consolidated")
        fixture = scratch / "altered-input"
        shutil.copytree(root / relative, fixture / relative)
        file = original_file(fixture, "old", "sales.ReadOrder")
        file.chmod(0o600)
        original = file.read_bytes()
        altered_sql = original.replace(b"OrderId", b"OrderXX", 1)
        assert len(altered_sql) == len(original) and altered_sql != original
        file.write_bytes(altered_sql)
        assert not worker(dll, fixture, "sales.ReadOrder", sample("add-required-input"), expected_exit=2)
    print("PASS tampered embedded facts and same-length modified baseline source both fail closed")


def verify_http(root):
    client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
    with client.open(ORIGIN + "/Impact") as response:
        token = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"',
                          response.read().decode())[1]

    def download(handler, **parameters):
        return client.open(ORIGIN + "/Impact?" + urlencode({"handler": handler, **parameters}), timeout=15)

    def status(request, expected):
        try:
            with client.open(request, timeout=15) as response:
                assert response.status == expected, response.status
                return response.read()
        except HTTPError as error:
            assert error.code in expected if isinstance(expected, tuple) else error.code == expected, error.code
            return error.read()

    def upload(procedure, data, expected=200, include_token=True, filename="modified.sql", extra=(), comparison=False):
        boundary = "SentinelVerificationMultipart"
        parts = []
        fields = [("procedure", procedure), *extra]
        if include_token:
            fields.append(("__RequestVerificationToken", token))
        for name, value in fields:
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="modifiedSql"; filename="{filename}"\r\n'
                     'Content-Type: text/plain\r\n\r\n'.encode() + data + b"\r\n")
        body = b"".join(parts) + f"--{boundary}--\r\n".encode()
        endpoint = "/?handler=Analyze" if comparison else "/Impact?handler=Validate"
        return status(Request(ORIGIN + endpoint, data=body, headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}"
        }), expected)

    profile = "billing.ReadInvoice"
    billing = original_file(root, "old", profile).read_bytes()
    for procedure in PROCEDURES:
        with download("Original", procedure=procedure) as response:
            assert response.headers["Content-Disposition"].startswith("attachment;")
            assert response.read() == original_file(root, "old", procedure).read_bytes()
    for name in ("add-required-input", "remove-input", "add-optional-input", "remove-named-column"):
        with download("Sample", id=name) as response:
            assert response.headers["Content-Disposition"].startswith("attachment;")
            assert response.read() == sample(name)
    status(ORIGIN + "/Impact?handler=Original&procedure=..%2F", 404)
    status(ORIGIN + "/Impact?handler=Sample&id=..%2F", 404)
    assert json.loads(upload(profile, billing, filename="../../untrusted-name.sql"))["state"] == "completed"
    upload(profile, billing, expected=400, include_token=False)
    upload("../../not-approved", billing, expected=400)
    upload(profile, billing, expected=400, extra=(("repo", "https://example.invalid/repository"),))
    upload(profile, b"x" * 65537, expected=(400, 413))
    upload(profile, b"x" * 80000, expected=413)
    upload(profile, billing, expected=415, comparison=True)
    status(Request(ORIGIN + "/Impact?handler=Validate", data=b"command=invalid"), 415)
    print("PASS exact original and sample downloads, strict selection, ignored filename, antiforgery and bounded multipart route")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit("Usage: python3 -B verify-impact.py WEB_DLL PREPARED_DIRECTORY BASELINE_JSON DB_FIRST_JSON")
    dll, root, baseline, db_first = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
    verify_worker(dll, root, baseline, db_first)
    verify_integrity(dll, root)
    verify_http(root)

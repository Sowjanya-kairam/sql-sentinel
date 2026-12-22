"""Project qualified RC1 old/old and old/new stdout into the browser extension's fact bundle."""

import hashlib
import json
from pathlib import Path
import sys

BASELINE = "d56ff8e006e59e7e3ab8114b23e5a49731b00caa7b49ec7d766bfdad26d7a5bf"
DB_FIRST = "2633e1ce79afe35d6774b7a3dc0c0d015d41901a06cc0eb26078f14d4fb7e98d"
CANDIDATE = "d05e724e2bd5786c3a01d67fd2ebc4ba0c2c68df"


def capture(path, expected):
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("The capture does not match qualified RC1 output.")
    result = json.loads(data)
    if result["BindingGaps"] or not result["Database"]["InventoryComplete"]:
        raise ValueError("The capture has a binding or database inventory gap.")
    return result


def documents(result):
    return [
        {
            "Project": document["Project"],
            "Framework": document["Framework"],
            "Source": document["Source"],
            "Methods": [{"State": method["State"]} for method in document["Methods"]],
        }
        for document in result["Documents"]
    ]


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 -B capture-facts.py BASELINE_JSON DB_FIRST_JSON")
    old, new = capture(sys.argv[1], BASELINE), capture(sys.argv[2], DB_FIRST)
    if old["Application"] != new["Application"] or old["Tools"] != new["Tools"] or documents(old) != documents(new):
        raise ValueError("Binding facts differ between the two scopes.")
    bundle = {
        "Profile": old["Profile"],
        "RuleSet": old["RuleSet"],
        "Application": old["Application"],
        "Documents": documents(old),
        "Rc1Candidate": CANDIDATE,
        "BaselineCaptureSha256": BASELINE,
        "DbFirstCaptureSha256": DB_FIRST,
    }
    print(json.dumps(bundle, ensure_ascii=True, separators=(",", ":")))


if __name__ == "__main__":
    main()

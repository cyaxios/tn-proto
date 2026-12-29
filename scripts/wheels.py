"""Check TN wheel requirements and make crate inventory paths portable."""

import base64
import csv
import hashlib
import io
import json
from pathlib import Path
import zipfile


def check_python_requirement(metadata):
    if metadata.get_all("Requires-Python", []) != [">=3.12"]:
        raise ValueError(f"Expected Requires-Python >=3.12 for {metadata['Name']}")


def portable_inventory(data, root):
    prefix = "path+" + root.as_uri() + "/"
    download = "?download_url=file://" + str(root)

    def replace(value):
        if isinstance(value, dict):
            return {key: replace(item) for key, item in value.items()}
        if isinstance(value, list):
            return [replace(item) for item in value]
        if isinstance(value, str):
            if value.startswith(prefix):
                return "workspace:" + value[len(prefix):]
            if value.startswith("pkg:cargo/") and download in value:
                return value.split(download, 1)[0]
        return value

    document = replace(json.loads(data))
    return (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode()


def portable_wheel(path: Path, root: Path):
    temporary = path.with_suffix(".whl.tmp")
    with zipfile.ZipFile(path) as source:
        names = source.namelist()
        inventories = [n for n in names if n.endswith(".cyclonedx.json") and "/sboms/" in n]
        if not inventories:
            return
        record, = (n for n in names if n.endswith(".dist-info/RECORD"))
        if any(n.startswith(record + ".") for n in names):
            raise ValueError("Prepare the wheel before signing.")
        changes = {n: portable_inventory(source.read(n), root) for n in inventories}
        rows = list(csv.reader(io.StringIO(source.read(record).decode())))
        for row in rows:
            if row[0] in changes:
                data = changes[row[0]]
                digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
                row[1:] = ["sha256=" + digest.decode(), str(len(data))]
        output = io.StringIO()
        csv.writer(output, lineterminator="\n").writerows(rows)
        changes[record] = output.getvalue().encode()
        with zipfile.ZipFile(temporary, "w") as dest:
            for entry in source.infolist():
                name = entry.filename
                dest.writestr(entry, changes[name] if name in changes else source.read(name))
    temporary.replace(path)

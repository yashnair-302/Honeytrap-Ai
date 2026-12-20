"""Packs an application's source for AWS and unpacks it there. Secrets, dependencies and builds stay behind."""

import hashlib
import io
import re
import zipfile
from pathlib import Path

LEFT_OUT = re.compile(r"(^|/)(node_modules|\.git|dist|build|\.venv|__pycache__)(/|$)|(^|/)\.env(?!\.example)[^/]*$|\.(pem|key|p12|pfx|db|sqlite3?)$", re.I)
MAX_BYTES = 80 * 1024 * 1024


def pack(directory: Path) -> tuple[str, bytes]:
    """The same source always gives the same archive and name."""
    buffer = io.BytesIO()
    size = 0
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for path in sorted(directory.rglob("*")):
            name = path.relative_to(directory).as_posix()
            if path.is_symlink() or not path.is_file() or LEFT_OUT.search(name):
                continue
            content = path.read_bytes()
            size += len(content)
            if size > MAX_BYTES:
                raise ValueError("The source is too large to send to AWS")
            bundle.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), content, zipfile.ZIP_DEFLATED)
    body = buffer.getvalue()
    return hashlib.sha256(body).hexdigest(), body


def unpack(body: bytes, directory: Path) -> Path:
    root = directory.resolve()
    with zipfile.ZipFile(io.BytesIO(body)) as bundle:
        if sum(i.file_size for i in bundle.infolist()) > MAX_BYTES:
            raise ValueError("The archive is larger than allowed")
        for item in bundle.infolist():
            target = (root / item.filename).resolve()
            if not target.is_relative_to(root):
                raise ValueError("The archive contains a path outside its folder")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(bundle.read(item))
    return root

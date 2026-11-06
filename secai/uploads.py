"""Safe handling of uploaded project archives (zip)."""

from __future__ import annotations

import shutil
import zipfile
from pathlib import Path, PurePosixPath

import os


def _limit(name: str, default: int) -> int:
    """A limit from the environment (a positive whole number), else the default."""
    try:
        value = int(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


# The web app listens on 127.0.0.1 only and has no login, so these limits guard against a zip bomb and a full disk, not against a stranger. The first values (50 MB, 200 MB, 5000 files)
# refused an ordinary Laravel CMS (60 MB zip, 7800 files without images). Change them with SECAI_MAX_ZIP_MB, SECAI_MAX_UNPACKED_MB and SECAI_MAX_FILES.
MAX_ZIP_BYTES = _limit("SECAI_MAX_ZIP_MB", 300) * 1024 * 1024
MAX_UNPACKED_BYTES = _limit("SECAI_MAX_UNPACKED_MB", 1000) * 1024 * 1024
MAX_FILES = _limit("SECAI_MAX_FILES", 30000)


class UploadError(ValueError):
    pass


def extract_zip(zip_path: Path, dest: Path) -> int:
    """Extract into a fresh dest directory, rejecting path traversal, links, zip bombs and .git.

    A single top-level directory (the usual `repo-main/` wrapper) is flattened.
    Returns the number of files extracted.
    """
    if zip_path.stat().st_size > MAX_ZIP_BYTES:
        raise UploadError(f"archive larger than {MAX_ZIP_BYTES // 2**20} MB")
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as e:
        raise UploadError("not a valid zip file") from e
    with zf:
        members = [m for m in zf.infolist() if not m.is_dir()]
        if len(members) > MAX_FILES:
            raise UploadError(f"more than {MAX_FILES} files")
        if sum(m.file_size for m in members) > MAX_UNPACKED_BYTES:
            raise UploadError(f"unpacked size exceeds {MAX_UNPACKED_BYTES // 2**20} MB")
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        root = dest.resolve()
        written = 0
        for m in members:
            parts = PurePosixPath(m.filename).parts
            if m.filename.startswith(("/", "\\")) or ".." in parts or any(":" in p for p in parts[:1]):
                raise UploadError(f"unsafe path in archive: {m.filename}")
            if (m.external_attr >> 16) & 0o170000 == 0o120000:
                raise UploadError(f"symbolic link in archive: {m.filename}")
            if ".git" in parts:
                continue
            target = (root / Path(*parts)).resolve()
            if root not in target.parents:
                raise UploadError(f"unsafe path in archive: {m.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                with zf.open(m) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
            except (zipfile.BadZipFile, EOFError) as e:
                # zipfile.ZipExtFile.read() caps its own output at the member's declared file_size, so a
                # lie there can only under-read, never over-read - it cannot be used to smuggle out more
                # bytes than MAX_UNPACKED_BYTES already checked above. A size/CRC mismatch instead surfaces
                # here as a raw zipfile exception; without this, that propagates uncaught out of
                # extract_zip instead of the clean UploadError every other malformed-archive case gets.
                raise UploadError(f"corrupted or inconsistent entry in archive: {m.filename}") from e
            written += 1
    if written == 0:
        raise UploadError("archive contains no files")
    entries = list(root.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0].rename(root / ".secai_flatten")  # avoids clashing with a same-named child
        for child in inner.iterdir():
            shutil.move(str(child), str(root / child.name))
        inner.rmdir()
    return written

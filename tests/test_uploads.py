"""secai/uploads.py: zip extraction hardening. Most cases (path traversal, symlinks, .git, file count,
wrapper flattening) are already exercised through the web API in tests/test_web.py; this file covers
extract_zip() directly.

Note on a claim this test used to encode: a prior review flagged "the declared file_size is attacker-
controlled and could lie smaller than the real decompressed stream, bypassing the pre-extraction size sum
check" as a zip-bomb bypass. Verified directly against the stdlib and it does not hold: zipfile.ZipExtFile
caps its own .read() output at exactly the member's declared file_size (CPython zipfile.py sets
self._left = zipinfo.file_size and truncates every read to it), so a member can never actually yield more
bytes than it declares - lying smaller only produces a CRC-32 mismatch, not extra bytes on disk. What IS
real, and what this test covers instead, is that such a mismatch raised zipfile.BadZipFile uncaught out of
extract_zip instead of the clean UploadError every other malformed-archive case gets."""

import struct
import zipfile

import pytest

from secai.uploads import UploadError, extract_zip


def _forge_uncompressed_size(zip_bytes: bytes, lie: int) -> bytes:
    """Patch the uncompressed-size field of the (single) local file header and its central-directory
    record to `lie`, leaving CRC-32 and the compressed stream itself untouched - this is the real
    zip-metadata-forging technique (declared size lies, data and its checksum are genuine). Patches exact
    structural offsets (not a blind byte search-and-replace) so a coincidental byte match inside the
    compressed stream is never corrupted."""
    data = bytearray(zip_bytes)
    lie_le = struct.pack("<I", lie)
    local = data.find(b"PK\x03\x04")
    central = data.find(b"PK\x01\x02")
    assert local != -1 and central != -1, "malformed test fixture"
    data[local + 22:local + 26] = lie_le  # local file header: uncompressed size at offset 22
    data[central + 24:central + 28] = lie_le  # central directory record: uncompressed size at offset 24
    return bytes(data)


def test_extract_zip_raises_upload_error_not_a_raw_zipfile_exception_on_forged_metadata(tmp_path):
    real_size = 5000
    buf_path = tmp_path / "forged.zip"
    with zipfile.ZipFile(buf_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", "A" * real_size)
    buf_path.write_bytes(_forge_uncompressed_size(buf_path.read_bytes(), lie=10))

    # the read is capped at the (forged, tiny) declared size - it cannot smuggle out the real 5000 bytes -
    # but the resulting CRC mismatch must surface as a clean UploadError, not a raw zipfile.BadZipFile.
    with pytest.raises(UploadError, match="corrupted or inconsistent entry"):
        extract_zip(buf_path, tmp_path / "out")


def test_extract_zip_rejects_declared_total_over_the_unpacked_cap(tmp_path, monkeypatch):
    """The existing pre-extraction check (sum of declared file_size) still does its job for an honestly
    large archive - this never depended on the forging scenario above."""
    monkeypatch.setattr("secai.uploads.MAX_UNPACKED_BYTES", 1000)
    buf_path = tmp_path / "big.zip"
    with zipfile.ZipFile(buf_path, "w") as zf:
        zf.writestr("big.txt", "A" * 5000)
    with pytest.raises(UploadError, match="unpacked size exceeds"):
        extract_zip(buf_path, tmp_path / "out")


def test_extract_zip_allows_a_small_honest_archive(tmp_path):
    buf_path = tmp_path / "ok.zip"
    with zipfile.ZipFile(buf_path, "w") as zf:
        zf.writestr("app.py", "x = 1\n")
    dest = tmp_path / "out"
    assert extract_zip(buf_path, dest) == 1
    assert (dest / "app.py").read_text() == "x = 1\n"


def test_the_limits_can_be_set_from_the_environment_and_a_bad_value_falls_back(monkeypatch):
    from secai import uploads
    monkeypatch.setenv("SECAI_MAX_FILES", "12")
    assert uploads._limit("SECAI_MAX_FILES", 30000) == 12
    for bad in ("", "abc", "0", "-5"):
        monkeypatch.setenv("SECAI_MAX_FILES", bad)
        assert uploads._limit("SECAI_MAX_FILES", 30000) == 30000
    assert uploads.MAX_ZIP_BYTES >= 300 * 2**20 or "SECAI_MAX_ZIP_MB" in __import__("os").environ

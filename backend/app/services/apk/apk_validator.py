import hashlib
import os
import re
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Tuple

from app.config import get_settings
from app.core.exceptions import AppException

ZIP_LOCAL_FILE_MAGIC = b"PK\x03\x04"
MAX_MANIFEST_BYTES = 10 * 1024 * 1024  # 10 MB cap for manifest parsing
MAX_TOTAL_UNCOMPRESSED_BYTES = 250 * 1024 * 1024  # Zip-bomb safeguard


@dataclass
class ValidatedApkUpload:
    """Validated upload metadata backed by an isolated temporary file."""

    temp_path: Path
    sanitized_filename: str
    file_size_bytes: int
    sha256_hash: str
    manifest_entry_name: str


def sanitize_apk_filename(filename: str | None = None) -> str:
    """Strip directory traversal segments and unsafe characters from uploaded filenames."""
    raw = (filename or "uploaded.apk").replace("\\", "/")
    base = raw.rsplit("/", 1)[-1].strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    cleaned = cleaned.lstrip(".")
    if not cleaned:
        cleaned = "uploaded.apk"
    return cleaned[:200]


def _check_safe_zip_member(member_name: str) -> None:
    """Reject archive path traversal entries or unsafe absolute member paths."""
    if not member_name or "\x00" in member_name:
        raise AppException(
            status_code=400,
            code="UNSAFE_APK_ARCHIVE",
            message="APK archive contains an invalid empty or null-byte entry path.",
        )
    if member_name.startswith("/") or member_name.startswith("\\") or re.match(
        r"^[A-Za-z]:", member_name
    ):
        raise AppException(
            status_code=400,
            code="UNSAFE_APK_ARCHIVE",
            message="APK archive contains an unsafe absolute entry path.",
        )
    parts = re.split(r"[/\\]+", member_name)
    if ".." in parts:
        raise AppException(
            status_code=400,
            code="UNSAFE_APK_ARCHIVE",
            message="APK archive contains path traversal sequences ('..').",
        )


def stream_and_validate_apk(
    file_stream: BinaryIO,
    original_filename: str | None,
) -> ValidatedApkUpload:
    """Stream upload into a secure temporary file, enforce size/extension/signature limits, and hash."""
    settings = get_settings()
    safe_name = sanitize_apk_filename(original_filename)

    if not safe_name.lower().endswith(".apk"):
        raise AppException(
            status_code=400,
            code="INVALID_FILE_TYPE",
            message="Only .apk files are accepted for static APK analysis.",
        )

    max_bytes = max(1024, int(settings.apk_max_file_size_bytes))
    hasher = hashlib.sha256()
    total_size = 0

    fd, raw_tmp = tempfile.mkstemp(prefix="tracesutra_apk_", suffix=".apk")
    temp_path = Path(raw_tmp)

    try:
        with os.fdopen(fd, "wb") as tmp_out:
            while True:
                chunk = file_stream.read(65536)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > max_bytes:
                    raise AppException(
                        status_code=413,
                        code="FILE_TOO_LARGE",
                        message=f"APK exceeds the maximum allowed upload size of {max_bytes} bytes.",
                    )
                if total_size <= len(chunk) and len(chunk) >= 4:
                    if not chunk[:4].startswith(ZIP_LOCAL_FILE_MAGIC):
                        raise AppException(
                            status_code=400,
                            code="INVALID_APK_SIGNATURE",
                            message="Uploaded file does not match a valid APK/ZIP binary signature.",
                        )
                hasher.update(chunk)
                tmp_out.write(chunk)

        if total_size < 4:
            raise AppException(
                status_code=400,
                code="INVALID_APK_SIGNATURE",
                message="Uploaded file is empty or too small to be a valid APK archive.",
            )

        with open(temp_path, "rb") as check_fp:
            header = check_fp.read(4)
            if header != ZIP_LOCAL_FILE_MAGIC:
                raise AppException(
                    status_code=400,
                    code="INVALID_APK_SIGNATURE",
                    message="Uploaded file does not match a valid APK/ZIP binary signature.",
                )

        if not zipfile.is_zipfile(temp_path):
            raise AppException(
                status_code=400,
                code="MALFORMED_APK",
                message="Uploaded APK failed ZIP container integrity verification.",
            )

        manifest_entry = _validate_zip_structure(temp_path)
        return ValidatedApkUpload(
            temp_path=temp_path,
            sanitized_filename=safe_name,
            file_size_bytes=total_size,
            sha256_hash=hasher.hexdigest(),
            manifest_entry_name=manifest_entry,
        )
    except Exception:
        cleanup_temp_file(temp_path)
        raise


def _validate_zip_structure(apk_path: Path) -> str:
    """Inspect ZIP central directory safely for traversal, zip bombs, and AndroidManifest.xml."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            infos = zf.infolist()
            total_uncompressed = 0
            manifest_entry = None
            for info in infos:
                _check_safe_zip_member(info.filename)
                # Reject Unix symlinks (external_attr >> 16 == S_IFLNK 0o120000)
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise AppException(
                        status_code=400,
                        code="UNSAFE_APK_ARCHIVE",
                        message="APK archive contains disallowed symbolic link entries.",
                    )
                total_uncompressed += max(0, info.file_size)
                if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                    raise AppException(
                        status_code=400,
                        code="MALFORMED_APK",
                        message="APK uncompressed content exceeds static inspection safety budget.",
                    )
                if info.filename == "AndroidManifest.xml":
                    if info.file_size > MAX_MANIFEST_BYTES:
                        raise AppException(
                            status_code=400,
                            code="MALFORMED_APK",
                            message="AndroidManifest.xml exceeds safe static parsing size.",
                        )
                    manifest_entry = info.filename

            if not manifest_entry:
                raise AppException(
                    status_code=400,
                    code="MALFORMED_APK",
                    message="Uploaded APK is missing AndroidManifest.xml.",
                )
            return manifest_entry
    except AppException:
        raise
    except zipfile.BadZipFile as exc:
        raise AppException(
            status_code=400,
            code="MALFORMED_APK",
            message="Uploaded APK archive is corrupted or malformed.",
        ) from exc


def cleanup_temp_file(path: Path | None) -> None:
    """Best-effort removal of temporary staging files."""
    if path is None:
        return
    try:
        if path.exists():
            path.unlink()
    except OSError:
        pass

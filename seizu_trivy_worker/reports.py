"""Where reports go: one JSON file for each image, in a directory or an S3 bucket.

The location is this worker's setting, never part of a scan. An image's name there is
its digest alone, whichever registry or repository it was scanned in: cartography
matches reports to images by digest and treats the whole location as the current
state, so a second report for a digest would keep findings the newer one dropped.

The last scan to finish replaces the report, also when two scans overlap.

SBOMs are kept the same way, in a location of their own or beside the reports. Their
names do not end in ``.json``, so cartography does not read them.
"""

import contextlib
import logging
import os
import pathlib
import re
import shutil
import uuid
from typing import Any, Protocol
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger(__name__)

_BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_ACCOUNT = re.compile(r"[0-9]{12}")


class FileNotSavedError(RuntimeError):
    """A report or SBOM could not be written. Its text is shown to users."""


class FileStore(Protocol):
    def load(self, name: str, target: pathlib.Path, max_bytes: int) -> bool:
        """Copy the file ``name`` to ``target``. Blocks.

        False when it is missing, larger than ``max_bytes`` or cannot be read, and
        ``target`` may then hold part of it. All but the first are logged.
        """

    def save(self, name: str, report: pathlib.Path) -> None:
        """Store the file as ``name``, replacing one already there. Blocks.

        A reader never sees part of a file. Raises :class:`FileNotSavedError`.
        """

    def __str__(self) -> str: ...


def report_name(digest: str) -> str:
    """The report's path below the location, for a checked digest."""
    return f"{digest.replace(':', '-')}.json"


def sbom_name(digest: str) -> str:
    """The SBOM's path below its location, for a checked digest."""
    return f"{digest.replace(':', '-')}.cdx"


def _not_loaded(name: str, reason: str) -> bool:
    logger.warning("Could not read the saved file %s: %s", name, reason)
    return False


class DirectoryStore:
    def __init__(self, root: str, what: str = "results") -> None:
        self._root = pathlib.Path(root)
        self._what = what

    def load(self, name: str, target: pathlib.Path, max_bytes: int) -> bool:
        try:
            # One open file: a save meanwhile replaces the name, not what is read here.
            with (self._root / name).open("rb") as source:
                if os.fstat(source.fileno()).st_size > max_bytes:
                    return _not_loaded(name, f"larger than {max_bytes} bytes")
                with target.open("wb") as file:
                    shutil.copyfileobj(source, file)
        except FileNotFoundError:
            return False
        except OSError as exc:
            return _not_loaded(name, str(exc.strerror))
        return True

    def save(self, name: str, report: pathlib.Path) -> None:
        target = self._root / name
        # Without .json, which readers look for, until it is complete.
        partial = target.with_name(f".{uuid.uuid4().hex}.partial")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copyfile(report, partial)
                os.replace(partial, target)
            finally:
                partial.unlink(missing_ok=True)
        except OSError as exc:
            raise FileNotSavedError(
                f"the Trivy worker cannot write to its {self._what} directory: {exc.strerror}"
            ) from exc

    def __str__(self) -> str:
        return str(self._root)


class S3Store:
    def __init__(
        self, bucket: str, prefix: str, bucket_owner: str = "", client: Any = None, what: str = "results"
    ) -> None:
        self._what = what
        self._bucket = bucket
        self._prefix = prefix
        # S3 refuses if another account owns the bucket.
        self._owner = {"ExpectedBucketOwner": bucket_owner} if bucket_owner else {}
        self._client = client or boto3.client(
            "s3", config=Config(connect_timeout=10, read_timeout=60, retries={"mode": "standard", "max_attempts": 3})
        )

    def _key(self, name: str) -> str:
        return f"{self._prefix}/{name}" if self._prefix else name

    def load(self, name: str, target: pathlib.Path, max_bytes: int) -> bool:
        try:
            found = self._client.get_object(Bucket=self._bucket, Key=self._key(name), **self._owner)
            with contextlib.closing(found["Body"]) as body:
                if found["ContentLength"] > max_bytes:
                    return _not_loaded(name, f"larger than {max_bytes} bytes")
                with target.open("wb") as file:
                    shutil.copyfileobj(body, file)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "unknown error")
            # S3 answers AccessDenied for a missing file too, without s3:ListBucket.
            return False if code == "NoSuchKey" else _not_loaded(name, code)
        except (BotoCoreError, OSError) as exc:
            return _not_loaded(name, type(exc).__name__)
        return True

    def save(self, name: str, report: pathlib.Path) -> None:
        try:
            with report.open("rb") as body:
                self._client.put_object(
                    Bucket=self._bucket, Key=self._key(name), Body=body, ContentType="application/json", **self._owner
                )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "unknown error")
            raise FileNotSavedError(f"the Trivy worker cannot write to its S3 {self._what} location: {code}") from exc
        except BotoCoreError as exc:
            raise FileNotSavedError(
                f"the Trivy worker cannot write to its S3 {self._what} location: {type(exc).__name__}"
            ) from exc

    def __str__(self) -> str:
        return f"s3://{self._bucket}/{self._prefix}"


def open_store(location: str, bucket_owner: str = "", what: str = "results") -> FileStore:
    """The store for an absolute path or ``s3://bucket/prefix``. Raises ``ValueError``."""
    if bucket_owner and not _ACCOUNT.fullmatch(bucket_owner):
        raise ValueError("the bucket owner must be a 12-digit AWS account ID")
    if location.startswith("/"):
        if bucket_owner:
            raise ValueError("a bucket owner needs an s3:// location")
        return DirectoryStore(location, what)
    parts = urlsplit(location)
    if parts.scheme != "s3" or parts.query or parts.fragment or not _BUCKET.fullmatch(parts.netloc):
        raise ValueError(f"{location!r} is not a location. Use s3://bucket/prefix or an absolute path")
    return S3Store(parts.netloc, parts.path.strip("/"), bucket_owner, what=what)

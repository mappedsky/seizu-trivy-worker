"""Where reports go: one JSON file for each image, in a directory or an S3 bucket.

The location is this worker's setting, never part of a scan. Each image has one name
there, so a new scan replaces its last report and the location holds the latest
report of every image. Cartography reads it that way: it treats the whole location
as the current state.
"""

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

from seizu_trivy_worker.images import ImageReference

_BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_ACCOUNT = re.compile(r"[0-9]{12}")


class ReportNotSavedError(RuntimeError):
    """A report could not be written. Its text is shown to users."""


class ReportStore(Protocol):
    def save(self, name: str, report: pathlib.Path) -> None:
        """Store the file as ``name``, replacing one already there. Blocks.

        A reader never sees part of a file. Raises :class:`ReportNotSavedError`.
        """

    def __str__(self) -> str: ...


def report_name(image: ImageReference, digest: str) -> str:
    """The report's path below the location. Made only of checked parts."""
    return f"{image.registry.replace(':', '_')}/{image.repository}/{digest.replace(':', '-')}.json"


class DirectoryStore:
    def __init__(self, root: str) -> None:
        self._root = pathlib.Path(root)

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
            raise ReportNotSavedError(
                f"the Trivy worker cannot write to its results directory: {exc.strerror}"
            ) from exc

    def __str__(self) -> str:
        return str(self._root)


class S3Store:
    def __init__(self, bucket: str, prefix: str, bucket_owner: str = "", client: Any = None) -> None:
        self._bucket = bucket
        self._prefix = prefix
        # S3 refuses the write if another account owns the bucket.
        self._owner = {"ExpectedBucketOwner": bucket_owner} if bucket_owner else {}
        self._client = client or boto3.client(
            "s3", config=Config(connect_timeout=10, read_timeout=60, retries={"mode": "standard", "max_attempts": 3})
        )

    def save(self, name: str, report: pathlib.Path) -> None:
        key = f"{self._prefix}/{name}" if self._prefix else name
        try:
            with report.open("rb") as body:
                self._client.put_object(
                    Bucket=self._bucket, Key=key, Body=body, ContentType="application/json", **self._owner
                )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "unknown error")
            raise ReportNotSavedError(f"the Trivy worker cannot write to its S3 results location: {code}") from exc
        except BotoCoreError as exc:
            raise ReportNotSavedError(
                f"the Trivy worker cannot write to its S3 results location: {type(exc).__name__}"
            ) from exc

    def __str__(self) -> str:
        return f"s3://{self._bucket}/{self._prefix}"


def open_store(location: str, bucket_owner: str = "") -> ReportStore:
    """The store for an absolute path or ``s3://bucket/prefix``. Raises ``ValueError``."""
    if bucket_owner and not _ACCOUNT.fullmatch(bucket_owner):
        raise ValueError("the bucket owner must be a 12-digit AWS account ID")
    if location.startswith("/"):
        if bucket_owner:
            raise ValueError("a bucket owner needs an s3:// location")
        return DirectoryStore(location)
    parts = urlsplit(location)
    if parts.scheme != "s3" or parts.query or parts.fragment or not _BUCKET.fullmatch(parts.netloc):
        raise ValueError(f"{location!r} is not a location. Use s3://bucket/prefix or an absolute path")
    return S3Store(parts.netloc, parts.path.strip("/"), bucket_owner)

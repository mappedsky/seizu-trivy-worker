"""The worker's settings, read once from its environment at startup."""

import re
from collections.abc import Mapping
from dataclasses import dataclass

from seizu_trivy_worker.images import AllowedRegistries, require_https
from seizu_trivy_worker.platforms import Platform, parse_platform

_SIZE = re.compile(r"([1-9][0-9]*)(MB|GB)")
_UNIT_BYTES = {"MB": 10**6, "GB": 10**9}


def size_bytes(value: str) -> int:
    """Read a size such as ``500MB`` or ``10GB``, in the units Trivy uses."""
    match = _SIZE.fullmatch(value)
    if not match:
        raise ValueError(f"{value!r} is not a size. Use a whole number of MB or GB, such as 10GB")
    return int(match[1]) * _UNIT_BYTES[match[2]]


@dataclass(frozen=True)
class Settings:
    allowed_registries: AllowedRegistries
    results_location: str
    results_bucket_owner: str = ""
    # Where SBOMs are kept; empty for beside the reports.
    sbom_location: str = ""
    temporal_address: str = "localhost:7233"
    temporal_namespace: str = "default"
    task_queue: str = "seizu-trivy"
    trivy_bin: str = "trivy"
    krane_bin: str = "krane"
    cache_dir: str = "/var/cache/trivy"
    # Mirrors of Trivy's databases; empty for Trivy's own.
    db_repository: str = ""
    java_db_repository: str = ""
    # What to scan of a multi-platform image when a scan does not say.
    default_platform: Platform = Platform("linux", "amd64")
    # Larger images, reports and SBOMs are refused.
    max_image_size: str = "10GB"
    max_report_size: str = "100MB"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        """Raises ``ValueError`` naming the variable that is missing or wrong."""

        def read(name: str, default: str = "") -> str:
            return env.get(name, "").strip() or default

        try:
            allowed = AllowedRegistries.parse(read("TRIVY_ALLOWED_REGISTRIES"))
        except ValueError as exc:
            raise ValueError(f"TRIVY_ALLOWED_REGISTRIES: {exc}") from None
        location = read("TRIVY_RESULTS_LOCATION")
        if not location:
            raise ValueError("TRIVY_RESULTS_LOCATION must be set, to s3://bucket/prefix or an absolute path")
        databases = {name: read(name) for name in ("TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY")}
        for name, repositories in databases.items():
            try:
                for repository in repositories.split(","):
                    require_https(repository.strip().partition("/")[0])
            except ValueError as exc:
                raise ValueError(f"{name}: {exc}") from None
        sizes = {
            "TRIVY_MAX_IMAGE_SIZE": read("TRIVY_MAX_IMAGE_SIZE", cls.max_image_size),
            "TRIVY_MAX_REPORT_SIZE": read("TRIVY_MAX_REPORT_SIZE", cls.max_report_size),
        }
        for name, size in sizes.items():
            try:
                size_bytes(size)
            except ValueError as exc:
                raise ValueError(f"{name}: {exc}") from None
        try:
            default_platform = parse_platform(read("TRIVY_DEFAULT_PLATFORM", str(cls.default_platform)))
        except ValueError as exc:
            raise ValueError(f"TRIVY_DEFAULT_PLATFORM: {exc}") from None
        return cls(
            allowed_registries=allowed,
            results_location=location,
            results_bucket_owner=read("TRIVY_RESULTS_S3_BUCKET_OWNER"),
            sbom_location=read("TRIVY_SBOM_LOCATION"),
            temporal_address=read("TEMPORAL_ADDRESS", cls.temporal_address),
            temporal_namespace=read("TEMPORAL_NAMESPACE", cls.temporal_namespace),
            task_queue=read("TRIVY_TASK_QUEUE", cls.task_queue),
            trivy_bin=read("TRIVY_BIN", cls.trivy_bin),
            krane_bin=read("KRANE_BIN", cls.krane_bin),
            default_platform=default_platform,
            cache_dir=read("TRIVY_CACHE_DIR", cls.cache_dir),
            db_repository=databases["TRIVY_DB_REPOSITORY"],
            java_db_repository=databases["TRIVY_JAVA_DB_REPOSITORY"],
            max_image_size=sizes["TRIVY_MAX_IMAGE_SIZE"],
            max_report_size=sizes["TRIVY_MAX_REPORT_SIZE"],
        )

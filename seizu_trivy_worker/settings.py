"""The worker's settings, read once from its environment at startup."""

from collections.abc import Mapping
from dataclasses import dataclass

from seizu_trivy_worker.images import AllowedRegistries


@dataclass(frozen=True)
class Settings:
    allowed_registries: AllowedRegistries
    results_location: str
    results_bucket_owner: str = ""
    temporal_address: str = "localhost:7233"
    temporal_namespace: str = "default"
    task_queue: str = "seizu-trivy"
    trivy_bin: str = "trivy"
    cache_dir: str = "/var/cache/trivy"
    # Mirrors of Trivy's databases; empty for Trivy's own.
    db_repository: str = ""
    java_db_repository: str = ""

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
        return cls(
            allowed_registries=allowed,
            results_location=location,
            results_bucket_owner=read("TRIVY_RESULTS_S3_BUCKET_OWNER"),
            temporal_address=read("TEMPORAL_ADDRESS", cls.temporal_address),
            temporal_namespace=read("TEMPORAL_NAMESPACE", cls.temporal_namespace),
            task_queue=read("TRIVY_TASK_QUEUE", cls.task_queue),
            trivy_bin=read("TRIVY_BIN", cls.trivy_bin),
            cache_dir=read("TRIVY_CACHE_DIR", cls.cache_dir),
            db_repository=read("TRIVY_DB_REPOSITORY"),
            java_db_repository=read("TRIVY_JAVA_DB_REPOSITORY"),
        )

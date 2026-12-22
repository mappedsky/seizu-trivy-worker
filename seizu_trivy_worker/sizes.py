"""Which images Trivy has already found to be within the size limit.

To measure an image, Trivy downloads and unpacks all of its layers, also those whose
analysis it has cached. A digest always names the same content, so one check is enough.
"""

import logging
import os
import pathlib
import uuid

logger = logging.getLogger(__name__)


class CheckedSizes:
    """A small file for each digest, kept with Trivy's cache, holding the limit it passed."""

    def __init__(self, cache_dir: str) -> None:
        self._directory = pathlib.Path(cache_dir) / "seizu-checked-sizes"

    def _path(self, digest: str) -> pathlib.Path:
        return self._directory / digest.replace(":", "-")

    def within(self, digest: str, limit: int) -> bool:
        """Whether the image is known to be no larger than ``limit`` bytes."""
        try:
            return int(self._path(digest).read_text()) <= limit
        except OSError, ValueError:
            return False

    def add(self, digest: str, limit: int) -> None:
        """Record that Trivy measured the image and accepted it under ``limit`` bytes."""
        # Never readable half written: a number cut short is a smaller limit.
        partial = self._directory / f".{uuid.uuid4().hex}.partial"
        try:
            self._directory.mkdir(parents=True, exist_ok=True)
            try:
                partial.write_text(str(limit))
                os.replace(partial, self._path(digest))
            finally:
                partial.unlink(missing_ok=True)
        except OSError as exc:
            # The next scan only measures it again.
            logger.warning("Could not record that %s is within the size limit: %s", digest, exc)

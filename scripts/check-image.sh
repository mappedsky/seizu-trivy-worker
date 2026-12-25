#!/usr/bin/env bash
# Check a built image as Seizu will use it: run the plugin's trivy_image_scan workflow
# on it, over a disposable Temporal server. It scans a public image for real, so it
# downloads Trivy's vulnerability database.
#
#   scripts/check-image.sh <image>
set -euo pipefail

image="${1:?usage: scripts/check-image.sh <image>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
# Temporal CLI, whose dev server keeps everything in memory.
temporal="temporalio/temporal:1.7.2@sha256:a715f1978c4d7d9b36fe6ef6e8aa414428f018a35f8e0f2b0c40c3cff9a9e634"
name="seizu-trivy-check-$$"

cleanup() {
  docker rm --force --volumes "${name}-worker" "${name}-temporal" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== runs as a non-root user"
test "$(docker run --rm --network none "$image" id -u)" = 10001

echo "== has the pinned Trivy version"
expected="$(sed -n 's|^FROM ghcr.io/aquasecurity/trivy:\([0-9.]*\)@.*|\1|p' "${root}/Dockerfile")"
if [[ ! "$expected" =~ ^[0-9]+(\.[0-9]+){2}$ ]]; then
  echo "could not read the pinned Trivy version from Dockerfile" >&2
  exit 1
fi
actual="$(docker run --rm --network none "$image" trivy --version | sed -n 's/^Version: //p')"
if [[ "$actual" != "$expected" ]]; then
  echo "expected Trivy ${expected} in ${image}, found ${actual}" >&2
  exit 1
fi

docker run --rm --network none "$image" krane version >/dev/null

echo "== refuses to start without its registries and location"
if docker run --rm --network none "$image" >/dev/null 2>&1; then
  echo "it started" >&2
  exit 1
fi

echo "== runs the plugin's scan"
docker network create "$name" >/dev/null
docker run --detach --name "${name}-temporal" --network "$name" --publish 127.0.0.1::7233 \
  "$temporal" server start-dev --headless --ip 0.0.0.0 >/dev/null
docker run --detach --name "${name}-worker" --network "$name" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:size=4g --volume /var/cache/trivy --volume /var/lib/trivy/reports \
  --env TRIVY_ALLOWED_REGISTRIES=public.ecr.aws/docker \
  --env TRIVY_RESULTS_LOCATION=/var/lib/trivy/reports \
  --env TRIVY_MAX_IMAGE_SIZE=2GB \
  --env TEMPORAL_ADDRESS="${name}-temporal:7233" \
  "$image" >/dev/null
for _ in $(seq 60); do
  if docker logs "${name}-worker" 2>&1 | grep -q "Trivy worker started"; then
    started=1
    break
  fi
  sleep 1
done
if [[ -z "${started:-}" ]]; then
  echo "the worker did not start" >&2
  docker logs "${name}-worker" >&2
  exit 1
fi
address="$(docker port "${name}-temporal" 7233/tcp | head -n 1)"
if ! uv run --project "$root" --frozen --no-sync python \
  "${root}/scripts/check_scan.py" --address "$address"; then
  docker logs "${name}-worker" >&2
  exit 1
fi

echo "== saved one complete report and SBOM for each platform"
docker exec "${name}-worker" python -c '
import json, pathlib
files = [path for path in pathlib.Path("/var/lib/trivy/reports").rglob("*") if path.is_file()]
reports = [path for path in files if path.suffix == ".json"]
assert len(reports) == 2, files
assert set(files) == {path.with_suffix(suffix) for path in reports for suffix in (".json", ".cdx")}, files
for report in reports:
    content = json.loads(report.read_text())
    assert content["Metadata"]["RepoDigests"]
    # As a scan of the image itself writes it, without the path of the SBOM.
    assert content["ArtifactType"] == "container_image"
    assert "image.cdx" not in report.read_text()
    assert json.loads(report.with_suffix(".cdx").read_text())["bomFormat"] == "CycloneDX"
    # So that the next scan does not download its layers again.
    assert (pathlib.Path("/var/cache/trivy/seizu-checked-sizes") / report.stem).is_file()
'

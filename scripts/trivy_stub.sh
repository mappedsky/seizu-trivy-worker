#!/bin/sh
# Stands in for the trivy command. `image` writes a small SBOM for the image, or fails for
# one whose name contains "missing" and for check_scan.py's multi-platform index. `sbom`
# writes a small report for the image an SBOM names.
for argument in "$@"; do
  case "$argument" in
    --output=*) output="${argument#--output=}" ;;
  esac
  target="$argument"
done
if [ "$1" = sbom ]; then
  repo_digest="$(sed -n 's/.*:RepoDigest", "value": "\([^"]*\)".*/\1/p' "$target")"
  cat >"$output" <<EOF
{"ArtifactType": "cyclonedx",
 "Metadata": {"RepoDigests": ["$repo_digest"]},
 "Results": [{"Vulnerabilities": [{"Severity": "HIGH"}, {"Severity": "LOW"}, {"Severity": "HIGH"}]}, {}]}
EOF
  exit
fi
case "$target" in
  *missing*)
    printf 'FATAL\tFatal error\tunable to find the specified image\n' >&2
    exit 1
    ;;
  *@sha256:de0eb0b3f2a4*)
    printf 'FATAL\tFatal error\tremote error: no child with platform 0123/none in index\n' >&2
    exit 1
    ;;
esac
cat >"$output" <<EOF
{"bomFormat": "CycloneDX", "metadata": {"component": {"properties": [
  {"name": "aquasecurity:trivy:RepoDigest", "value": "$target"}]}}}
EOF

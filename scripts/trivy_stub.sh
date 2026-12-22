#!/bin/sh
# Stands in for the trivy command: writes a small report for the image, or fails for
# one whose name contains "missing".
for argument in "$@"; do
  case "$argument" in
    --output=*) output="${argument#--output=}" ;;
  esac
  image="$argument"
done
case "$image" in
  *missing*)
    printf 'FATAL\tFatal error\tunable to find the specified image\n' >&2
    exit 1
    ;;
esac
digest="${image#*@}"
cat >"$output" <<EOF
{"ArtifactType": "container_image",
 "Metadata": {"RepoDigests": ["${image%@*}@${digest}"]},
 "Results": [{"Vulnerabilities": [{"Severity": "HIGH"}, {"Severity": "LOW"}, {"Severity": "HIGH"}]}, {}]}
EOF

#!/bin/sh
# Stands in for the krane command, with check_scan.py's images: their real manifests are in
# manifests/, under their digests. Any other name fails.
for argument in "$@"; do
  target="$argument"
done
manifest="$(dirname "$0")/manifests/${target##*@sha256:}"
if [ "$1" = manifest ] && [ -f "$manifest" ]; then
  exec cat "$manifest"
fi
printf 'Error: GET https://registry.example.com: MANIFEST_UNKNOWN: manifest unknown\n' >&2
exit 1

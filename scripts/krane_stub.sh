#!/bin/sh
# Stands in for the krane command, with one multi-platform index: check_scan.py's. Every
# other name is the image of one platform, or fails if it contains "missing".
command="$1"
for argument in "$@"; do
  target="$argument"
done
case "$target" in
  *missing*)
    printf 'Error: GET https://registry.example.com: MANIFEST_UNKNOWN: manifest unknown\n' >&2
    exit 1
    ;;
esac
if [ "$command" = digest ]; then
  echo "sha256:$(printf '%s' "$target" | sha256sum | cut -d ' ' -f 1)"
  exit
fi
case "$target" in
  *@sha256:de0eb0b3f2a4*)
    cat <<'JSON'
{"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
  {"mediaType": "application/vnd.oci.image.manifest.v1+json",
   "digest": "sha256:fd032399cd767f310a1d1274e81cab9f0fd8a49b3589eba2c3420228cd45b6a7",
   "platform": {"os": "linux", "architecture": "amd64"}},
  {"mediaType": "application/vnd.oci.image.manifest.v1+json",
   "digest": "sha256:8e37848f7b78cc19b37c74c616d919d8e50eb72f74dbc5f2c1f400debc97fae6",
   "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}}]}
JSON
    ;;
  *)
    echo '{"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {}, "layers": []}'
    ;;
esac

# Agent Guidelines

This repository builds the image that scans container images with Trivy for Seizu. The
workflow and the payloads are in mappedsky/seizu-trivy-worker-plugin, which this image
installs.

## Layout

| Path | What it is |
|---|---|
| `Dockerfile` | Python, Trivy's and krane's released binaries, the locked dependencies and the worker |
| `seizu_trivy_worker/activities.py` | The Temporal activities: scanning checks one image, lists its packages in an SBOM or reads the saved one, matches it and saves the report; authorizing only checks images |
| `seizu_trivy_worker/registry.py`, `platforms.py`, `azure_registry.py` | Looks up, with krane, which image a name stands for, and chooses one platform's of an index |
| `seizu_trivy_worker/images.py` | Reads image references and holds the registry allowlist. **The security boundary** |
| `seizu_trivy_worker/reports.py` | Where reports and SBOMs are kept: a directory or S3 |
| `seizu_trivy_worker/sizes.py` | Remembers which digests are within the size limit |
| `seizu_trivy_worker/settings.py`, `worker.py` | Settings, checked at startup, and the entry point |
| `seizu_trivy_worker/process.py`, `blocking.py`, `runtime.py` | Running a command, limiting blocking calls, and the Temporal worker. Nothing about Trivy |
| `scripts/check-image.sh`, `scripts/check_scan.py` | Run the plugin's workflow on a built image, with a real scan |

## Rules

- **Check every payload here.** Validation in Seizu is a courtesy to users; a payload
  can come from anyone who can write to the task queue.
- **An image is scanned only if the operator listed its registry.** Trivy sends it this
  worker's credentials. Hosts that registry then names are up to the network, so never
  describe the allowlist as a limit on connections. Compare whole host names, never patterns or substrings, and
  give Trivy only a reference that `parse_image` built.
- **Registries are HTTPS only.** `require_https` refuses the hosts for which Trivy's registry
  library falls back to HTTP. Compare it with `Registry.Scheme` in go-containerregistry when
  upgrading Trivy, and use it for any new setting that names a registry.
- **Where reports and SBOMs go is a setting,** never part of a payload, and so is every Trivy
  option. A new one is a constant or a worker variable.
- **Trivy's and krane's environment is `_PASSED_ENV` alone.** Never pass on `TRIVY_*`: each one is
  an option, and `TRIVY_USERNAME` and `TRIVY_PASSWORD` go to every registry.
- **What Trivy reads and writes is untrusted.** Use nothing from a report unchecked,
  above all in a report's name.
- **One report for each digest,** wherever the image was scanned, and never readable half
  written. Cartography matches reports by digest and reads the whole location as the
  current state, so a second report would keep findings alive. The last scan to finish wins.
- **Every report is made from an SBOM,** also in a full scan. `trivy image` and `trivy sbom`
  name some packages' versions differently, and cartography builds package ids from them, so
  a graph fed by both would change with each kind of scan. `_finish_report` undoes the places
  where Trivy names the SBOM's file instead of the image.
- **An SBOM only saves work.** Any trouble reading one, Trivy's included, means a full scan, and
  trouble saving one is only logged, after the report is saved. Every wait for its store goes
  through `BlockingCalls`, and everything done with a saved SBOM, parsing and stopping Trivy
  included, fits in half the scan's time and writes only to files of its own.
  It is used only for an image named by digest, and only if it is whole and names that digest.
  Its name must not end in `.json`, or cartography reads it.
- **Check the registry before using an SBOM** too, although the registry is not contacted.
- **Never scan another platform of an index than the one asked for.** An index that lacks it is refused. Only a
  scan that names none gets the default, or the image's only one.
- **Check the registry before looking an image up.** krane sends it this worker's credentials too. What an
  index says is untrusted: check each digest, and each manifest against its digest before it is read or remembered.
  krane does not for every type, and what is remembered counts for every registry.
- **Sign in to Azure registries here, not with krane** (`azure_registry.py`): it asks for a token that a
  registry can be set to refuse. Keep to what Trivy does, so that a lookup works wherever a scan would.
- **Say which images a lookup did not get to** (`not_reached`). Seizu asks for them again, and counts no attempt.
- **Never report on a multi-platform index.** `resolve_images` turns one into an image first. Asking for a platform it does not have makes
  Trivy fail on one, and `make check` scans a real one. An index names its own platforms, so
  the one asked for is random for each scan. The message decides only between refused and failed.
- **Skip the size check only for a digest that passed it** (`sizes.py`), never for a tag.
- **Every refusal and timeout has a `ScanReason`,** set where it happens. It is copied into the graph,
  so it never holds text from Trivy or a registry.
- **Payload fields** are added in the plugin, with defaults. A field this worker must
  not ignore needs a new activity name there.
- **The Git release tag starts with Trivy's version.** The publish workflow checks it against the pinned image.
  Worker fixes use an optional fourth number. The plugin has its own version.
- **`process.py`, `blocking.py` and `runtime.py` stay free of Trivy,** so that they can move to a
  library shared with seizu-cartography-worker.
- **Never a shell.**
- **Pin everything:** images by digest, packages through `uv.lock`, releases at least
  seven days old except the plugin's.
- **Workflows** start from `permissions: {}`, grant per job, and check out with
  `persist-credentials: false`. `zizmor` and `actionlint` run in pre-commit.

## Commands

```bash
make test     # pytest
make lint     # pre-commit on every file
make check    # build, then scripts/check-image.sh
```

After editing `pyproject.toml`, run `uv lock` and commit both files together.
README.md has the steps for a Trivy upgrade.

# seizu-trivy-worker

A container image that scans container images for vulnerabilities with
[Trivy](https://trivy.dev), for [Seizu](https://github.com/mappedsky/seizu)'s
workflows: Trivy's released binary, pinned, plus a small
[Temporal](https://temporal.io) activity worker.

The `trivy_image_scan` activity and its workflow belong to
[seizu-trivy-worker-plugin](https://github.com/mappedsky/seizu-trivy-worker-plugin),
which Seizu's image includes. This image downloads each image straight from its
registry, without a container runtime, scans it, and writes one JSON
report and one SBOM, its list of packages. Later scans can use the SBOM alone.

## Running it

```bash
docker run \
  -e TEMPORAL_ADDRESS=temporal:7233 \
  -e TRIVY_ALLOWED_REGISTRIES=123456789012.dkr.ecr.us-east-1.amazonaws.com,ghcr.io/acme \
  -e TRIVY_RESULTS_LOCATION=s3://acme-security-reports/trivy \
  -v trivy-cache:/var/cache/trivy \
  ghcr.io/mappedsky/seizu-trivy-worker:0.77.0.2
```

It makes outbound connections only, to the hosts in [Network access](#network-access).

- **Each worker scans one image at a time.** For more, run more replicas and set
  `TRIVY_PARALLEL_SCANS` in Seizu to their number.
- **Give each replica its own `/var/cache/trivy`.** It holds Trivy's vulnerability
  database, about 2 GB unpacked, and more once an image has Java packages. Trivy locks
  it, so replicas can't share one. Without a volume, each start downloads it again.
- **Give `/tmp` a volume with a size limit**, such as a Kubernetes `emptyDir` with
  `sizeLimit`. It holds the unpacked layers of the image being scanned and downloads of
  Trivy's databases, so allow for `TRIVY_MAX_IMAGE_SIZE` and about 2 GB more.
- **Keep `/var/cache/trivy` between restarts.** Trivy downloads
  every layer of an image to check it against `TRIVY_MAX_IMAGE_SIZE`. The worker remembers
  there which digests passed, and later scans of them download only layers whose analysis is
  not cached. It also remembers which images a multi-platform one has, which saves requests
  that count against a registry's limits.
- The rest of the file system can be read-only, and the container needs no capabilities.

### Tags

| Tag | Published from |
|---|---|
| `0.77.0.2`, `latest` | The `v0.77.0.2` release |
| `edge` | The latest commit on `main` |
| `sha-<commit>` | Every commit on `main`, and every release |

A version is the Trivy release in the image, with an optional fourth number for our own
fixes. It is independent of the plugin's and Seizu's versions: upgrade the worker
whenever a new Trivy is out.

Images carry a signed provenance attestation:

```bash
gh attestation verify oci://ghcr.io/mappedsky/seizu-trivy-worker:0.77.0.2 \
  --repo mappedsky/seizu-trivy-worker
```

## Configuration

| Variable | Default | What it controls |
|---|---|---|
| `TRIVY_ALLOWED_REGISTRIES` | required | Comma-separated registries whose images may be scanned, below |
| `TRIVY_DEFAULT_PLATFORM` | `linux/amd64` | What to scan of a [multi-platform image](#multi-platform-images) when a scan names no platform |
| `TRIVY_RESULTS_LOCATION` | required | Where reports go: `s3://bucket/prefix` or an absolute path |
| `TRIVY_RESULTS_S3_BUCKET_OWNER` | none | The AWS account that must own the bucket. S3 refuses the write otherwise |
| `TRIVY_SBOM_LOCATION` | beside the reports | Where [SBOMs](#scanning-from-an-sbom) are kept: `s3://bucket/prefix` or an absolute path. Its bucket must have the same owner |
| `TEMPORAL_ADDRESS` | `localhost:7233` | Temporal's frontend |
| `TEMPORAL_NAMESPACE` | `default` | The namespace Seizu uses |
| `TRIVY_TASK_QUEUE` | `seizu-trivy` | The task queue to poll. Set the same value on Seizu's web service and Temporal worker |
| `TRIVY_CACHE_DIR` | `/var/cache/trivy` | Trivy's databases and layer cache |
| `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY` | Trivy's own | Mirrors of Trivy's databases |
| `TRIVY_MAX_IMAGE_SIZE` | `10GB` | Images larger than this, packed or unpacked, are refused. In whole `MB` or `GB` |
| `TRIVY_MAX_REPORT_SIZE` | `100MB` | An image with a larger report or SBOM is refused. This worker and cartography read a report into memory, which takes several times its size |
| `LOG_LEVEL` | `INFO` | The worker's own log level |

The worker writes one JSON log record per line to stderr. Exception tracebacks are part of the same record.

Trivy's other `TRIVY_*` variables have no effect here.

### Allowed registries

Trivy signs in to the registry an image names, with this worker's credentials. The
images come from a workflow's query, so **an image in a registry you did not list is
refused**.

This decides which images are scanned, not where the worker connects: a registry tells
Trivy which host to sign in at, and which hosts serve its layers. Limit those with
[your network](#network-access).

An entry is a host, with its port if it has one, and optionally the start of a
repository name: `ghcr.io`, `ghcr.io/acme`, `registry.example.com:5000`. List each
Amazon ECR account and region. There are no wildcards. Docker Hub is `docker.io`, and
its official images are in `docker.io/library`.

**Registries are reached over HTTPS only.** For `localhost` and private IP addresses, Trivy
falls back to plain HTTP and sends the registry's credentials with it, so the worker does not
start with one listed here or as a database mirror. Use a DNS name with a certificate.

### Multi-platform images

A tag or digest can name an index of several images, one for each platform. The worker scans
one of them, by its own digest, which is what cartography attaches findings to. It looks that
up with [krane](https://github.com/google/go-containerregistry), which signs in to
registries as Trivy does. For Azure Container Registry, the worker gets krane the same kind of
token that Trivy uses.

- A scan can name the platform, as `os/architecture[/variant]`. **An image without it is refused.**
- An index can list other indexes. They are read in order until the platform is found, up to 16 and 3 deep. If it is
  not found in those, the image is refused.
- Otherwise it is `TRIVY_DEFAULT_PLATFORM`, or the only platform the image has. A part that the scan calls
  `unknown` is also the default's.
- An image that is for one platform only is scanned whatever platform is named: it is what a
  container of that name runs.
- Seizu asks for this since plugin `0.4.0`. For an older one, multi-platform images are refused.

### Network access

A registry you allow can send Trivy to other hosts, so keep the worker off networks where
that would matter, and **allow only the outbound connections it needs**:

| Destination | For |
|---|---|
| Temporal | Work and results |
| The registries you allow | Manifests |
| Their sign-in hosts | `auth.docker.io` for Docker Hub; `api.ecr.<region>.amazonaws.com` and `sts.<region>.amazonaws.com` for Amazon ECR; `login.microsoftonline.com` for Azure |
| The hosts that serve their layers | `production.cloudflare.docker.com` for Docker Hub; `pkg-containers.githubusercontent.com` for GitHub; `prod-<region>-starport-layer-bucket.s3.<region>.amazonaws.com` for Amazon ECR; `*.blob.core.windows.net` for Azure |
| `mirror.gcr.io` and `ghcr.io`, or your mirrors | Trivy's databases |
| S3 | Reports and SBOMs, unless they go to a directory |
| Your platform's credential endpoint | Only if the worker's role comes from one |

These hosts belong to the registries and can change; check their documentation.

- **By host name:** run an egress proxy that allows these, set `HTTPS_PROXY`,
  `HTTP_PROXY` and `NO_PROXY` on the worker (with Temporal in `NO_PROXY`), and block
  every other way out.
- **By address:** block private ranges except for Temporal, and any registry or mirror of
  yours, with a Kubernetes network policy or a security group.
- **Block instance metadata** (`169.254.169.254`) unless the worker's credentials come
  from it. Prefer a role for the pod or task: EKS Pod Identity uses `169.254.170.23`, ECS
  `169.254.170.2`, and IRSA only STS.

### Registry credentials

| Registry | Credentials |
|---|---|
| Amazon ECR | The AWS SDK's usual ones: a role for the pod or task, or `AWS_*` variables. Needs `ecr:GetAuthorizationToken`, `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer` |
| Google Artifact Registry | Workload identity, or a key file named by `GOOGLE_APPLICATION_CREDENTIALS` |
| Azure Container Registry | `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, and `AZURE_CLIENT_SECRET` or `AZURE_FEDERATED_TOKEN_FILE` |
| Any other | A Docker `config.json` mounted at `/etc/trivy/docker/config.json`, which holds credentials for each registry. Credential helpers are not in the image |

`TRIVY_USERNAME` and `TRIVY_PASSWORD` are not supported: Trivy would send them to every
registry. Give the worker read access only.

## Where reports go

Each image has one report, named by its digest:

```
<location>/sha256-<digest>.json
```

An image that is in several registries or repositories shares one report, because its
content is the same. **The last scan to finish replaces the report**, also when two
overlap. A reader never sees part of one.

- **S3** suits most deployments: several workers can write to it, and it needs no
  shared volume. Writing needs `s3:PutObject` under the prefix (and
  `kms:GenerateDataKey` for a bucket with its own KMS key). SBOMs also need
  [read access](#scanning-from-an-sbom), and `kms:Decrypt` with such a key. Bucket settings such as
  encryption are yours. Set `TRIVY_RESULTS_S3_BUCKET_OWNER` if you know the account.
- **A directory** suits one host, or a volume that several pods can mount. It must be
  writable by uid 10001. `/var/lib/trivy/reports` in the image already is.

Give reports a prefix or directory of their own. **Whoever can write there can change
what your graph says about vulnerabilities.**

Reports of images you no longer scan stay. Remove them with an S3 lifecycle rule, with
an expiry well above the time between scans.

### Scanning from an SBOM

A full scan downloads the image, lists its packages in an SBOM, and matches those with
Trivy's vulnerability database. The SBOM is kept:

```
<SBOM location>/sha256-<digest>.cdx
```

When Seizu's records say the last full scan is recent enough, it asks for a scan from the
SBOM. That finds new vulnerabilities in the same packages, in well under a second and
**without downloading the image**, so it needs no layer cache and works in a new container. An
image named by its own digest needs no registry at all. A tag, or the digest of a
[multi-platform image](#multi-platform-images), is looked up there first.

- **A full scan is done instead** when the SBOM is missing, damaged, rejected by Trivy or
  can't be read. The worker logs why, unless it is only missing.
- **The report doesn't depend on the SBOM's location.** If the SBOM can't be saved, the
  worker logs an error and the next scan is a full one.
- **Packages are as the last full scan listed them.** Seizu asks for a full one again after a
  week by default, which also picks up packages that a newer Trivy can detect.
- **On S3, reading needs `s3:GetObject`** under the SBOM location, besides `s3:PutObject`.
  Without it every scan is a full one. With `s3:ListBucket` too, S3 tells a missing file
  from a refused one, and the log is quieter.
- **Whoever can write there can hide vulnerabilities,** as with reports.
- Cartography ignores SBOMs beside the reports, as it reads only `.json`. A location of
  their own lets them have their own access and expiry. Keep them longer than the time
  between full scans.

**A new container still downloads the vulnerability database,** about 150 MB and 2 GB
unpacked. Let one container scan many images, or keep `/var/cache/trivy`.

### Loading them with cartography

Cartography's `trivy` module reads every report in one location, and matches each to an
image in the graph by digest. On
[seizu-cartography-worker](https://github.com/mappedsky/seizu-cartography-worker):

- **S3:** set `CARTOGRAPHY_TRIVY_SOURCE` to the same URL, ending with `/`, as in
  `s3://bucket/prefix/`. This needs version `0.146.0.1` or later.
- **A directory:** mount it at `/etc/cartography/reports/trivy`, read-only.

The module removes findings it did not see again. It must therefore find the reports of
all images, not only the last scan's, which is why this worker keeps one location.

## Security model

- **The worker trusts no payload.** Anyone who can write to the task queue can send
  one. A payload names an image, its platform, a time limit and whether an SBOM will do; the image is checked here against the
  allowed registries, whatever Seizu checked before. Seizu also asks it before showing the
  findings of an earlier scan, so an image it would refuse shows none.
- **The allowed registries limit images, not connections.** Limit those with
  [your network](#network-access).
- **Users choose images, never commands, registries or locations.** The worker builds
  Trivy's argument list itself and never uses a shell.
- **Trivy and krane get a minimal environment:** what it needs to reach and sign in to registries.
- **Images are untrusted.** Trivy unpacks them in a temporary directory, ignores
  configuration files, and makes no requests about their contents. It still holds the
  worker's credentials while it does, so give them read access to images, write
  access to reports, read and write access to SBOMs, and nothing more.
- **Nothing of Seizu's is here** but the plugin package: no settings or credentials.
- **Every input is pinned:** images by digest, Python packages by hash, actions and
  hooks by commit. The image runs as uid 10001. Trivy's telemetry is off.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Developing

```bash
make test    # unit tests, including the plugin's workflow against this code
make lint    # pre-commit on every file, including mypy
make check   # build the image, then run the plugin's workflow and a real scan on it
```

### Upgrading Trivy

1. Change the release and digest in the `Dockerfile`, to a release at least seven days
   old. Trivy's releases
   [have been compromised before](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23),
   so check its advisories first.
2. Set this repository's version in `pyproject.toml`, and `__version__` in
   `seizu_trivy_worker/__init__.py`, to the same release. Run `uv lock`.
3. Run `make check`, merge, and tag `v<version>`.

Move krane to its latest release at least seven days old at the same time, and check that its
registry library still falls back to HTTP only for the hosts `require_https` refuses.

For a fix of our own, add or raise the fourth number of the version instead.

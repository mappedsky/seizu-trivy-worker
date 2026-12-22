import pytest

from seizu_trivy_worker.images import AllowedRegistries, ImageRefusedError, may_use_http, parse_image

DIGEST = "sha256:" + "a" * 64


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("nginx", "docker.io/library/nginx:latest"),
        ("acme/app:1.2", "docker.io/acme/app:1.2"),
        ("index.docker.io/library/nginx:1", "docker.io/library/nginx:1"),
        ("localhost:5000/app", "localhost:5000/app:latest"),
        ("registry.example.com:5000/team/app:v1", "registry.example.com:5000/team/app:v1"),
        (f"ghcr.io/acme/app@{DIGEST}", f"ghcr.io/acme/app@{DIGEST}"),
        (f"ghcr.io/acme/app:v1@{DIGEST}", f"ghcr.io/acme/app@{DIGEST}"),
        (f"ghcr.io/a__b/c-d.e@{DIGEST}", f"ghcr.io/a__b/c-d.e@{DIGEST}"),
    ],
)
def test_references_are_read_as_docker_reads_them(value: str, expected: str) -> None:
    assert str(parse_image(value)) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        " ",
        "--server=http://example.com",
        "-app",
        "https://ghcr.io/acme/app",
        "ghcr.io/../../etc/passwd",
        "ghcr.io/acme/../app",
        "ghcr.io/acme//app",
        "ghcr.io/",
        "ghcr.io/acme/app:",
        "ghcr.io/acme/app:a b",
        "ghcr.io/acme/app\n--config=x",
        "ghcr.io/acme/app:v1\n",
        "ghcr.io/acme/app@sha256:abc",
        f"ghcr.io/acme/app@{DIGEST}@{DIGEST}",
        "user:pass@ghcr.io/acme/app",
        "ghcr.io@evil.example.com/app",
        "ghcr.io/ACME/app",
        "ghcr.io:123456/app",
        "ghcr.io\\@evil.example.com/app",
        "ghcr.io/" + "a" * 300,
    ],
)
def test_anything_else_is_refused(value: str) -> None:
    with pytest.raises(ImageRefusedError):
        parse_image(value)


@pytest.mark.parametrize(
    ("allowed", "image", "scanned"),
    [
        ("ghcr.io", "ghcr.io/acme/app", True),
        ("ghcr.io/acme", "ghcr.io/acme/app", True),
        ("ghcr.io/acme/app", "ghcr.io/acme/app", True),
        ("ghcr.io/acme/", "ghcr.io/acme/app", True),
        ("ghcr.io/acme", "ghcr.io/acme-evil/app", False),
        ("ghcr.io", "ghcr.io.evil.example.com/app", False),
        ("ghcr.io", "evil.example.com/ghcr.io/app", False),
        ("ghcr.io", "ghcr.io:8443/acme/app", False),
        ("ghcr.io", "nginx", False),
        ("quay.io, docker.io", "nginx", True),
        ("index.docker.io/library", "nginx", True),
        ("docker.io/library", "acme/app", False),
        (
            "1111.dkr.ecr.us-east-1.amazonaws.com",
            "1111.dkr.ecr.us-east-1.amazonaws.com.evil.example.com/app",
            False,
        ),
        ("ghcr.io", "169.254.169.254/latest", False),
    ],
)
def test_only_listed_registries_are_scanned(allowed: str, image: str, scanned: bool) -> None:
    registries = AllowedRegistries.parse(allowed)
    if scanned:
        registries.check(parse_image(image))
    else:
        with pytest.raises(ImageRefusedError, match="TRIVY_ALLOWED_REGISTRIES"):
            registries.check(parse_image(image))


@pytest.mark.parametrize("value", ["", " , ", "*", "*.amazonaws.com", "https://ghcr.io", "ghcr.io/*", "ghcr.io/a b"])
def test_a_list_that_is_empty_or_unclear_is_an_error(value: str) -> None:
    with pytest.raises(ValueError, match="registr"):
        AllowedRegistries.parse(value)


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("10.0.0.5", True),
        ("172.16.3.4:5000", True),
        ("192.168.1.1", True),
        ("127.0.0.1:5000", True),
        ("localhost", True),
        ("localhost:5000", True),
        ("registry.localhost:5000", True),
        ("registry.example.com:5000", False),
        ("localhost.example.com", False),
        ("10.0.0.5.example.com", False),
        ("8.8.8.8", False),
    ],
)
def test_hosts_trivy_may_reach_without_tls(host, expected):
    assert may_use_http(host) is expected

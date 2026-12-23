import io
import pathlib
from typing import Any

import boto3
import pytest
from botocore.exceptions import EndpointConnectionError
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber

from seizu_trivy_worker.reports import DirectoryStore, FileNotSavedError, S3Store, open_store, report_name, sbom_name

DIGEST = "sha256:" + "a" * 64


@pytest.fixture
def report(tmp_path: pathlib.Path) -> pathlib.Path:
    path = tmp_path / "source.json"
    path.write_text("{}")
    return path


@pytest.fixture
def s3() -> Any:
    return boto3.client("s3")


def test_a_report_is_named_by_its_digest() -> None:
    assert report_name(DIGEST) == f"sha256-{'a' * 64}.json"


def test_cartography_does_not_read_sboms() -> None:
    # Its trivy module takes every file whose name ends in .json.
    assert sbom_name(DIGEST) == f"sha256-{'a' * 64}.cdx"


def test_a_directory_keeps_only_the_latest_complete_report(tmp_path: pathlib.Path, report: pathlib.Path) -> None:
    root = tmp_path / "reports"
    store = DirectoryStore(str(root))
    store.save("ghcr.io/app/x.json", report)
    report.write_text('{"new": true}')
    store.save("ghcr.io/app/x.json", report)
    assert [path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()] == ["ghcr.io/app/x.json"]
    assert (root / "ghcr.io/app/x.json").read_text() == '{"new": true}'


def test_a_directory_that_cannot_be_written_is_explained(tmp_path: pathlib.Path, report: pathlib.Path) -> None:
    (tmp_path / "file").write_text("")
    with pytest.raises(FileNotSavedError, match="cannot write to its results directory"):
        DirectoryStore(str(tmp_path / "file")).save("x.json", report)


@pytest.mark.parametrize(("prefix", "key"), [("", "app/x.json"), ("trivy/images", "trivy/images/app/x.json")])
def test_s3_writes_below_the_prefix_for_the_expected_owner(
    s3: Any, report: pathlib.Path, prefix: str, key: str
) -> None:
    with Stubber(s3) as stub:
        expected = {
            "Bucket": "reports",
            "Key": key,
            "Body": ANY,
            "ContentType": "application/json",
            "ExpectedBucketOwner": "123456789012",
        }
        stub.add_response("put_object", {}, expected)
        S3Store("reports", prefix, "123456789012", client=s3).save("app/x.json", report)
        stub.assert_no_pending_responses()


def test_an_s3_refusal_names_the_reason_but_not_the_bucket(s3: Any, report: pathlib.Path) -> None:
    with Stubber(s3) as stub:
        stub.add_client_error("put_object", service_error_code="AccessDenied")
        with pytest.raises(FileNotSavedError, match="AccessDenied") as excinfo:
            S3Store("private-bucket", "", client=s3).save("x.json", report)
    assert "private-bucket" not in str(excinfo.value)


def test_an_unreachable_s3_is_explained(report: pathlib.Path) -> None:
    class Unreachable:
        def put_object(self, **_: Any) -> None:
            raise EndpointConnectionError(endpoint_url="https://s3.invalid")

    with pytest.raises(FileNotSavedError, match="EndpointConnectionError"):
        S3Store("reports", "", client=Unreachable()).save("x.json", report)


@pytest.mark.parametrize(
    ("location", "shown"),
    [("s3://reports", "s3://reports/"), ("s3://reports/a/b/", "s3://reports/a/b"), ("/data/reports", "/data/reports")],
)
def test_locations(location: str, shown: str) -> None:
    assert str(open_store(location)) == shown


@pytest.mark.parametrize(
    ("location", "owner"),
    [
        ("reports", ""),
        ("./reports", ""),
        ("s3://", ""),
        ("s3://Bad_Bucket/x", ""),
        ("s3://reports/x?versionId=1", ""),
        ("https://example.com/upload", ""),
        ("gs://reports/x", ""),
        ("s3://reports", "not-an-account"),
        ("/data/reports", "123456789012"),
    ],
)
def test_other_locations_are_errors(location: str, owner: str) -> None:
    with pytest.raises(ValueError):
        open_store(location, owner)


def test_a_directory_returns_what_it_kept(tmp_path: pathlib.Path, report: pathlib.Path) -> None:
    store = DirectoryStore(str(tmp_path / "sboms"))
    target = tmp_path / "target"
    assert store.load("x.cdx", target, 100) is False
    store.save("x.cdx", report)
    assert store.load("x.cdx", target, 1) is False
    assert store.load("x.cdx", target, 100) is True
    assert target.read_text() == "{}"


@pytest.mark.parametrize(("limit", "loaded"), [(100, True), (1, False)])
def test_s3_returns_what_it_kept(s3: Any, tmp_path: pathlib.Path, limit: int, loaded: bool) -> None:
    found = {"Body": StreamingBody(io.BytesIO(b"{}"), 2), "ContentLength": 2}
    with Stubber(s3) as stub:
        expected = {"Bucket": "sboms", "Key": "a/x.cdx", "ExpectedBucketOwner": "123456789012"}
        stub.add_response("get_object", found, expected)
        assert S3Store("sboms", "a", "123456789012", client=s3).load("x.cdx", tmp_path / "t", limit) is loaded
    assert not loaded or (tmp_path / "t").read_text() == "{}"


@pytest.mark.parametrize("code", ["NoSuchKey", "AccessDenied"])
def test_a_file_s3_does_not_return_is_only_missing(s3: Any, tmp_path: pathlib.Path, code: str) -> None:
    with Stubber(s3) as stub:
        stub.add_client_error("get_object", service_error_code=code)
        assert S3Store("sboms", "", client=s3).load("x.cdx", tmp_path / "t", 100) is False


def test_a_connection_lost_while_reading_is_only_missing(s3: Any, tmp_path: pathlib.Path) -> None:
    # Shorter than S3 said.
    found = {"Body": StreamingBody(io.BytesIO(b"{"), 2), "ContentLength": 2}
    with Stubber(s3) as stub:
        stub.add_response("get_object", found)
        assert S3Store("sboms", "", client=s3).load("x.cdx", tmp_path / "t", 100) is False

import pathlib

import pytest

from seizu_trivy_worker.sizes import CheckedSizes

_DIGEST = "sha256:" + "a" * 64


def test_a_record_cut_short_is_not_trusted(tmp_path, monkeypatch):
    sizes = CheckedSizes(str(tmp_path))

    def full_disk(path: pathlib.Path, text: str) -> int:
        with path.open("w") as file:
            file.write(text[:5])
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(pathlib.Path, "write_text", full_disk)
        sizes.add(_DIGEST, 10_000_000_000)
    assert not sizes.within(_DIGEST, 1_000_000_000)
    assert [path for path in tmp_path.rglob("*") if path.is_file()] == []


@pytest.mark.parametrize("content", ["", "10GB"])
def test_an_unreadable_record_is_not_trusted(tmp_path, content):
    sizes = CheckedSizes(str(tmp_path))
    sizes.add(_DIGEST, 1)
    (record,) = (path for path in tmp_path.rglob("*") if path.is_file())
    record.write_text(content)
    assert not sizes.within(_DIGEST, 10**12)

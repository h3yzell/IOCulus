"""Tests for the MISP warning-list installer (no network: GitHub is faked)."""
import json

import pytest

import scripts.update_warninglists as upd
from ioculus.warninglists import load_warninglists

COMMIT = "0123456789abcdef0123456789abcdef01234567"
LIST_JSON = {
    "public-dns-v4": {"name": "List of known IPv4 public DNS resolvers", "version": 20240101,
                      "type": "cidr", "category": "false-positive",
                      "matching_attributes": ["ip-src", "ip-dst"], "list": ["8.8.8.8", "1.1.1.1"]},
    "whats-my-ip": {"name": "List of known IP lookup services", "version": 20240202,
                    "type": "hostname", "matching_attributes": ["hostname", "domain"],
                    "list": ["ip-adress.com"]},
    "broken": {"name": "Unsupported", "version": 1, "type": "fuzzy", "list": ["x"]},
}


class FakeResponse:
    def __init__(self, status_code, body=b""):
        self.status_code = status_code
        self.content = body
        self.text = body.decode("utf-8")

    def raise_for_status(self):
        if self.status_code >= 400:
            raise upd.requests.HTTPError(f"HTTP {self.status_code}")


class FakeSession:
    def __init__(self):
        self.urls = []

    def get(self, url, headers=None, timeout=None):
        self.urls.append(url)
        if url == upd.COMMIT_API.format(ref="main"):
            return FakeResponse(200, COMMIT.encode())
        for slug, data in LIST_JSON.items():
            if url == upd.RAW_LIST.format(commit=COMMIT, slug=slug):
                return FakeResponse(200, json.dumps(data).encode())
        return FakeResponse(404)


@pytest.fixture
def session(monkeypatch):
    fake = FakeSession()
    monkeypatch.setattr(upd.requests, "Session", lambda: fake)
    return fake


def test_installs_lists_unchanged_with_a_pinned_manifest(tmp_path, session):
    stale = tmp_path / "old-list"
    stale.mkdir()
    (stale / "list.json").write_text("{}", encoding="utf-8")
    (tmp_path / "README.md").write_text("keep me", encoding="utf-8")

    rc = upd.main(["--lists", "public-dns-v4,whats-my-ip", "--out", str(tmp_path)])
    assert rc == 0

    raw = (tmp_path / "public-dns-v4" / "list.json").read_bytes()
    assert json.loads(raw) == LIST_JSON["public-dns-v4"]
    assert not stale.exists()                                   # deselected list removed
    assert (tmp_path / "README.md").read_text(encoding="utf-8") == "keep me"

    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["commit"] == COMMIT and manifest["ref"] == "main"
    assert [(x["slug"], x["version"], x["entries"]) for x in manifest["lists"]] == [
        ("public-dns-v4", "20240101", 2), ("whats-my-ip", "20240202", 1)]
    assert all(COMMIT in u for u in session.urls[1:])           # every list from one commit

    assert [wl.slug for wl in load_warninglists(tmp_path)] == ["public-dns-v4", "whats-my-ip"]


def test_a_full_commit_sha_is_used_without_asking_github(tmp_path, session):
    assert upd.main(["--lists", "whats-my-ip", "--ref", COMMIT, "--out", str(tmp_path)]) == 0
    assert session.urls == [upd.RAW_LIST.format(commit=COMMIT, slug="whats-my-ip")]


def test_unknown_names_install_nothing_unless_allowed(tmp_path, session, capsys):
    assert upd.main(["--lists", "whats-my-ip,no-such-list", "--out", str(tmp_path)]) == 1
    assert "no-such-list" in capsys.readouterr().out
    assert not tmp_path.joinpath("whats-my-ip").exists()

    assert upd.main(["--lists", "whats-my-ip,no-such-list", "--out", str(tmp_path),
                     "--allow-missing"]) == 0
    assert tmp_path.joinpath("whats-my-ip", "list.json").is_file()


def test_unparseable_lists_and_unsafe_names_install_nothing(tmp_path, session):
    assert upd.main(["--lists", "whats-my-ip,broken", "--out", str(tmp_path)]) == 1
    assert list(tmp_path.iterdir()) == []
    assert upd.main(["--lists", "../outside", "--out", str(tmp_path)]) == 1
    assert session.urls == [upd.COMMIT_API.format(ref="main")] + [   # nothing fetched for it
        upd.RAW_LIST.format(commit=COMMIT, slug=s) for s in ("whats-my-ip", "broken")]

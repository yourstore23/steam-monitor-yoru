import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import fetch_client as F  # noqa: E402


def make_zip(client: bytes, ui: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("steamclient64.dll", client)
        z.writestr("SteamUI.dll", ui)
    return buf.getvalue()


def make_manifest(version: str, filename: str) -> bytes:
    return (
        '"win64"\n{\n'
        f'\t"version"\t\t"{version}"\n'
        '\t"bins_win64"\n\t{\n'
        f'\t\t"file"\t\t"{filename}"\n'
        "\t}\n}\n"
    ).encode()


class FetchClientTests(unittest.TestCase):
    def run_fetch(self, tmp: Path, versions: dict, published: list[str], channels: list[str]):
        vfile = tmp / "versions.json"
        if versions is not None:
            vfile.write_text(json.dumps(versions))
        out = tmp / "bins"
        argv = [
            "fetch_client.py", "--out", str(out),
            "--channels", *channels,
            "--published-shas", *published,
            "--versions-file", str(vfile),
        ]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            return F.main(), vfile

    def manifest_for(self, channel: str, version: str) -> bytes:
        return make_manifest(version, f"{channel}.zip")

    def test_promotes_beta_build_to_stable_without_download(self):
        client, ui = b"client", b"ui"
        zip_bytes = make_zip(client, ui)
        shas = [hashlib.sha256(client).hexdigest(), hashlib.sha256(ui).hexdigest()]
        versions = {"100": {"channel": "beta", "steamclient64.dll": shas[0], "SteamUI.dll": shas[1]}}
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            def fake(url: str) -> bytes:
                if url == F.CHANNEL_MANIFESTS["stable"]:
                    return self.manifest_for("stable", "100")
                if url == F.CHANNEL_MANIFESTS["beta"]:
                    return self.manifest_for("beta", "100")
                return zip_bytes

            with mock.patch.object(F, "fetch_url", fake):
                code, vfile = self.run_fetch(tmp, versions, shas, ["stable", "beta"])
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(vfile.read_text())["100"]["channel"], "stable")
            self.assertFalse((tmp / "bins").exists())

    def test_new_version_in_both_channels_is_labelled_stable(self):
        client, ui = b"client2", b"ui2"
        zip_bytes = make_zip(client, ui)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            def fake(url: str) -> bytes:
                if url in F.CHANNEL_MANIFESTS.values():
                    return make_manifest("200", "pkg.zip")
                return zip_bytes

            with mock.patch.object(F, "fetch_url", fake):
                code, vfile = self.run_fetch(tmp, None, [], ["stable", "beta"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(vfile.read_text())["200"]["channel"], "stable")

    def test_beta_only_version_stays_beta(self):
        client, ui = b"client3", b"ui3"
        zip_bytes = make_zip(client, ui)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            def fake(url: str) -> bytes:
                if url == F.CHANNEL_MANIFESTS["beta"]:
                    return make_manifest("300", "pkg.zip")
                return zip_bytes

            with mock.patch.object(F, "fetch_url", fake):
                code, vfile = self.run_fetch(tmp, None, [], ["beta"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(vfile.read_text())["300"]["channel"], "beta")

    def test_stable_already_recorded_is_skipped(self):
        client, ui = b"client4", b"ui4"
        shas = [hashlib.sha256(client).hexdigest(), hashlib.sha256(ui).hexdigest()]
        versions = {"400": {"channel": "stable", "steamclient64.dll": shas[0], "SteamUI.dll": shas[1]}}
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            def fake(url: str) -> bytes:
                if len(url) > 0 and "client-update" in url:
                    return make_manifest("400", "pkg.zip")
                raise AssertionError("should not download")

            with mock.patch.object(F, "fetch_url", fake):
                code, _ = self.run_fetch(tmp, versions, shas, ["stable", "beta"])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()

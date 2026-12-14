#!/usr/bin/env python3
"""Download and extract the pinned third-party dependencies into third_party/.

Run once after cloning:  python scripts/fetch_deps.py
"""
import io
import os
import shutil
import sys
import tarfile
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TP = os.path.join(ROOT, "third_party")

DEPS = [
    ("imgui", "https://codeload.github.com/ocornut/imgui/tar.gz/refs/tags/v1.91.5", "imgui-1.91.5", "imgui"),
    ("googletest", "https://codeload.github.com/google/googletest/tar.gz/refs/tags/v1.15.2", "googletest-1.15.2", "googletest"),
    ("spdlog", "https://codeload.github.com/gabime/spdlog/tar.gz/refs/tags/v1.14.1", "spdlog-1.14.1", "spdlog"),
    ("sqlite", "https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip", "sqlite-amalgamation-3460100", "sqlite"),
    ("npcap-sdk", "https://npcap.com/dist/npcap-sdk-1.15.zip", None, "npcap-sdk"),
]

JSON_URL = "https://raw.githubusercontent.com/nlohmann/json/v3.11.3/single_include/nlohmann/json.hpp"


def fetch(url: str) -> bytes:
    print("  GET", url, flush=True)
    req = urllib.request.Request(url, headers={"User-Agent": "NetSentryX-setup"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def extract(blob: bytes, dest: str, strip_root: str | None) -> None:
    if blob[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            names = zf.namelist()
            zf.extractall(TP)
            src = os.path.join(TP, strip_root) if strip_root else os.path.join(TP, "npcap-sdk")
            if strip_root and os.path.isdir(src) and src != dest:
                os.replace(src, dest)
            return
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        tf.extractall(TP, filter="data")
    src = os.path.join(TP, strip_root)
    if src != dest:
        os.replace(src, dest)


def main() -> int:
    os.makedirs(TP, exist_ok=True)
    for name, url, strip, folder in DEPS:
        dest = os.path.join(TP, folder)
        if os.path.isdir(dest):
            print("skip", name, "(already present)")
            continue
        print("install", name)
        blob = fetch(url)
        if name == "npcap-sdk":
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                zf.extractall(dest)
        else:
            extract(blob, dest, strip)

    hdr = os.path.join(TP, "nlohmann", "json.hpp")
    if not os.path.isfile(hdr):
        os.makedirs(os.path.dirname(hdr), exist_ok=True)
        with open(hdr, "wb") as fh:
            fh.write(fetch(JSON_URL))
        print("install nlohmann/json.hpp")

    # Npcap SDK ships headers straight in Include/ and libraries in Lib/x64.
    sdk = os.path.join(TP, "npcap-sdk")
    for need in ("Include/pcap.h", "Lib/x64/wpcap.lib"):
        if not os.path.exists(os.path.join(sdk, need)):
            print("ERROR: missing", os.path.join(sdk, need), file=sys.stderr)
            return 1
    print("all dependencies ready in", TP)
    return 0


if __name__ == "__main__":
    sys.exit(main())

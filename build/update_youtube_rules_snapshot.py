#!/usr/bin/env python3
"""Build the checked YouTube snapshot from the repository's source ranges."""

import gzip
import hashlib
import ipaddress
import json
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/youtube-rules"
DOMAINS = [
    "youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com",
    "ytimg.com", "youtubei.googleapis.com", "youtube.googleapis.com", "yt3.ggpht.com",
]


def main():
    source = DATA / "source.txt"
    networks = []
    for line in source.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        network = ipaddress.ip_network(line, strict=True)
        if not network.is_global or str(network) != line:
            raise ValueError(f"Invalid or nonpublic range: {line}")
        networks.append(line)
    if len(networks) < 32000 or len(networks) != len(set(networks)):
        raise ValueError("YouTube range source is unexpectedly small or contains duplicates")
    networks.sort()
    data = {"domains": sorted(DOMAINS), "networks": networks}
    raw = json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode()
    compressed = gzip.compress(raw, compresslevel=9, mtime=0)
    (DATA / "current.json.gz").write_bytes(compressed)
    manifest = {
        "format": 1,
        "updated": int(time.time()),
        "domains": len(DOMAINS),
        "ipv4": sum(":" not in item for item in networks),
        "ipv6": sum(":" in item for item in networks),
        "bytes": len(compressed),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "artifactSha256": hashlib.sha256(compressed).hexdigest(),
        "sources": [{"name": "YouTube-TV-Music-IP-Ranges.txt (user supplied)", "entries": len(networks)}],
    }
    (DATA / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    bundled = ROOT / "src/share/blankvpn/youtube-rules"
    bundled.mkdir(parents=True, exist_ok=True)
    (bundled / "current.json.gz").write_bytes(compressed)
    (bundled / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"{len(DOMAINS)} domains, {len(networks)} ranges, {len(compressed)} compressed bytes")


if __name__ == "__main__":
    main()

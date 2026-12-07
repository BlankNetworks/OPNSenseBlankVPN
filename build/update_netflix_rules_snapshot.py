#!/usr/bin/env python3
"""Build the checked Netflix snapshot from the repository's source list."""

import gzip
import hashlib
import ipaddress
import json
import re
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/netflix-rules"
DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def main():
    domains, networks = set(), set()
    for line in (DATA / "source.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "/" in line:
            network = ipaddress.ip_network(line, strict=True)
            if not network.is_global or str(network) != line:
                raise ValueError(f"Invalid or nonpublic range: {line}")
            if line in networks:
                raise ValueError(f"Duplicate Netflix range: {line}")
            networks.add(line)
        else:
            if not DOMAIN.fullmatch(line):
                raise ValueError(f"Invalid Netflix domain: {line}")
            if line in domains:
                raise ValueError(f"Duplicate Netflix domain: {line}")
            domains.add(line)
    if len(domains) < 200 or len(networks) < 40:
        raise ValueError("Netflix source is unexpectedly small")
    data = {"domains": sorted(domains), "networks": sorted(networks)}
    raw = json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode()
    compressed = gzip.compress(raw, compresslevel=9, mtime=0)
    (DATA / "current.json.gz").write_bytes(compressed)
    manifest = {
        "format": 1, "updated": int(time.time()), "domains": len(domains),
        "ipv4": sum(":" not in x for x in networks),
        "ipv6": sum(":" in x for x in networks),
        "bytes": len(compressed), "sha256": hashlib.sha256(raw).hexdigest(),
        "artifactSha256": hashlib.sha256(compressed).hexdigest(),
        "sources": [{"name": "Netflix-Global-Domains-and-IP-Ranges.txt (user supplied)",
                     "entries": len(domains) + len(networks)}],
    }
    (DATA / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    bundled = ROOT / "src/share/blankvpn/netflix-rules"
    bundled.mkdir(parents=True, exist_ok=True)
    (bundled / "current.json.gz").write_bytes(compressed)
    (bundled / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"{len(domains)} domains, {len(networks)} ranges, {len(compressed)} compressed bytes")


if __name__ == "__main__":
    main()

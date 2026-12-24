#!/usr/bin/env python3
"""Render GitHub release notes using the verified package assets."""

import argparse
import hashlib
import re
from pathlib import Path

from package import LEGACY_ARCHES, NAME, PLATFORMS, ROOT, SERIES, VERSION, abi, dependencies, package_filename


def install_instructions(directory, repository):
    release = f"https://github.com/{repository}/releases"
    installer = ROOT / "scripts/install.sh"
    match = re.search(r"^version=([0-9]+\.[0-9]+\.[0-9]+)$", installer.read_text(encoding="utf-8"), re.M)
    if match is None or match.group(1) != VERSION:
        raise ValueError(f"Pinned installer version must match package version {VERSION} before release")
    installer_name = f"blankvpn-install-{VERSION}.sh"
    installer_url = f"https://raw.githubusercontent.com/{repository}/v{VERSION}/scripts/install.sh"
    installer_digest = hashlib.sha256(installer.read_bytes()).hexdigest()
    commands = [
        "## Install or upgrade",
        "",
        f"If your Blank VPN & Proxy dashboard already has **System Settings → Package updates**, "
        f"[update from the WebGUI](https://github.com/{repository}/blob/v{VERSION}/README.md#update-from-the-webgui). "
        "The signed Blank Networks FreeBSD repository supplies the package for first installs and manual upgrades.",
        "",
        "Use an OPNsense root shell over SSH or select **8) Shell** on the console.",
        "Confirm `opnsense-version -n` reports `opnsense`. The supported series are 25.7, 26.1, and 26.7. "
        "Run `opnsense-version -a` and `pkg config ABI`, then use the matching package below.",
        "Save a configuration backup under **System → Configuration → Backups** before installing or upgrading.",
        "Keep console access available when testing routing.",
        "",
        "### Simple SSH install",
        "",
        "For the newest published release, use this version-independent command from your computer:",
        "",
        "```sh",
        f"ssh root@ROUTER 'fetch -o /tmp/blankvpn-install-latest.sh https://raw.githubusercontent.com/{repository}/main/scripts/install-latest.sh && sh /tmp/blankvpn-install-latest.sh'",
        "```",
        "",
        "The helper selects the matching architecture and verifies the signed package catalog and package digest against its pinned public key.",
        "",
        "For a version-pinned install, replace `root@ROUTER` with your existing SSH target. "
        "The command checks the installer digest, detects the router's package ABI, verifies the signed package catalog, "
        "saves a protected configuration backup, and installs the matching package.",
        "",
        "```sh",
        f"ssh root@ROUTER 'fetch -o /tmp/{installer_name} {installer_url} && "
        f"sha256 -c {installer_digest} /tmp/{installer_name} && sh /tmp/{installer_name}'",
        "```",
        "",
        "Use the SSH installer on a fresh router. It resolves missing packages from OPNsense and stops "
        "if that would upgrade existing router packages. Direct `pkg add` of the release assets does not "
        "authenticate the publisher and is not the supported installation path.",
        "",
    ]
    for series in PLATFORMS:
        for arch in LEGACY_ARCHES:
            package = package_filename(arch, series)
            checksum = f"{package}.sha256"
            url = f"{release}/download/v{VERSION}/{package}"
            with (directory / package).open("rb") as artifact:
                digest = hashlib.file_digest(artifact, "sha256").hexdigest()
            if (directory / checksum).read_text(encoding="ascii").split() != [digest, package]:
                raise ValueError(f"Checksum or filename mismatch for {package}")

            commands.extend([
                f"### OPNsense {series} · {arch} package",
                "",
                f"Router ABI `{abi(arch, series)}`. Required packages: "
                + ", ".join(name for name in dependencies(series) if name != "opnsense") + ".",
                f"[Package for inspection]({url}) · [SHA-256 file]({url}.sha256). Install through the signed repository using the SSH command above.",
                "",
            ])
    commands.extend([
        f"Check that `pkg info {NAME}` shows **{VERSION}**. Open **VPN → Blank VPN & Proxy → Dashboard** "
        "in the OPNsense HTTPS WebGUI. The same commands install over an existing version. "
        "New installations start with routing disabled.",
        "",
        f"[Setup and compatibility guide](https://github.com/{repository}#install-or-upgrade) · "
        f"[Third-party sources](https://github.com/{repository}/blob/v{VERSION}/THIRD_PARTY.md)",
    ])
    return "\n".join(commands)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", required=True, type=Path, help="Directory containing both packages and checksums")
    parser.add_argument("--repository", default="BlankNetworks/OPNSenseBlankVPN")
    args = parser.parse_args()
    notes = (ROOT / "RELEASE_NOTES.md").read_text(encoding="utf-8").strip()
    heading = f"## {VERSION}\n"
    if not notes.startswith(heading):
        raise ValueError(f"The release notes must start with {VERSION}")
    notes = notes[len(heading):].split("\n## ", 1)[0].strip()
    print(f"# Blank VPN & Proxy {VERSION}\n\n"
          "This public testing release targets OPNsense Community Edition 25.7, 26.1, and 26.7 "
          "and bundles the proxy runtimes. The ARM64 package requires a compatible community OPNsense build. "
          "Older-series routing still needs live OPNsense verification.\n")
    print(install_instructions(args.dist, args.repository))
    if notes:
        print(f"\n## Changes\n\n{notes}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error

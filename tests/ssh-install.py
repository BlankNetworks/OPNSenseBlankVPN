#!/usr/bin/env python3
"""Exercise the SSH installer with a disposable router command fixture."""

import hashlib
import os
import re
import runpy
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
INSTALLER = ROOT / "scripts/install.sh"
PACKAGE_BUILD = runpy.run_path(str(ROOT / "build/package.py"))
PACKAGE_VERSION = PACKAGE_BUILD["VERSION"]
SCRIPT = INSTALLER.read_text(encoding="utf-8")
VERSION_MATCH = re.search(r"^version=([0-9]+\.[0-9]+\.[0-9]+)$", SCRIPT, re.M)
VERSION = VERSION_MATCH.group(1) if VERSION_MATCH is not None else ""


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def fixture(series="26.7", arch="amd64", abi=None, corrupt=False, missing_tor=False,
            upgrade_dependency=False, latest=False):
    expected_abi = PACKAGE_BUILD["abi"](arch, series) if series in PACKAGE_BUILD["PLATFORMS"] else ""
    abi = abi or expected_abi
    with tempfile.TemporaryDirectory(prefix="blankvpn-ssh-install-") as directory:
        root = Path(directory)
        config = root / "conf/config.xml"
        backup_dir = root / "conf/backup"
        backup_dir.mkdir(parents=True)
        config.write_text("<opnsense/>\n", encoding="ascii")
        source = (ROOT / "scripts/install-latest.sh").read_text(encoding="utf-8") if latest else SCRIPT
        staged = source.replace("/conf/config.xml", str(config)).replace(
            "/conf/backup", str(backup_dir)
        ).replace("/tmp/blankvpn-install.XXXXXXXX", str(root / "stage.XXXXXXXX"))
        installer = root / "install.sh"
        installer.write_text(staged, encoding="utf-8")

        package = PACKAGE_BUILD["package_filename"](arch, series) if expected_abi else "unsupported.pkg"
        release = root / "release"
        release.mkdir()
        (release / "repo.pub").write_bytes((ROOT / "build/repo.pub").read_bytes())
        (release / f"os-blank-vpn-{VERSION}.pkg").write_bytes(b"disposable signed repository package\n")
        log = root / "commands.log"
        bin_dir = root / "bin"
        bin_dir.mkdir()
        stub = bin_dir / "fixture-command"
        stub.write_text(f"#!{sys.executable}\n" + '''
import hashlib
import os
import shutil
import sys
from pathlib import Path

name = Path(sys.argv[0]).name
args = sys.argv[1:]
log = Path(os.environ["BLANKVPN_FIXTURE_LOG"])
def record(event):
    with log.open("a", encoding="ascii") as stream:
        stream.write(event + "\\n")
if name == "id" and args == ["-u"]:
    print("0")
elif name == "uname" and args == ["-s"]:
    print("FreeBSD")
elif name == "opnsense-version":
    print({"-n": "opnsense", "-a": os.environ["BLANKVPN_FIXTURE_SERIES"]}[args[0]])
elif name == "pkg" and args == ["config", "ABI"]:
    print(os.environ["BLANKVPN_FIXTURE_ABI"])
elif name == "pkg" and args[:1] == ["-R"] and args[2:5] == ["update", "-f", "-r"]:
    record("signed_catalog")
elif name == "pkg" and args[:1] == ["-R"] and args[2:5] == ["fetch", "-Uy", "-r"]:
    target = Path(args[args.index("-o") + 1]) / "All"
    target.mkdir()
    shutil.copyfile(Path(os.environ["BLANKVPN_FIXTURE_RELEASE"]) / f"os-blank-vpn-{os.environ['BLANKVPN_FIXTURE_VERSION']}.pkg",
                    target / f"os-blank-vpn-{os.environ['BLANKVPN_FIXTURE_VERSION']}.pkg")
    record("signed_fetch")
elif name == "pkg" and args[:1] == ["-R"] and args[2:6] == ["rquery", "-U", "-r", "BlankNetworks"]:
    print(os.environ["BLANKVPN_FIXTURE_VERSION"])
elif name == "pkg" and args[:2] == ["query", "-F"]:
    print("os-blank-vpn", os.environ["BLANKVPN_FIXTURE_VERSION"], "opnsense/os-blank-vpn",
          os.environ["BLANKVPN_FIXTURE_ABI"])
elif name == "pkg" and args[:2] == ["query", "%v"] and args[2] in os.environ["BLANKVPN_FIXTURE_DEPS"].split():
    if args[2] == "os-tor" and os.environ.get("BLANKVPN_FIXTURE_MISSING_TOR") == "1":
        events = log.read_text(encoding="ascii") if log.exists() else ""
        if "deps_install" not in events:
            sys.exit(1)
    print("1.10")
elif name == "pkg" and args[:2] == ["query", "%o"]:
    entry = args[2]
    print("opnsense/dnsmasq" if entry == "dnsmasq" else "opnsense/os-tor" if entry == "os-tor" else
          "ftp/" + entry if entry.startswith("php") else "lang/" + entry)
elif name == "pkg" and args == ["install", "-n", "-y", "-r", "OPNsense", "os-tor"]:
    record("deps_plan")
    print("Number of packages to be installed: 4")
    if os.environ.get("BLANKVPN_FIXTURE_UPGRADE_DEPENDENCY") == "1":
        print("Number of packages to be upgraded: 1")
elif name == "pkg" and args == ["install", "-y", "-U", "-r", "OPNsense", "os-tor"]:
    backups = list(Path(os.environ["BLANKVPN_FIXTURE_BACKUPS"]).glob("config-blankvpn-preinstall-*.xml"))
    if len(backups) != 1:
        sys.exit("protected backup missing before dependency installation")
    record("deps_install")
elif name == "pkg" and args[:2] == ["add", "-f"]:
    backups = list(Path(os.environ["BLANKVPN_FIXTURE_BACKUPS"]).glob("config-blankvpn-preinstall-*.xml"))
    if len(backups) != 1 or backups[0].stat().st_mode & 0o777 != 0o600:
        sys.exit("protected backup missing before package installation")
    record("pkg_add")
elif name == "pkg" and args == ["query", "%v", "os-blank-vpn"]:
    print(os.environ["BLANKVPN_FIXTURE_VERSION"])
elif name == "fetch" and len(args) == 4 and args[:2] == ["-q", "-o"]:
    source = Path(os.environ["BLANKVPN_FIXTURE_RELEASE"]) / "repo.pub"
    shutil.copyfile(source, args[2])
    if os.environ.get("BLANKVPN_FIXTURE_CORRUPT") == "1":
        with open(args[2], "ab") as stream:
            stream.write(b"changed")
    record("fetch_key")
elif name == "sha256" and args[0] == "-q":
    print(hashlib.sha256(Path(args[1]).read_bytes()).hexdigest())
else:
    sys.exit("unexpected installer command: " + name + " " + " ".join(args))
''', encoding="utf-8")
        stub.chmod(0o755)
        for name in ("id", "uname", "opnsense-version", "pkg", "fetch", "sha256"):
            (bin_dir / name).symlink_to(stub)
        environment = os.environ | {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "BLANKVPN_FIXTURE_ABI": abi,
            "BLANKVPN_FIXTURE_SERIES": series,
            "BLANKVPN_FIXTURE_DEPS": " ".join(PACKAGE_BUILD["dependencies"](series)) if expected_abi else "",
            "BLANKVPN_FIXTURE_RELEASE": str(release),
            "BLANKVPN_FIXTURE_BACKUPS": str(backup_dir),
            "BLANKVPN_FIXTURE_LOG": str(log),
            "BLANKVPN_FIXTURE_VERSION": VERSION,
            "BLANKVPN_FIXTURE_CORRUPT": "1" if corrupt else "0",
            "BLANKVPN_FIXTURE_MISSING_TOR": "1" if missing_tor else "0",
            "BLANKVPN_FIXTURE_UPGRADE_DEPENDENCY": "1" if upgrade_dependency else "0",
        }
        result = subprocess.run(["sh", str(installer)], env=environment, capture_output=True, text=True)
        events = log.read_text(encoding="ascii").splitlines() if log.exists() else []
        backups = list(backup_dir.glob("config-blankvpn-preinstall-*.xml"))
        if abi != expected_abi:
            check(result.returncode != 0 and not events and not backups, "Unsupported ABI must stop before download")
        elif corrupt:
            expected_events = (["deps_plan"] if missing_tor else []) + ["fetch_key"]
            check(result.returncode != 0 and events == expected_events and not backups,
                  "An untrusted signing key must stop before backup or installation")
        elif upgrade_dependency:
            check(result.returncode != 0 and events == ["deps_plan"] and not backups,
                  "A dependency upgrade must stop before backup or installation")
        else:
            expected_events = (["deps_plan"] if missing_tor else []) + ["fetch_key", "signed_catalog", "signed_fetch"] + (
                ["deps_install"] if missing_tor else []) + ["pkg_add"]
            check(result.returncode == 0 and events == expected_events,
                  f"Verified installation did not finish: {result.stderr}")
            check(len(backups) == 1 and stat.S_IMODE(backups[0].stat().st_mode) == 0o600,
                  "The installer must retain a protected configuration backup")
        check(not list(root.glob("stage.*")), "The temporary package download was not removed")


def main():
    check(VERSION != "", "The pinned installer version is missing")
    updater = (ROOT / "src/opnsense/mvc/app/library/OPNsense/BlankVpn/PackageUpdate.php").read_text(encoding="utf-8")
    check("private const PLATFORMS" in updater and "for dependency in $dependencies; do" in SCRIPT,
          "The package update or installer compatibility matrix is missing")
    key_digest = hashlib.sha256((ROOT / "build/repo.pub").read_bytes()).hexdigest()
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    check("verifies the signed FreeBSD package catalog" in readme and
          "signing_key_sha256=" in SCRIPT,
          "The installer or README does not describe the pinned signing key")
    subprocess.run(["sh", "-n", str(INSTALLER)], check=True)
    for series in PACKAGE_BUILD["PLATFORMS"]:
        for arch in ("amd64", "aarch64"):
            fixture(series=series, arch=arch)
    fixture(abi="FreeBSD:15:riscv64")
    fixture(series="26.1", abi="FreeBSD:15:amd64")
    fixture(corrupt=True, missing_tor=True)
    fixture(missing_tor=True)
    fixture(missing_tor=True, upgrade_dependency=True)
    sys.path.insert(0, str(ROOT / "build"))
    from release_notes import install_instructions
    with tempfile.TemporaryDirectory(prefix="blankvpn-release-notes-") as directory:
        release = Path(directory)
        for series in PACKAGE_BUILD["PLATFORMS"]:
            for arch in ("amd64", "aarch64"):
                package = PACKAGE_BUILD["package_filename"](arch, series)
                body = f"fixture for {series} {arch}".encode("ascii")
                (release / package).write_bytes(body)
                (release / f"{package}.sha256").write_text(
                    f"{hashlib.sha256(body).hexdigest()}  {package}\n", encoding="ascii"
                )
        if PACKAGE_VERSION != VERSION:
            try:
                install_instructions(release, "BlankNetworks/OPNSenseBlankVPN")
            except ValueError as error:
                check("Pinned installer version" in str(error), "Draft release guard reported the wrong error")
            else:
                raise AssertionError("Draft release notes must reject the older pinned installer")
        else:
            notes = install_instructions(release, "BlankNetworks/OPNSenseBlankVPN")
            check(f"[ \"$(sha256 -q \"$stage/repo.pub\")\" = {key_digest} ]" in notes and
                  'openssl dgst -sha256 -verify "$stage/repo.pub" -signature "$stage/install-latest.sh.sig"' in notes and
                  "signed Blank Networks FreeBSD repository" in notes,
                  "Release notes must describe the signed first-install path")
    print("SSH installer verified six series/architecture targets, backup, key rejection, and signed repository installation.")


if __name__ == "__main__":
    main()

"""Platform execution engine: pnputil (Windows), fwupd and native package managers (Linux).

`dry_run=True` is the default everywhere in this module. A real run refuses to
start unless the process is already elevated; requesting elevation is the job
of engine.apply(), not of this module.
"""
from __future__ import annotations

import dataclasses
import ntpath
import os
import re
import shutil
import stat
import zipfile
from pathlib import Path

from . import common, elevation, firmware, verifier
from .security import loldrivers
from .common import ElevationError, InstallError

MAX_EXTRACT_BYTES = 4 << 30
ERROR_SUCCESS_REBOOT_REQUIRED, ERROR_NO_MORE_ITEMS = 3010, 259
PACKAGE_MANAGERS = ("apt-get", "dnf", "pacman", "zypper")
_LOCAL_FORMATS = {"apt-get": "deb", "dnf": "rpm", "zypper": "rpm", "pacman": "pkg"}


@dataclasses.dataclass
class InstallResult:
    package_id: str
    status: str                 # installed | reboot-required | no-op | failed | dry-run
    rc: int = 0
    detail: str = ""
    commands: list[list[str]] = dataclasses.field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status in ("installed", "reboot-required", "no-op")


def detect_package_manager() -> str | None:
    return next((pm for pm in PACKAGE_MANAGERS if common.have(pm)), None)


def package_manager_command(pm: str, *, package_name: str | None = None, local_file: str | None = None) -> list[str]:
    """Non-interactive install command. Repository installs are verified by the package
    manager against the distro's own keys; local files were verified by verifier.py first."""
    if local_file:
        target = [local_file if os.path.isabs(local_file) else "./" + local_file]
        return {"apt-get": ["apt-get", "install", "-y", "--no-install-recommends", *target],
                "dnf": ["dnf", "install", "-y", *target],
                "zypper": ["zypper", "--non-interactive", "install", *target],
                "pacman": ["pacman", "-U", "--noconfirm", *target]}[pm]
    target = ["--", package_name]
    return {"apt-get": ["apt-get", "install", "-y", "--no-install-recommends", *target],
            "dnf": ["dnf", "install", "-y", *target],
            "zypper": ["zypper", "--non-interactive", "install", *target],
            "pacman": ["pacman", "-S", "--noconfirm", "--needed", *target],
            "mhwd": ["mhwd", "-i", "pci", package_name]}[pm]        # Manjaro hardware configs


def build_commands(pkg: dict, path: str, extract_dir: str, pm: str | None = None) -> list[list[str]]:
    """The external commands an install runs, in order. Pure: used for dry runs and real runs alike."""
    inst, art = pkg["install"], pkg.get("artifact")
    method = inst["method"]
    if method == "pnputil":
        cmds = [["expand", "-F:*", path, extract_dir]] if art["format"] == "cab" else []
        if inst.get("inf_path"):
            cmds.append(["pnputil", "/add-driver", ntpath.join(extract_dir, inst["inf_path"]), "/install"])
        else:
            cmds.append(["pnputil", "/add-driver", ntpath.join(extract_dir, "*.inf"), "/subdirs", "/install"])
        return cmds
    if method == "fwupd":
        return [["fwupdmgr", "install", path, "--assume-yes", "--no-reboot-check"]]
    pm = inst.get("manager") or pm or detect_package_manager()
    if not pm:
        return [["<package-manager>", "install", path if art else inst["package_name"]]]
    if art:
        if art["format"] != _LOCAL_FORMATS.get(pm):
            raise InstallError(f"{pkg['id']}: a .{art['format']} package cannot be installed with {pm}")
        return [package_manager_command(pm, local_file=path)]
    return [package_manager_command(pm, package_name=inst["package_name"])]


def fwupd_device_command(device_id: str) -> list[str]:
    if not re.fullmatch(r"[0-9a-f]{40}", device_id):
        raise InstallError("fwupd device id is malformed")
    return ["fwupdmgr", "update", device_id, "--assume-yes", "--no-reboot-check"]


def safe_extract_zip(archive: Path, dest: Path) -> list[Path]:
    """Extract a zip, refusing absolute paths, '..', symlinks and oversized contents."""
    dest = Path(dest).resolve()
    out, total = [], 0
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            target = (dest / name).resolve()
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in name.split("/") \
                    or (target != dest and dest not in target.parents):
                raise InstallError(f"archive member escapes the extraction directory: {info.filename!r}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise InstallError(f"archive contains a symbolic link: {info.filename!r}")
            total += info.file_size
            if total > MAX_EXTRACT_BYTES:
                raise InstallError("archive expands beyond the size limit")
        for info in zf.infolist():
            out.append(Path(zf.extract(info, dest)))
    return out


def _execute(cmd: list[str], env: dict | None = None) -> common.Result:
    res = common.run(cmd, timeout=3600, env=env)
    if res is None:
        raise InstallError(f"{cmd[0]} is not available on this system")
    return res


def _tail(res: common.Result) -> str:
    lines = [ln for ln in (res.stdout + "\n" + res.stderr).splitlines() if ln.strip()]
    return " | ".join(lines[-3:])[:400]


CAB_MAGIC = b"MSCF"


def is_cabinet(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == CAB_MAGIC
    except OSError:
        return False


def build_package_dir(files: list[Path], root: Path, out: Path) -> Path:
    """Turn what the Windows Update Agent handed over into one driver package tree in `out`,
    laid out the way the update itself is: every file keeps its path below `root`, and each
    cabinet (recognised by its MSCF header, not its name: the WUA cache often drops .cab) is
    unpacked in the folder it sits in, keeping the folders inside it. All parts share one tree,
    so an .inf's relative SourceDisksFiles paths still resolve when pnputil uses /subdirs. A
    cabinet that only wraps another one is unpacked once more. Two parts that put different
    content at the same path are refused. Raises InstallError naming the files when the result
    holds no .inf."""
    out.mkdir(parents=True, exist_ok=False)
    cabs = []
    for f in files:
        rel = f.relative_to(root)
        if is_cabinet(f):
            cabs.append((f, out / rel.parent))
        else:
            _place(f, out / rel)
    for n, (cab, folder) in enumerate(cabs):
        _merge_cab(cab, folder, out, f"cab{n:02d}")
    if not list(out.rglob("*.inf")):
        for n, inner in enumerate(f for f in sorted(out.rglob("*")) if f.is_file() and is_cabinet(f)):
            _merge_cab(inner, inner.parent, out, f"inner{n:02d}")       # a .cab nested inside the update .cab
    if not list(out.rglob("*.inf")):
        got = ", ".join(f"{f.name} ({f.stat().st_size} bytes{', cabinet' if is_cabinet(f) else ''})" for f in files[:8])
        raise InstallError(f"Windows Update handed over no driver package (.inf) for this update: {got}. "
                           "It is not an INF driver, so this tool cannot install it; use Windows Update for it")
    common.audit("install.package_tree", root=str(out), files=sum(1 for f in out.rglob("*") if f.is_file()),
                 infs=[str(i.relative_to(out)) for i in out.rglob("*.inf")][:10])
    return out


def _place(src: Path, target: Path) -> None:
    if target.exists():
        if verifier.sha256_file(target) != verifier.sha256_file(src):
            raise InstallError(f"two parts of the update contain different files at {target.name}")
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, target)


def _merge_cab(cab: Path, folder: Path, out: Path, tag: str) -> None:
    scratch = out.parent / f".{out.name}-{tag}"
    scratch.mkdir()
    try:
        unpack_package(cab, "cab", scratch)
        for f in sorted(scratch.rglob("*")):
            if f.is_file():
                _place(f, folder / f.relative_to(scratch))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _check_tree(dest: Path) -> None:
    """After unpacking: nothing outside `dest`, no links, no more than MAX_EXTRACT_BYTES."""
    root, total = dest.resolve(), 0
    for f in dest.rglob("*"):
        if f.is_symlink() or (f.exists() and root not in f.resolve().parents and f.resolve() != root):
            raise InstallError(f"the cabinet contains an unsafe entry: {f.name}")
        if f.is_file():
            total += f.stat().st_size
    if total > MAX_EXTRACT_BYTES:
        raise InstallError("the cabinet unpacks to more than the size limit")


def _unpack_cab(path: Path, dest: Path) -> None:
    """Windows' tar.exe (libarchive) keeps the folders inside a cabinet and refuses absolute
    and ".." paths; expand.exe is the fallback for Windows without it. Either way the result is
    checked for anything outside `dest`."""
    res = common.run(["tar", "-xf", str(path), "-C", str(dest)], timeout=3600)
    if res is not None and res.rc == 0:
        _check_tree(dest)
        return
    common.audit("install.cab_fallback", cab=path.name, reason=_tail(res) if res else "tar.exe not available")
    for f in list(dest.iterdir()):                     # whatever tar left half done
        shutil.rmtree(f, ignore_errors=True) if f.is_dir() else f.unlink(missing_ok=True)
    res = _execute(["expand", "-F:*", str(path), str(dest)])
    if res.rc != 0:
        raise InstallError("could not unpack the cabinet: " + _tail(res))
    _check_tree(dest)


def unpack_package(path: Path, fmt: str, dest: Path) -> None:
    """Unpack a driver package into `dest`: .zip with path-traversal and size checks, .cab with
    Windows' tar.exe keeping its folders (expand.exe as fallback), "dir" (a folder built by build_package_dir) copied as it is. The one
    unpacker used both before the user decides (engine) and in the elevated helper. Raises InstallError."""
    if fmt == "dir":
        src = Path(path)
        if not src.is_dir():
            raise InstallError(f"the driver package folder {src} is missing")
        for f in sorted(src.rglob("*")):
            if f.is_symlink():
                raise InstallError(f"the driver package folder contains a link: {f.name}")
            if f.is_file():
                target = dest / f.relative_to(src)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, target)
        return
    if fmt == "zip":
        try:
            safe_extract_zip(path, dest)
        except (OSError, zipfile.BadZipFile) as exc:
            raise InstallError(f"the driver package could not be unpacked safely: {exc}") from exc
    elif fmt == "cab":
        if common.OS_NAME != "windows":
            raise InstallError("a .cab driver package can only be unpacked on Windows")
        _unpack_cab(Path(path), Path(dest))
    else:
        raise InstallError(f"pnputil needs a .cab, .zip or unpacked driver package, not .{fmt}")


def extract_dir(pkg: dict, workdir: Path) -> Path:
    """Where _prepare_pnputil unpacks a package (the helper reads its .inf files from there)."""
    return Path(workdir) / ("extract-" + re.sub(r"[^a-z0-9]", "_", pkg["id"]))


def _prepare_pnputil(pkg: dict, path: Path, workdir: Path, blocklist=None) -> list[str]:
    """Unpack, refuse firmware, run the LOLDrivers check on every .sys, check the catalog
    signer and locate the .inf. Changes nothing outside `workdir`. Raises
    firmware.FirmwareBlocked for BIOS/UEFI/firmware packages (whatever the plan claims) and
    loldrivers.SecurityAlert on a blocklist hit."""
    art, inst = pkg["artifact"], pkg["install"]
    unpacked = extract_dir(pkg, workdir)
    unpacked.mkdir(parents=True, exist_ok=False)
    unpack_package(path, art["format"], unpacked)
    why = firmware.folder_reason(unpacked) or firmware.package_reason(pkg)
    if why:
        common.audit("firmware.blocked", layer="helper", package=pkg["id"], name=pkg.get("name", ""), reason=why)
        raise firmware.FirmwareBlocked(why)
    if blocklist is not None:
        loldrivers.check_directory(unpacked, blocklist)       # BYOVD gate, before anything else
    sig = art["signature"]
    if sig["type"] == "authenticode" and sig.get("target", "artifact") == "catalog":
        # Only a package the helper itself received from the Windows Update Agent (engine
        # sets acquire, the plan cannot) is judged with Windows Update as the trust anchor.
        verifier.verify_catalogs(unpacked, sig["subject"], sig.get("certificate_thumbprint"),
                                 windows_update=art.get("acquired_by_helper") == "windows-update-agent")
    if inst.get("inf_path"):
        inf = (unpacked / inst["inf_path"].replace("\\", "/")).resolve()
        if unpacked.resolve() not in inf.parents or not inf.is_file():
            raise InstallError(f"{pkg['id']}: {inst['inf_path']} is not in the driver package")
        return ["pnputil", "/add-driver", str(inf), "/install"]
    if not list(unpacked.rglob("*.inf")):
        raise InstallError(f"{pkg['id']}: the driver package contains no .inf file")
    return ["pnputil", "/add-driver", str(unpacked / "*.inf"), "/subdirs", "/install"]


def prepare(pkg: dict, path: Path | None, workdir: Path | None, blocklist=None) -> list[str]:
    """Do everything that can fail without touching the system (unpack, LOLDrivers check,
    catalog signature, locate the .inf, find the package manager) and return the one command
    that installs. The helper calls this for every package BEFORE it takes the restore point.
    `blocklist` is a loldrivers.Blocklist; None skips the check (the caller decided that)."""
    if not elevation.is_admin():
        raise ElevationError("installing drivers requires administrator rights")
    method = pkg["install"]["method"]
    if method == "pnputil":
        if common.OS_NAME != "windows":
            raise InstallError("pnputil packages can only be installed on Windows")
        return _prepare_pnputil(pkg, Path(path), Path(workdir), blocklist)
    if method == "fwupd":
        if not common.have("fwupdmgr"):
            raise InstallError("fwupdmgr is not available on this system")
        return build_commands(pkg, str(path), "")[0]
    pm = pkg["install"].get("manager") or detect_package_manager()
    if not pm or not common.have(pm):
        raise InstallError("no supported package manager found (apt, dnf, pacman, zypper)")
    return build_commands(pkg, str(path) if path else "", "", pm)[0]


def execute(pkg: dict, cmd: list[str]) -> InstallResult:
    """Run the install command produced by prepare() and interpret its exit code."""
    if not elevation.is_admin():
        raise ElevationError("installing drivers requires administrator rights")
    common.audit("install.start", package=pkg["id"], version=pkg["version"], method=pkg["install"]["method"])
    pid, reboot = pkg["id"], bool(pkg["install"].get("reboot_required"))
    try:
        res = _execute(cmd, {"DEBIAN_FRONTEND": "noninteractive"} if cmd[0] == "apt-get" else None)
        if res.rc == 0:
            result = InstallResult(pid, "reboot-required" if reboot else "installed", 0,
                                   "installed; restart to finish" if reboot else "installed", [cmd])
        elif cmd[0] == "pnputil" and res.rc == ERROR_SUCCESS_REBOOT_REQUIRED:
            result = InstallResult(pid, "reboot-required", res.rc, "driver installed; restart to finish", [cmd])
        elif cmd[0] == "pnputil" and res.rc == ERROR_NO_MORE_ITEMS:
            result = InstallResult(pid, "no-op", res.rc,
                                   "added to the Windows driver store (pnputil 259: no device switched to it now; "
                                   "Windows uses it when a matching device needs it, e.g. after a restart)", [cmd])
        elif cmd[0] == "fwupdmgr" and res.rc == 2:
            result = InstallResult(pid, "no-op", 2, "fwupd reports nothing to do", [cmd])
        else:
            result = InstallResult(pid, "failed", res.rc, _tail(res), [cmd])
        if result.ok and pkg["install"]["method"] == "package-manager" and common.have("dkms"):
            dk = common.run(["dkms", "status"])
            if dk and dk.rc == 0 and dk.stdout.strip():
                result.detail += "; DKMS: " + " / ".join(dk.stdout.strip().splitlines()[:3])
    except InstallError as exc:
        result = InstallResult(pid, "failed", -1, str(exc))
    common.audit("install.result", **dataclasses.asdict(result))
    return result


def install(pkg: dict, path: Path | None, *, dry_run: bool = True, workdir: Path | None = None,
            blocklist=None) -> InstallResult:
    """Install one verified package. `path` is the helper's private, hash-verified copy
    (None for a repository package). Dry run unless told otherwise."""
    if dry_run:
        cmds = build_commands(pkg, str(path) if path else "<verified-file>", "<extract-dir>")
        return InstallResult(pkg["id"], "dry-run", 0, "nothing was changed", cmds)
    if not elevation.is_admin():
        raise ElevationError("installing drivers requires administrator rights")
    try:
        cmd = prepare(pkg, path, workdir, blocklist)
    except loldrivers.SecurityAlert:
        raise                                   # never downgraded to an ordinary failure
    except (InstallError, common.VerificationError) as exc:
        result = InstallResult(pkg["id"], "failed", -1, str(exc))
        common.audit("install.result", **dataclasses.asdict(result))
        return result
    return execute(pkg, cmd)


def install_fwupd_device(device_id: str, *, dry_run: bool = True) -> InstallResult:
    """Apply an update fwupd itself found on LVFS (fwupd downloads and verifies it)."""
    cmd = fwupd_device_command(device_id)
    if dry_run:
        return InstallResult(f"fwupd:{device_id}", "dry-run", 0, "nothing was changed", [cmd])
    if not elevation.is_admin():
        raise ElevationError("flashing firmware requires administrator rights")
    res = _execute(cmd)
    status = "installed" if res.rc == 0 else "no-op" if res.rc == 2 else "failed"
    result = InstallResult(f"fwupd:{device_id}", status, res.rc,
                           "firmware update accepted by fwupd; a restart may be needed to finish"
                           if res.rc == 0 else _tail(res), [cmd])
    common.audit("install.result", **dataclasses.asdict(result))
    return result

"""BIOS / UEFI / system and device firmware: recognised everywhere, installed nowhere (Windows).

Windows Update can offer firmware as a "driver": for example "HP Inc. Firmware Driver Update
(15.22.0.0)" holding CAPSULE.inf, whose payload is a UEFI capsule that the firmware flashes at
the next restart. Windows Update itself only stages such capsules after its own checks and
sequencing (AC power, battery level, BitLocker suspension, one capsule at a time). Adding the
same package with pnputil skips all of that, and a capsule applied in the wrong state can leave
the PC in BIOS recovery. So this tool never installs firmware on Windows, by three independent
layers:

  1. discovery    devices and offered updates that look like firmware are flagged (blocked),
                  never downloaded, and shown as PROTECTED;
  2. the window   such rows cannot be selected, not even by "Select all";
  3. the helper   the elevated installer inspects every .inf of every staged package before
                  pnputil or the Windows Update installer runs, whatever the plan says.

Every rule only ever refuses more, so a false positive costs one update the user installs
another way; a false negative could cost the PC. fwupd on Linux is not affected: it is the
firmware updater there, with its own power and battery checks.
"""
from __future__ import annotations

import re
from pathlib import Path

from .common import InstallError

FIRMWARE_CLASS_GUID = "{f2e7dd72-6468-4e36-b6f1-6488f42c1b52}"
ESRT_PREFIX = "UEFI\\RES_"                     # hardware ID of an ESRT firmware resource
MESSAGE = ("BIOS/UEFI firmware updates are intentionally blocked for safety. Install them through "
           "Windows Update or your manufacturer's utility with AC power connected.")

# Titles and classifications that name firmware. Deliberately broad.
_TITLE = re.compile(r"\b(?:system\s+firmware|device\s+firmware|embedded\s+controller\s+firmware|ec\s+firmware|"
                    r"firmware\s+driver\s+update|firmware\s+update|bios|uefi|capsule)\b", re.I)
# Firmware (capsule) settings: as directives or, as capsule INFs write them, AddReg value names
# (HKR,,FirmwareId,,{GUID} / HKR,,FirmwareFilename,,X.cap).
_DIRECTIVE = re.compile(r"\b(?:FirmwareFilename|FirmwareId|FirmwareVersion|Esrt\w*)\b", re.I)
_PAYLOAD = re.compile(r"[\w.\-]+\.(?:cap|fw)\b", re.I)


def is_firmware_class(value: str | None) -> bool:
    v = (value or "").strip().strip('"').lower()
    return v == "firmware" or v == FIRMWARE_CLASS_GUID


def _esrt(ids) -> str:
    for hid in ids or ():
        text = str(hid)
        if text.lower().startswith("raw:"):
            text = text[4:]
        if text.upper().startswith(ESRT_PREFIX):
            return text.upper()
    return ""


def title_reason(title: str | None) -> str:
    m = _TITLE.search(title or "")
    return f'the title names firmware ("{m.group(0)}")' if m else ""


def device_reason(device) -> str:
    """Why a scanned Windows device is firmware, or ""."""
    if is_firmware_class(getattr(device, "kind", "")):
        return "Windows lists the device in the Firmware class"
    if is_firmware_class(getattr(device, "class_guid", "")):
        return f"the device's class GUID is the Firmware class {FIRMWARE_CLASS_GUID}"
    esrt = _esrt(getattr(device, "hardware_ids", ()))
    if esrt:
        return f"its hardware ID {esrt} is a UEFI firmware resource (ESRT)"
    return ""


def wua_reason(update: dict) -> str:
    """Why an update the Windows Update Agent offers is firmware, or ""."""
    if is_firmware_class(str(update.get("DriverClass") or "")):
        return "Windows Update lists it in the Firmware driver class"
    esrt = _esrt([update.get("DriverHardwareID") or ""])
    if esrt:
        return f"Windows Update targets {esrt}, a UEFI firmware resource (ESRT)"
    for key in ("Title", "Categories"):
        why = title_reason(" ".join(update.get(key)) if isinstance(update.get(key), list) else str(update.get(key) or ""))
        if why:
            return why
    return ""


def catalog_reason(title: str, classification: str = "", driver_class: str = "", hardware_ids=()) -> str:
    """Why a Microsoft Update Catalog entry is firmware, or ""."""
    if is_firmware_class(driver_class) or "firmware" in (driver_class or "").lower():
        return f"the catalog lists its driver class as {driver_class}"
    if "firmware" in (classification or "").lower():
        return f"the catalog classifies it as {classification}"
    esrt = _esrt(hardware_ids)
    if esrt:
        return f"the catalog lists {esrt}, a UEFI firmware resource (ESRT)"
    return title_reason(title)


def package_reason(package: dict | None) -> str:
    """The firmware flag discovery put on a package, if any."""
    return str((package or {}).get("firmware") or "")


# ------------------------------------------------------- the helper's own check
def _inf_text(path: Path) -> str:
    from .dependencies import read_inf
    return read_inf(path)


def inf_reason(text: str, name: str = "") -> str:
    """Why one .inf is a firmware package, or "". Used by the elevated helper on every staged
    .inf before anything is installed; the plan cannot influence it."""
    from .dependencies import parse_inf
    label = name or "an .inf"
    if "capsule" in name.lower():
        return f"{label} is a firmware capsule package"
    info = parse_inf(text, name)
    if is_firmware_class(info.class_name):
        return f"{label} declares Class={info.class_name}"
    if is_firmware_class(info.class_guid):
        return f"{label} declares ClassGuid={info.class_guid} (the Firmware class)"
    esrt = _esrt(info.hardware_ids)
    if esrt:
        return f"{label} installs on {esrt}, a UEFI firmware resource (ESRT)"
    m = _DIRECTIVE.search(text)
    if m:
        return f"{label} uses the firmware setting {m.group(0)}"
    payload = next((p for p in _PAYLOAD.findall(info.body) if not p.lower().endswith(".inf")), "")
    if payload:
        return f"{label} carries a firmware capsule payload ({payload})"
    return ""


def folder_reason(folder: Path) -> str:
    """Why a staged driver package folder holds firmware, or "": every .inf is inspected, and
    a .cap file anywhere in the package also counts."""
    folder = Path(folder)
    for inf in sorted(folder.rglob("*")):
        if inf.is_file() and inf.suffix.lower() == ".inf":
            why = inf_reason(_inf_text(inf), str(inf.relative_to(folder)))
            if why:
                return why
    cap = next((f for f in sorted(folder.rglob("*")) if f.is_file() and f.suffix.lower() == ".cap"), None)
    if cap is not None:
        return f"the package contains a firmware capsule ({cap.name})"
    return ""


class FirmwareBlocked(InstallError):
    """Raised by the helper when a package turns out to be firmware."""

    def __init__(self, reason: str):
        super().__init__(f"firmware update blocked: {reason}. {MESSAGE}")
        self.reason = reason

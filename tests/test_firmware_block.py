"""BIOS / UEFI / firmware updates are never installed on Windows, by three independent layers:
discovery (flagged, never downloaded), the window (PROTECTED, not selectable), and the elevated
helper (every staged .inf inspected, whatever the plan says; no Windows Update installer
fallback). Background: a v1.2.1 install of "HP Inc. Firmware Driver Update" (CAPSULE.inf,
pnputil rc 3010) was followed by BIOS recovery."""
from __future__ import annotations

import codecs
import json
import os
import secrets
from pathlib import Path

import pytest

from conftest import authenticode_json
from core import common, diagnostics, elevation, engine, firmware, scanner_win
from core.discovery import ms_catalog, windows_update
from core.model import Device, Update

GUID = "{f2e7dd72-6468-4e36-b6f1-6488f42c1b52}"
ESRT = "UEFI\\RES_{A1B2C3D4-1111-2222-3333-444455556666}"
HP_FW = "c0ffee00-0000-4000-8000-0000000000f1"
WHQL = authenticode_json(subject="CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation, "
                                 "L=Redmond, S=Washington, C=US")

CAPSULE_INF = r"""; HP system firmware capsule
[Version]
Signature="$WINDOWS NT$"
Class=Firmware
ClassGuid={f2e7dd72-6468-4e36-b6f1-6488f42c1b52}
Provider=%HP%
DriverVer=05/01/2026,15.22.0.0
CatalogFile=capsule.cat

[Manufacturer]
%HP%=Firmware,NTamd64

[Firmware.NTamd64]
%FwDesc%=Firmware_Install,UEFI\RES_{A1B2C3D4-1111-2222-3333-444455556666}

[Firmware_Install.NT]
CopyFiles=Firmware_CopyFiles

[Firmware_CopyFiles]
U12_021500.cap

[Firmware_Install.NT.Hw]
AddReg=Firmware_AddReg

[Firmware_AddReg]
HKR,,FirmwareId,,{A1B2C3D4-1111-2222-3333-444455556666}
HKR,,FirmwareVersion,%REG_DWORD%,0x0F160000
HKR,,FirmwareFilename,,U12_021500.cap

[Strings]
HP="HP Inc."
FwDesc="HP System Firmware"
REG_DWORD=0x00010001
"""

NET_INF = r"""[Version]
Signature="$WINDOWS NT$"
Class=Net
ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}
Provider=%Intel%
DriverVer=10/20/2026,23.60.1.2
[Manufacturer]
%Intel%=Intel,NTamd64
[Intel.NTamd64]
%Wifi%=Wifi_Install,PCI\VEN_8086&DEV_2725
[Wifi_Install.NT]
CopyFiles=Wifi_Files
[Wifi_Files]
Netwtw10.sys
[Strings]
Intel="Intel"
Wifi="Intel Wi-Fi 6E AX210"
"""


def strip(text: str, *, cls=True, guid=True, esrt=True, settings=True, cap=True) -> str:
    """CAPSULE_INF with some of its firmware markers replaced by harmless ones."""
    out = text
    if cls:
        out = out.replace("Class=Firmware", "Class=System")
    if guid:
        out = out.replace(GUID, "{4d36e97d-e325-11ce-bfc1-08002be10318}")
    if esrt:
        out = out.replace("UEFI\\RES_", "ACPI\\HPQ_")
    if settings:
        out = (out.replace("FirmwareId", "VendorId").replace("FirmwareVersion", "VendorVersion")
                  .replace("FirmwareFilename", "VendorFile"))
    if cap:
        out = out.replace("U12_021500.cap", "U12_021500.dat")
    return out


# ============================================================ layer 1: discovery
def test_wmi_firmware_devices_are_recognised(windows):
    def entity(n, **kw):
        base = {"Name": f"Device {n}", "PNPDeviceID": f"ACPI\\DEV\\{n}", "PNPClass": "System", "ClassGuid": "",
                "HardwareID": [f"ACPI\\DEV{n}"], "ConfigManagerErrorCode": 0, "Present": True}
        return {**base, **kw}
    entities = [
        entity(0, Name="System Firmware", PNPClass="Firmware"),
        entity(1, ClassGuid=GUID),
        entity(2, HardwareID=[ESRT], PNPDeviceID=ESRT + "\\0"),
        entity(3, Name="Intel Wi-Fi", PNPClass="Net", HardwareID=["PCI\\VEN_8086&DEV_2725"]),
    ]
    signed = [{"DeviceID": e["PNPDeviceID"], "DriverVersion": "1.0.0.0", "InfName": f"oem{n}.inf"}
              for n, e in enumerate(entities)]
    devices = scanner_win.build_devices(entities, signed, [])
    assert len(devices) == 4
    reasons = [firmware.device_reason(d) for d in devices]
    assert "Firmware class" in reasons[0] and GUID in reasons[1] and "UEFI\\RES_" in reasons[2]
    assert reasons[3] == ""


@pytest.mark.parametrize("offer, why", [
    ({"DriverClass": "Firmware", "DriverHardwareID": "PCI\\VEN_8086&DEV_2725"}, "Firmware driver class"),
    ({"DriverClass": "firmware", "DriverHardwareID": "PCI\\VEN_8086&DEV_2725"}, "Firmware driver class"),
    ({"DriverClass": "System", "DriverHardwareID": ESRT}, "UEFI firmware resource"),
    ({"DriverClass": "System", "DriverHardwareID": "PCI\\VEN_8086&DEV_2725",
      "Title": "HP Inc. Firmware Driver Update (15.22.0.0)"}, "Firmware Driver Update"),
    ({"DriverClass": "System", "DriverHardwareID": "PCI\\VEN_8086&DEV_2725",
      "Title": "Lenovo - System Firmware 1.40 (1.40.0.0)"}, "System Firmware"),
    ({"DriverClass": "System", "DriverHardwareID": "PCI\\VEN_8086&DEV_2725",
      "Title": "Dell - EC Firmware Update (1.2.0.0)"}, "EC Firmware"),
    ({"DriverClass": "System", "DriverHardwareID": "PCI\\VEN_8086&DEV_2725",
      "Title": "Intel Corporation - Extension - BIOS 2.3 (2.3.0.0)"}, "BIOS"),
])
def test_windows_update_firmware_offers_are_flagged_and_kept_visible(offer, why):
    wifi = Device("Intel Wi-Fi", kind="net", hardware_ids=["raw:PCI\\VEN_8086&DEV_2725"], driver_version="1.0.0.0")
    fw_dev = Device("System Firmware", kind="system", hardware_ids=["raw:" + ESRT], driver_version="1.0.0.0")
    update = {"UpdateID": HP_FW, "Title": "Vendor - System - 15.22.0.0", "MaxDownloadSize": 1000, **offer}
    (found,), _ = windows_update.discover([wifi, fw_dev], {"updates": [update]})
    device, package = found
    assert why.lower() in package["firmware"].lower()
    up = engine._windows_update(device, package)
    assert up.status == "blocked" and firmware.MESSAGE in up.detail and up.checks == []


def test_a_firmware_device_flags_whatever_its_update_is_called(windows):
    dev = Device("HP System Firmware", kind="firmware", class_guid=GUID, hardware_ids=["raw:" + ESRT],
                 driver_version="15.0.0.0")
    update = {"UpdateID": HP_FW, "Title": "HP Inc. - System - 15.22.0.0", "DriverClass": "System",
              "DriverHardwareID": ESRT, "MaxDownloadSize": 1000}
    (found,), _ = windows_update.discover([dev], {"updates": [update]})
    assert "UEFI\\RES_" in found[1]["firmware"]


def test_ordinary_drivers_are_not_flagged():
    wifi = Device("Intel Wi-Fi", kind="net", hardware_ids=["raw:PCI\\VEN_8086&DEV_2725"], driver_version="1.0.0.0")
    update = {"UpdateID": HP_FW, "Title": "Intel - Net - 23.60.1.2", "DriverClass": "Net",
              "DriverHardwareID": "PCI\\VEN_8086&DEV_2725", "MaxDownloadSize": 1000}
    (found,), _ = windows_update.discover([wifi], {"updates": [update]})
    assert "firmware" not in found[1]
    assert engine._windows_update(*found).status == "pending"


def test_flagged_firmware_is_never_downloaded_nor_planned(windows, monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("firmware must not be downloaded")
    monkeypatch.setattr(engine, "_download_catalog_package", forbidden)
    monkeypatch.setattr(engine, "_download_manifest_package", forbidden)
    dev = Device("HP System Firmware", kind="firmware", hardware_ids=["raw:" + ESRT], driver_version="15.0.0.0")
    pkg = windows_update.to_package({"UpdateID": HP_FW, "Title": "HP Inc. Firmware Driver Update (15.22.0.0)",
                                     "DriverHardwareID": ESRT, "DriverClass": "Firmware"}, dev, "15.22.0.0")
    up = engine._windows_update(dev, pkg)
    ctx = engine.Context()
    engine.verify_update(up, ctx)
    assert up.status == "blocked" and not up.path
    assert engine.ready([up]) == []
    with pytest.raises(engine.VerificationError, match="never installed"):
        engine.write_plan([up], ctx)
    # even if something reset its status, the package keeps its firmware flag
    up.status = "verified"
    assert engine.ready([up]) == []
    with pytest.raises(engine.VerificationError, match="never installed"):
        engine.write_plan([up], ctx)
    assert any("never installed" in line for line in engine.dry_run_plan([engine.blocked_update(up, "x")]))


class FakeCatalog:
    def __init__(self, entries, details):
        self.entries, self.info = entries, details

    def search(self, query):
        return self.entries

    def details(self, uid):
        return self.info[uid]


def catalog_entry(uid, title, version, classification="Drivers (Networking)"):
    return ms_catalog.CatalogEntry(uid, title, "Windows 10 and later drivers", classification, "2026-10-20", version, 1000)


def wifi_device():
    return Device("Intel Wi-Fi", kind="net", hardware_ids=["pci:8086:2725", "raw:PCI\\VEN_8086&DEV_2725"],
                  driver_version="1.0.0.0")


@pytest.mark.parametrize("entry_class, driver_class, title, ids", [
    ("Drivers (Firmware)", "Firmware", "HP - Firmware - 15.22.0.0", ["PCI\\VEN_8086&DEV_2725"]),
    ("Drivers (Other Hardware)", "Firmware", "HP - Other - 15.22.0.0", ["PCI\\VEN_8086&DEV_2725"]),
    ("Drivers (Other Hardware)", "System", "HP Inc. - System Firmware - 15.22.0.0", ["PCI\\VEN_8086&DEV_2725"]),
    ("Drivers (Other Hardware)", "System", "HP - System - 15.22.0.0", ["PCI\\VEN_8086&DEV_2725", ESRT]),
])
def test_catalog_firmware_is_flagged(entry_class, driver_class, title, ids):
    uid = "c0ffee00-0000-4000-8000-0000000000c1"
    info = ms_catalog.CatalogDetails(["x86_64"], ids, "HP", driver_class, "2026-10-20", entry_class)
    pkg = ms_catalog.best_update(wifi_device(), FakeCatalog([catalog_entry(uid, title, "15.22.0.0", entry_class)],
                                                            {uid: info}), arch="x86_64")
    assert pkg and pkg["firmware"]


# ============================================================ layer 2: the window
@pytest.fixture
def window(tmp_path, windows, runner):
    pytest.importorskip("PySide6")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    import ui
    app, win = ui.create(engine.Context(manifest={"packages": []}), tmp_path)
    yield app, win
    win.close()


def test_firmware_row_is_protected_and_never_selectable(window):
    from PySide6.QtCore import Qt
    from ui.models import COL_SELECT, COL_STATUS, COL_VERIFY, BadgeRole
    app, win = window
    dev = Device("HP System Firmware", kind="firmware", hardware_ids=["raw:" + ESRT], driver_version="15.0.0.0")
    pkg = windows_update.to_package({"UpdateID": HP_FW, "Title": "HP Inc. Firmware Driver Update (15.22.0.0)",
                                     "DriverHardwareID": ESRT, "DriverClass": "Firmware"}, dev, "15.22.0.0")
    fw_up = engine._windows_update(dev, pkg)
    wifi = Device("Intel Wi-Fi", kind="net", driver_version="1.0")
    ok = Update(wifi, "Intel Wi-Fi driver", "1.0", "2.0", "Windows Update", "a" * 64,
                {"id": "x", "install": {"method": "pnputil"}}, "verified")
    for key in ("sha256", "manifest", "blocklist", "publisher"):
        ok.set_check(key, "passed")
    win.model.load([dev, wifi], [fw_up, ok])
    row = next(n for n, r in enumerate(win.model.rows) if r.update is fw_up)
    status = win.model.index(row, COL_STATUS)
    assert status.data(BadgeRole) == ("Protected", "warn") and status.data(Qt.DisplayRole) == "Protected"
    assert firmware.MESSAGE in status.data(Qt.ToolTipRole)
    assert win.model.index(row, COL_VERIFY).data(Qt.DisplayRole) == "—"
    select = win.model.index(row, COL_SELECT)
    assert select.data(Qt.CheckStateRole) is None and not (win.model.flags(select) & Qt.ItemIsUserCheckable)
    assert win.model.setData(select, Qt.Checked, Qt.CheckStateRole) is False
    win.toggle_full()                                                  # "Select all fully checked"
    assert win.model.selected_updates() == [ok]
    assert not win.model.rows[row].selected
    assert "1 BIOS/firmware update(s) protected" in win.idle_summary()
    # the explanation reaches the LOG drawer
    common.audit("firmware.blocked", layer="discovery", title=fw_up.name, reason=pkg["firmware"])
    app.processEvents()
    for _ in range(5):
        app.processEvents()
    assert firmware.MESSAGE in win.log.toPlainText()


def test_log_line_explains_the_block():
    line = diagnostics.format_record({"ts": "2026-12-28T10:00:00+01:00", "event": "firmware.blocked",
                                      "data": {"layer": "helper", "name": "HP fw", "reason": "CAPSULE.inf declares Class=Firmware"}})
    assert "BIOS/UEFI firmware update blocked (helper): HP fw" in line and firmware.MESSAGE in line


def test_cli_scan_shows_protected(windows, runner, monkeypatch, capsys):
    import cli
    dev = Device("HP System Firmware", kind="firmware", hardware_ids=["raw:" + ESRT], driver_version="15.0.0.0")
    pkg = windows_update.to_package({"UpdateID": HP_FW, "Title": "HP Firmware", "DriverHardwareID": ESRT,
                                     "DriverClass": "Firmware"}, dev, "15.22.0.0")
    cli.print_scan([dev], [engine._windows_update(dev, pkg)], have_manifest=False)
    out = capsys.readouterr().out
    assert "PROTECTED (BIOS/firmware)" in out and "0 update(s) available" in out and firmware.MESSAGE in out


# ============================================================ layer 3: the elevated helper
def inf_variants():
    return {
        "capsule.inf (name)": ("hpfw/CAPSULE.inf", strip(CAPSULE_INF)),
        "Class=Firmware": ("hpfw/hpfw.inf", strip(CAPSULE_INF, cls=False)),
        "ClassGuid": ("hpfw/hpfw.inf", strip(CAPSULE_INF, guid=False)),
        "UEFI\\RES_ hardware ID": ("hpfw/hpfw.inf", strip(CAPSULE_INF, esrt=False)),
        "FirmwareFilename / FirmwareId": ("hpfw/hpfw.inf", strip(CAPSULE_INF, settings=False)),
        ".cap payload": ("hpfw/hpfw.inf", strip(CAPSULE_INF, cap=False)),
        "UTF-16 LE": ("hpfw/hpfw.inf", codecs.BOM_UTF16_LE + strip(CAPSULE_INF, cls=False).encode("utf-16-le")),
    }


@pytest.mark.parametrize("variant", list(inf_variants()))
def test_each_inf_marker_alone_is_enough(tmp_path, variant):
    rel, content = inf_variants()[variant]
    target = tmp_path / rel
    target.parent.mkdir(parents=True)
    target.write_bytes(content if isinstance(content, bytes) else content.encode())
    assert firmware.folder_reason(tmp_path)
    clean = tmp_path / "clean"
    (clean / "net").mkdir(parents=True)
    (clean / "net" / "netwtw.inf").write_text(NET_INF)
    assert firmware.folder_reason(clean) == ""
    (clean / "net" / "update.cap").write_bytes(b"capsule")          # a capsule file anywhere counts too
    assert "update.cap" in firmware.folder_reason(clean)


def helper_plan(tmp_path, desc_overrides=None) -> Path:
    """A plan.json as a compromised or buggy front end could write it: a Windows Update item
    with an innocent name and no firmware flag."""
    plan_id = secrets.token_hex(16)
    desc = {"origin": "windows-update", "update_id": HP_FW, "id": f"windowsupdate.{HP_FW}",
            "name": "Intel - Net - 23.60.1.2", "version": "23.60.1.2",
            "artifact": {"acquire": "windows-update-agent"}, **(desc_overrides or {})}
    plan = {"plan_id": plan_id, "manifest": "", "signature": "", "allow_without_snapshot": True,
            "allow_without_blocklist": True, "items": [{"discovered": desc, "file": ""}]}
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    return path


def wua_responder(payload: dict, driver_class="Net", hwid="PCI\\VEN_8086&DEV_2725", installs: list | None = None):
    def respond(cmd, env):
        if "SD_FILE" in env:
            return common.Result(0, WHQL)
        if "SD_DESC" in env:
            return common.Result(0, json.dumps({"Status": "created", "Description": "x"}))
        if "SD_UPDATE_ID" in env and "SD_DEST" in env:
            files = []
            for rel, data in payload.items():
                target = Path(env["SD_DEST"]) / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data if isinstance(data, bytes) else data.encode())
                files.append({"path": str(target), "size": target.stat().st_size})
            return common.Result(0, json.dumps({"files": files, "error": None, "stage": "copy", "downloaded": True,
                                                "title": "Intel - Net - 23.60.1.2", "driverClass": driver_class,
                                                "driverHardwareId": hwid, "categories": ["Drivers"]}))
        if "SD_UPDATE_ID" in env:                       # IUpdateInstaller: must never run for firmware
            if installs is not None:
                installs.append(env["SD_UPDATE_ID"])
            return common.Result(0, json.dumps({"result": 2, "reboot": True, "error": None}))
        return common.Result(0, "[]")
    return respond


@pytest.fixture
def admin(monkeypatch, windows, runner):
    monkeypatch.setattr(elevation, "is_admin", lambda: True)
    return runner


@pytest.mark.parametrize("variant", list(inf_variants()))
def test_helper_refuses_a_capsule_forced_into_the_plan(tmp_path, admin, variant):
    rel, content = inf_variants()[variant]
    installs = []
    admin.on("powershell", wua_responder({rel: content, "hpfw/hpfw.cat": b"catalog"}, installs=installs))
    result = engine.execute_plan(helper_plan(tmp_path))
    (item,) = result["items"]
    assert item["status"] == "refused" and "firmware update blocked" in item["detail"]
    assert firmware.MESSAGE in item["detail"] and item["detail"].startswith("firmware check:")
    assert admin.ran("pnputil") == [] and installs == []               # neither pnputil nor IUpdateInstaller
    assert result["snapshot"] is None                                  # refused before the restore point
    events = [e["event"] for e in result["log"]]
    assert "firmware.blocked" in events and "helper.refused" in events


def test_helper_refuses_what_the_agent_itself_calls_firmware(tmp_path, admin):
    """The plan says "Net"; the Windows Update Agent, asked by the helper, says Firmware."""
    installs = []
    admin.on("powershell", wua_responder({"net/netwtw.inf": NET_INF, "net/netwtw.cat": b"catalog"},
                                         driver_class="Firmware", installs=installs))
    result = engine.execute_plan(helper_plan(tmp_path))
    (item,) = result["items"]
    assert item["status"] == "refused" and "Firmware driver class" in item["detail"]
    assert admin.ran("pnputil") == [] and installs == []


def test_helper_refuses_a_plan_that_admits_firmware(tmp_path, admin):
    installs = []
    admin.on("powershell", wua_responder({"net/netwtw.inf": NET_INF}, installs=installs))
    for overrides in ({"firmware": "Windows Update lists it in the Firmware driver class"},
                      {"name": "HP Inc. Firmware Driver Update (15.22.0.0)"}):
        result = engine.execute_plan(helper_plan(tmp_path, overrides))
        (item,) = result["items"]
        assert item["status"] == "refused" and item["detail"].startswith("firmware check:")
    assert admin.ran("pnputil") == [] and installs == []
    assert not any("SD_DEST" in e for p, _, e in admin.calls if p == "powershell")   # nothing even fetched


def test_an_ordinary_package_still_installs(tmp_path, admin):
    admin.on("powershell", wua_responder({"net/netwtw.inf": NET_INF, "net/netwtw.cat": b"catalog",
                                          "net/Netwtw10.sys": b"MZ driver"}))
    result = engine.execute_plan(helper_plan(tmp_path))
    assert result["status"] == "ok", result
    assert len(admin.ran("pnputil")) == 1


def test_no_windows_update_installer_fallback_for_firmware(admin, monkeypatch):
    called = []
    monkeypatch.setattr(windows_update, "install_update", lambda uid: called.append(uid) or "installed")
    failed = engine.installer.InstallResult("x", "failed", 2, "file not found", [["pnputil"]])
    res = engine._install_through_wua({"id": "x", "update_id": HP_FW, "name": "fw", "firmware": "Class=Firmware"}, failed)
    assert res.status == "failed" and "no Windows Update installer fallback for firmware" in res.detail
    assert called == []
    # and the install script refuses firmware by itself as well
    script = windows_update._INSTALL_SCRIPT
    assert "DriverClass -eq 'Firmware'" in script and "UEFI\\RES_*" in script and "firmware update: refused" in script
    fetch = windows_update._FETCH_SCRIPT
    assert "DriverClass -eq 'Firmware'" in fetch and "'firmware check'" in fetch


def test_fetch_refusal_by_the_agent_becomes_a_firmware_block(admin, tmp_path, monkeypatch):
    monkeypatch.setattr(common, "powershell_json", lambda *a, **k: (
        {"error": "firmware update: not handed over", "stage": "firmware check", "hresult": "0x80131500"}, ""))
    with pytest.raises(firmware.FirmwareBlocked, match="Windows Update lists it as firmware"):
        windows_update.fetch_payload(HP_FW, tmp_path / "dest", 1 << 30)


def test_fwupd_on_linux_is_not_affected(linux):
    """fwupd is the firmware updater on Linux, with its own power and battery checks."""
    up = Update(Device("UEFI dbx", kind="fwupd", address="abc"), "UEFI dbx", "1", "2", "fwupd/LVFS", package=None,
                status="delegated")
    assert engine.ready([up]) == [up]

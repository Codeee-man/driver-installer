"""Driver dependency and supersedence checks: what Windows Update and the Microsoft Update
Catalog publish (supersedence, bundles, restart behaviour), and what the packages' own .inf
files declare (Include=/Needs=, AddComponent/ComponentIds, SWC\\..., Extension INFs, CopyINF=),
enforced by the elevated helper: missing prerequisites refused, safe order, cycles refused,
dependents of a driver that needs a restart deferred."""
from __future__ import annotations

import codecs
import json
import secrets
from pathlib import Path

import pytest

from core import common, dependencies as dep, diagnostics, elevation, engine
from core.discovery import ms_catalog, windows_update
from core.model import Device
from test_firmware_block import WHQL, FakeCatalog, catalog_entry, wifi_device


def inf(cls="Net", install="Inst", ids=("PCI\\VEN_8086&DEV_2725",), body="", guid="", ext_id="", provider="Contoso"):
    guid_line = f"ClassGuid={guid}\n" if guid else ""
    ext_line = f"ExtensionId={ext_id}\n" if ext_id else ""
    return (f'[Version]\nSignature="$WINDOWS NT$"\nClass={cls}\n{guid_line}{ext_line}Provider=%P%\n'
            f"DriverVer=10/01/2026,1.2.3.4\n\n[Manufacturer]\n%P%=Models,NTamd64\n\n[Models.NTamd64]\n"
            f"%Desc%={install}, {', '.join(ids)}\n\n[{install}.NT]\nCopyFiles=Files\n{body}\n"
            f'[Strings]\nP="{provider}"\nDesc="Device"\n')


BASE_INF = inf("System", ids=("PCI\\VEN_8086&DEV_A0A0",),
               body="AddComponent=ContosoSvc,,Svc_Component\n\n[Svc_Component]\nComponentIds=SWC\\CONTOSO_SVC\n")
COMPONENT_INF = inf("SoftwareComponent", ids=("SWC\\CONTOSO_SVC",), guid="{5c4c3332-344d-483c-8739-259e934c9cc8}")
EXTENSION_INF = inf("Extension", ids=("PCI\\VEN_8086&DEV_A0A0",), guid="{e2f84ce7-8efa-411c-aa69-97454ca4cb57}",
                    ext_id="{11111111-2222-3333-4444-555555555555}")
AUDIO_INF = inf("MEDIA", ids=("HDAUDIO\\FUNC_01&VEN_10EC&DEV_0295",),
                body="Include=ks.inf, wdmaudio.inf, contosobase.inf\nNeeds=KS.Registration, WDMAUDIO.Registration\n"
                     "CopyINF=contosoapo.inf\n")


# ------------------------------------------------------------------ parsing
def test_parses_every_dependency_directive():
    audio = dep.parse_inf(AUDIO_INF, "Audio.INF")
    assert audio.name == "audio.inf" and audio.class_name == "MEDIA" and audio.provider == "Contoso"
    assert audio.driver_ver == "10/01/2026,1.2.3.4"
    assert audio.includes == ["ks.inf", "wdmaudio.inf", "contosobase.inf"]
    assert audio.needs == ["KS.Registration", "WDMAUDIO.Registration"] and audio.copy_infs == ["contosoapo.inf"]
    base = dep.parse_inf(BASE_INF, "contosobase.inf")
    assert base.components == ["ContosoSvc"] and base.component_ids == ["SWC\\CONTOSO_SVC"]
    comp = dep.parse_inf(COMPONENT_INF, "svc.inf")
    assert comp.swc_ids == ["SWC\\CONTOSO_SVC"] and comp.is_component
    ext = dep.parse_inf(EXTENSION_INF, "ext.inf")
    assert ext.is_extension and ext.extension_id == "{11111111-2222-3333-4444-555555555555}"


def test_comments_continuations_quotes_and_strings():
    text = ('[Version]\nClass = %ClassName% ; the class\nProvider="Con;toso"\n[Strings]\nClassName = "Extension"\n'
            "[Manufacturer]\n%M%=Models\n[Models]\n%D%=Inst, \\\n   PCI\\VEN_1234&DEV_0001\n"
            "[Inst]\nInclude=a.inf, \\\n  b.inf ; trailing comment\n")
    info = dep.parse_inf(text, "x.inf")
    assert info.class_name == "Extension" and info.provider == "Con;toso"
    assert info.hardware_ids == ["PCI\\VEN_1234&DEV_0001"] and info.includes == ["a.inf", "b.inf"]


@pytest.mark.parametrize("encode", [
    lambda t: codecs.BOM_UTF16_LE + t.encode("utf-16-le"),
    lambda t: t.encode("utf-16-le"),                                  # no BOM
    lambda t: codecs.BOM_UTF16_BE + t.encode("utf-16-be"),
    lambda t: codecs.BOM_UTF8 + t.encode("utf-8"),
    lambda t: t.encode("utf-8"),
    lambda t: t.encode("cp1250"),
    lambda t: t.encode("cp1252", errors="replace"),
], ids=["utf16le-bom", "utf16le", "utf16be-bom", "utf8-bom", "utf8", "cp1250", "cp1252"])
def test_every_inf_encoding(encode, tmp_path):
    text = AUDIO_INF.replace('Desc="Device"', 'Desc="Zvukové zařízení"')
    path = tmp_path / "audio.inf"
    path.write_bytes(encode(text))
    info = dep.parse_inf(dep.read_inf(path), path.name)
    assert info.includes == ["ks.inf", "wdmaudio.inf", "contosobase.inf"] and info.class_name == "MEDIA"
    assert info.copy_infs == ["contosoapo.inf"]


# ------------------------------------------------------------------ the plan
def package(key, text, name=None):
    return dep.Package(key, key, [dep.parse_inf(text, name or f"{key}.inf")])


def test_missing_include_is_refused_and_named():
    decided = dep.plan([package("audio", AUDIO_INF)], system={"ks.inf", "wdmaudio.inf"})
    assert decided.order == []
    assert "contosobase.inf" in decided.refused["audio"] and "ks.inf" not in decided.refused["audio"]


def test_include_satisfied_by_the_pc_or_an_earlier_package():
    assert dep.plan([package("audio", AUDIO_INF)], {"ks.inf", "wdmaudio.inf", "contosobase.inf"}).order == ["audio"]
    # provided by another package in the batch, listed AFTER the one that needs it: reordered
    decided = dep.plan([package("audio", AUDIO_INF), package("contosobase", BASE_INF)], {"ks.inf", "wdmaudio.inf"})
    assert decided.order == ["contosobase", "audio"] and decided.refused == {}
    assert decided.depends_on["audio"] == {"contosobase"} and decided.layer["contosobase"] == dep.RANK_PROVIDER


def test_installed_infs_reads_inf_folder_and_driver_store(tmp_path):
    (tmp_path / "INF").mkdir()
    (tmp_path / "INF" / "ks.inf").write_text("")
    (tmp_path / "INF" / "oem12.inf").write_text("")
    store = tmp_path / "System32" / "DriverStore" / "FileRepository"
    (store / "contosobase.inf_amd64_0123456789abcdef").mkdir(parents=True)
    assert dep.installed_infs(tmp_path) == {"ks.inf", "oem12.inf", "contosobase.inf"}
    assert dep.installed_infs(tmp_path / "missing") == set()


def test_layers_base_extension_component_whatever_the_input_order():
    net = package("net", inf("Net", ids=("PCI\\VEN_8086&DEV_2725",)))
    usbhost = package("hostctl", inf("System", ids=("PCI\\VEN_8086&DEV_7AE0",)))
    ext = package("ext", EXTENSION_INF)
    comp = package("comp", COMPONENT_INF)
    base = package("base", BASE_INF)
    decided = dep.plan([comp, ext, net, base, usbhost], set())
    order = decided.order
    assert order.index("base") < order.index("ext") and order.index("base") < order.index("comp")  # dependencies
    assert order.index("hostctl") < order.index("net") < order.index("ext") < order.index("comp")   # layers
    assert decided.depends_on["ext"] == {"base"} and decided.depends_on["comp"] == {"base"}
    assert [dep.LAYER_NAMES[decided.layer[k]] for k in ("hostctl", "net", "ext", "comp")] == [
        "system/bus/storage", "device", "extension", "software component"]


def test_cycle_is_refused_with_a_diagnostic(monkeypatch):
    seen = []
    monkeypatch.setattr(common, "audit", lambda event, **data: seen.append((event, data)))
    a = package("a", inf("Net", body="Include=b.inf\n"))
    b = package("b", inf("Net", ids=("PCI\\VEN_1&DEV_2",), body="Include=a.inf\n"))
    c = package("c", inf("Net", ids=("PCI\\VEN_3&DEV_4",)))
    decided = dep.plan([a, b, c], set())
    assert decided.order == ["c"]
    assert "dependency cycle" in decided.refused["a"] and "dependency cycle" in decided.refused["b"]
    assert ("dependencies.cycle", {"packages": ["a", "b"]}) in seen


# ------------------------------------------------------------------ the helper
A = "d0000000-0000-4000-8000-0000000000a1"
B = "d0000000-0000-4000-8000-0000000000b2"


def two_item_plan(tmp_path, first: str, second: str) -> Path:
    def item(uid, name):
        return {"discovered": {"origin": "windows-update", "update_id": uid, "id": f"windowsupdate.{uid}", "name": name,
                               "version": "1.2.3.4", "artifact": {"acquire": "windows-update-agent"}}, "file": ""}
    names = {A: "Contoso base driver", B: "Contoso service component"}
    plan = {"plan_id": secrets.token_hex(16), "manifest": "", "signature": "", "allow_without_snapshot": True,
            "allow_without_blocklist": True, "items": [item(first, names[first]), item(second, names[second])]}
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    return path


def responder(payloads: dict):
    def respond(cmd, env):
        if "SD_FILE" in env:
            return common.Result(0, WHQL)
        if "SD_DESC" in env:
            return common.Result(0, json.dumps({"Status": "created", "Description": "x"}))
        if "SD_UPDATE_ID" in env and "SD_DEST" in env:
            files = []
            for rel, data in payloads[env["SD_UPDATE_ID"]].items():
                target = Path(env["SD_DEST"]) / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(data) if isinstance(data, str) else target.write_bytes(data)
                files.append({"path": str(target), "size": target.stat().st_size})
            return common.Result(0, json.dumps({"files": files, "error": None, "stage": "copy", "title": "x",
                                                "driverClass": "System", "driverHardwareId": "PCI\\VEN_8086&DEV_A0A0"}))
        return common.Result(0, "[]")
    return respond


PAYLOADS = {A: {"base/contosobase.inf": BASE_INF, "base/contosobase.cat": b"catalog"},
            B: {"svc/contososvc.inf": COMPONENT_INF.replace("[Inst.NT]", "[Inst.NT]\nInclude=contosobase.inf"),
                "svc/contososvc.cat": b"catalog"}}


@pytest.fixture
def admin(monkeypatch, windows, runner):
    monkeypatch.setattr(elevation, "is_admin", lambda: True)
    monkeypatch.setattr(dep, "installed_infs", lambda: {"ks.inf"})
    runner.on("powershell", responder(PAYLOADS))
    return runner


def test_helper_installs_providers_first_and_defers_after_a_3010(tmp_path, admin):
    admin.on("pnputil", lambda cmd, env: common.Result(3010 if A.replace("-", "_") in cmd[2] else 0))
    result = engine.execute_plan(two_item_plan(tmp_path, B, A))          # the component is listed first
    by_name = {i["name"]: i for i in result["items"]}
    assert by_name["Contoso base driver"]["status"] == "reboot-required"
    deferred = by_name["Contoso service component"]
    assert deferred["status"] == "deferred" and deferred["commands"] == []
    assert deferred["detail"].startswith("Deferred until after reboot because prerequisite driver "
                                         "Contoso base driver requires a restart")
    (only,) = admin.ran("pnputil")                                       # the component was not attempted
    assert A.replace("-", "_") in only[1]
    events = {e["event"]: e["data"] for e in result["log"]}
    assert events["dependencies.order"]["order"][0].startswith("Contoso base driver")
    assert "dependencies.checked" in events and "dependencies.deferred" in events
    assert result["status"] == "partial"


def test_helper_installs_both_when_no_restart_is_needed(tmp_path, admin):
    result = engine.execute_plan(two_item_plan(tmp_path, B, A))
    assert [i["status"] for i in result["items"]] == ["installed", "installed"]
    first, second = admin.ran("pnputil")
    assert A.replace("-", "_") in first[1] and B.replace("-", "_") in second[1]


def test_helper_refuses_a_missing_include_before_anything_changes(tmp_path, admin, monkeypatch):
    payloads = {A: {"svc/contososvc.inf": PAYLOADS[B]["svc/contososvc.inf"], "svc/contososvc.cat": b"catalog"},
                B: {"net/net.inf": inf("Net"), "net/net.cat": b"catalog"}}
    admin.on("powershell", responder(payloads))
    result = engine.execute_plan(two_item_plan(tmp_path, A, B))
    refused = next(i for i in result["items"] if i["status"] == "refused")
    assert refused["detail"].startswith("dependency check: missing prerequisite: it includes contosobase.inf")
    (only,) = admin.ran("pnputil")
    assert B.replace("-", "_") in only[1]
    # present on the PC: accepted
    monkeypatch.setattr(dep, "installed_infs", lambda: {"contosobase.inf"})
    admin.calls.clear()
    result = engine.execute_plan(two_item_plan(tmp_path, A, B))
    assert [i["status"] for i in result["items"]] == ["installed", "installed"]


def test_dependency_lines_in_the_log():
    line = diagnostics.format_record({"ts": "2026-12-28T10:00:00+01:00", "event": "dependencies.checked", "data": {
        "package": "Contoso audio", "infs": ["audio.inf"], "classes": ["MEDIA"], "include": ["contosobase.inf"],
        "needs": [], "add_component": [], "component_ids": [], "swc_ids": [], "copy_inf": [], "missing": ["contosobase.inf"]}})
    assert "include contosobase.inf" in line and "not on this PC: contosobase.inf" in line
    line = diagnostics.format_record({"ts": "", "event": "elevated.dependencies.order", "data": {
        "order": ["Base (prerequisite)", "Svc (software component)"], "note": "from the packages' .inf files"}})
    assert "[admin] install order: Base (prerequisite) -> Svc (software component)" in line


# ------------------------------------------------------------- source metadata
def test_wua_supersedence_and_bundles(monkeypatch):
    seen = []
    monkeypatch.setattr(common, "audit", lambda event, **data: seen.append((event, data)))
    wifi = Device("Intel Wi-Fi", kind="net", hardware_ids=["raw:PCI\\VEN_8086&DEV_2725"], driver_version="1.0.0.0")
    new, old = "e0000000-0000-4000-8000-000000000001", "e0000000-0000-4000-8000-000000000002"
    offers = [
        {"UpdateID": old, "Title": "Intel - Net - 23.50.0.0", "DriverHardwareID": "PCI\\VEN_8086&DEV_2725"},
        {"UpdateID": new, "Title": "Intel - Net - 23.60.1.2", "DriverHardwareID": "PCI\\VEN_8086&DEV_2725",
         "SupersededUpdateIDs": [old.upper()], "RebootRequired": False, "RebootBehavior": 1, "Impact": 2,
         "BundledUpdates": [{"UpdateID": "e0000000-0000-4000-8000-0000000000b1", "Title": "Intel Wi-Fi driver part"}]},
    ]
    found, _ = windows_update.discover([wifi], {"updates": offers})
    ((device, pkg),) = found
    assert pkg["update_id"] == new
    meta = pkg["wua"]
    assert meta["supersedes"] == [old] and meta["bundled"][0]["title"] == "Intel Wi-Fi driver part"
    assert meta["reboot_behavior_text"] == "always requires a restart" and meta["impact_text"] == "requires exclusive handling"
    assert pkg["install"]["reboot_required"] is True
    events = dict((e, d) for e, d in seen if e in ("wua.superseded", "wua.metadata", "wua.done"))
    assert events["wua.superseded"]["update"] == old and "23.60.1.2" in events["wua.superseded"]["superseded_by"]
    assert "not published by Windows Update" in events["wua.metadata"]["dependencies"]
    assert any("superseded by" in s["reason"] for s in events["wua.done"]["skipped"])


DETAILS_WITH_SUPERSEDENCE = """<html><body>
<div id="archDiv"><span class="labelTitle">Architecture:</span> AMD64 </div>
<div id="classificationDiv"><span class="labelTitle">Classification:</span> Drivers (Networking) </div>
<div><span class="labelTitle">Driver Class:</span> Net </div>
<div id="driverhwIDs"><span class="labelTitle">Supported Hardware IDs:</span><div>PCI\\VEN_8086&amp;DEV_2725</div></div>
<div id="supersededbyInfo"><span>This update has been replaced by the following updates:</span>
  <div><a href="ScopedViewInline.aspx?updateid=f0000000-0000-4000-8000-0000000000aa">Intel - Net - 23.70.0.0</a></div></div>
<div id="supersedesInfo"><span>This update replaces the following updates:</span>
  <div><a href='ScopedViewInline.aspx?updateid=F0000000-0000-4000-8000-0000000000BB'>Intel - Net - 23.10.0.0</a></div>
  <div><a href="ScopedViewInline.aspx?updateid=f0000000-0000-4000-8000-0000000000cc">Intel - Net - 22.0.0.0</a></div></div>
<div><span class="labelTitle">Restart behavior:</span> Can request restart </div>
</body></html>"""


def test_catalog_details_supersedence_is_parsed():
    info = ms_catalog.parse_details(DETAILS_WITH_SUPERSEDENCE)
    assert info.superseded_by == ["f0000000-0000-4000-8000-0000000000aa"]
    assert info.supersedes == ["f0000000-0000-4000-8000-0000000000bb", "f0000000-0000-4000-8000-0000000000cc"]
    assert info.supersedence_shown and info.classification == "Drivers (Networking)" and info.architectures == ["x86_64"]
    none = ms_catalog.parse_details(DETAILS_WITH_SUPERSEDENCE.replace(
        DETAILS_WITH_SUPERSEDENCE[DETAILS_WITH_SUPERSEDENCE.index('<div id="supersededbyInfo">'):
                                  DETAILS_WITH_SUPERSEDENCE.index("<div><span class=\"labelTitle\">Restart")], ""))
    assert not none.supersedence_shown and none.superseded_by == [] and none.supersedes == []
    na = ms_catalog.parse_details('<div id="supersededbyInfo"><div> n/a </div></div><div id="supersedesInfo"> n/a </div>')
    assert na.supersedence_shown and na.superseded_by == [] and na.supersedes == []


def test_catalog_skips_a_candidate_superseded_by_an_offered_update(monkeypatch):
    seen = []
    monkeypatch.setattr(common, "audit", lambda event, **data: seen.append((event, data)))
    newer, older = "f0000000-0000-4000-8000-0000000000aa", "f0000000-0000-4000-8000-0000000000dd"
    entries = [catalog_entry(older, "Intel - Net - 23.80.0.0", "23.80.0.0"),     # higher version, but replaced
               catalog_entry(newer, "Intel - Net - 23.70.0.0", "23.70.0.0")]
    ok = ms_catalog.CatalogDetails(["x86_64"], ["PCI\\VEN_8086&DEV_2725"], "Intel", "Net", "", "Drivers (Networking)")
    replaced = ms_catalog.CatalogDetails(["x86_64"], ["PCI\\VEN_8086&DEV_2725"], "Intel", "Net", "",
                                         "Drivers (Networking)", superseded_by=[newer], supersedence_shown=True)
    pkg = ms_catalog.best_update(wifi_device(), FakeCatalog(entries, {older: replaced, newer: ok}), arch="x86_64")
    assert pkg["update_id"] == newer
    events = [e for e, _ in seen]
    assert "catalog.superseded" in events
    meta = next(d for e, d in seen if e == "catalog.metadata")
    assert "not shown on the details page: unknown, not assumed to be none" in meta["supersedence"]
    # replaced by an update the catalog does not list for this hardware: kept, and said so
    replaced_elsewhere = ms_catalog.CatalogDetails(["x86_64"], ["PCI\\VEN_8086&DEV_2725"], "Intel", "Net", "",
                                                   "Drivers (Networking)", superseded_by=["f0000000-0000-4000-8000-0000000000ee"],
                                                   supersedence_shown=True)
    pkg = ms_catalog.best_update(wifi_device(), FakeCatalog(entries[:1], {older: replaced_elsewhere}), arch="x86_64")
    assert pkg["update_id"] == older

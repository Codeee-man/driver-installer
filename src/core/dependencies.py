"""What driver packages need from each other, read from their .inf files, and a safe order.

Neither the Microsoft Update Catalog nor the Windows Update Agent publishes a dependency graph
between drivers. What they do publish (supersedence, bundles, reboot behaviour) is used by
discovery. Everything else that can be known comes from the packages themselves, checked by the
elevated helper after every package is staged and verified, before anything is installed:

  Include=      in an install section: the .inf (and its Needs= sections) must exist on the PC
                or come from a package installed earlier in the same run, otherwise pnputil
                would install a driver whose install sections are incomplete. Missing -> refused.
  AddComponent  a base driver creates a software component; ComponentIds= names it (SWC\\...).
  SWC\\...       a SoftwareComponent driver installs on such a component: after its base.
  Class=Extension  an extension INF for the same hardware ID as a base driver: after the base.
  CopyINF=      companion .inf files the package installs along with itself (recorded).

Order: providers first, then System / storage / bus drivers, ordinary device drivers,
Extension INFs, SoftwareComponent INFs. A dependency cycle is refused, not guessed. When a
provider finishes with "restart required" (pnputil 3010), packages that depend on it wait for
the restart instead of being installed onto a stack that has not restarted.
"""
from __future__ import annotations

import codecs
import dataclasses
import heapq
import re
from pathlib import Path

from . import common

MAX_INF_BYTES = 8 << 20

# Install order layers (lower first).
RANK_PROVIDER, RANK_BASE, RANK_DEVICE, RANK_EXTENSION, RANK_COMPONENT = 1, 2, 3, 4, 5
LAYER_NAMES = {RANK_PROVIDER: "prerequisite", RANK_BASE: "system/bus/storage", RANK_DEVICE: "device",
               RANK_EXTENSION: "extension", RANK_COMPONENT: "software component"}
BASE_CLASSES = {"system", "hdc", "scsiadapter", "processor", "computer", "usb host controller", "sbp2", "1394"}
INSTALL_SUFFIXES = (".services", ".hw", ".components", ".software", ".coinstallers", ".filters",
                    ".wmi", ".logconfigoverride", ".interfaces")


# --------------------------------------------------------------- reading
def decode_inf(data: bytes) -> str:
    """Text of an .inf: UTF-16 LE/BE with or without BOM, UTF-8 with or without BOM, else the
    Windows ANSI code page (cp1252 / cp1250 ...). Never raises."""
    if data.startswith(codecs.BOM_UTF16_LE):
        return data[2:].decode("utf-16-le", errors="replace")
    if data.startswith(codecs.BOM_UTF16_BE):
        return data[2:].decode("utf-16-be", errors="replace")
    if data.startswith(codecs.BOM_UTF8):
        return data[3:].decode("utf-8", errors="replace")
    sample = data[:4096]
    if len(sample) >= 4:
        odd_nuls, even_nuls = sample[1::2].count(0), sample[0::2].count(0)
        half = len(sample) // 2
        if odd_nuls > half * 0.6 and even_nuls < half * 0.1:
            return data.decode("utf-16-le", errors="replace")     # no BOM, ASCII-heavy UTF-16 LE
        if even_nuls > half * 0.6 and odd_nuls < half * 0.1:
            return data.decode("utf-16-be", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    for codec in dict.fromkeys(c for c in (common.ansi_codepage(), "cp1252", "cp1250") if c):
        try:
            return data.decode(codec)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1")


def read_inf(path: Path) -> str:
    with open(path, "rb") as fh:
        return decode_inf(fh.read(MAX_INF_BYTES))


def _strip_comment(line: str) -> str:
    out, quoted = [], False
    for ch in line:
        if ch == '"':
            quoted = not quoted
        elif ch == ";" and not quoted:
            break
        out.append(ch)
    return "".join(out).strip()


def _split(value: str) -> list[str]:
    parts, cur, quoted = [], [], False
    for ch in value:
        if ch == '"':
            quoted = not quoted
            continue
        if ch == "," and not quoted:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur).strip())
    return parts


@dataclasses.dataclass
class InfInfo:
    name: str                                   # file name, lower case
    class_name: str = ""
    class_guid: str = ""
    extension_id: str = ""
    provider: str = ""
    driver_ver: str = ""
    includes: list[str] = dataclasses.field(default_factory=list)       # .inf names, lower case
    needs: list[str] = dataclasses.field(default_factory=list)          # section names
    components: list[str] = dataclasses.field(default_factory=list)     # AddComponent names
    component_ids: list[str] = dataclasses.field(default_factory=list)  # SWC\... it creates (upper case)
    swc_ids: list[str] = dataclasses.field(default_factory=list)        # SWC\... it installs on (upper case)
    copy_infs: list[str] = dataclasses.field(default_factory=list)
    hardware_ids: list[str] = dataclasses.field(default_factory=list)   # every ID in its model sections
    body: str = ""                              # comment-free text, for the firmware check

    @property
    def is_extension(self) -> bool:
        return self.class_name.lower() == "extension" or self.class_guid == "{e2f84ce7-8efa-411c-aa69-97454ca4cb57}"

    @property
    def is_component(self) -> bool:
        return (self.class_name.lower() == "softwarecomponent" or self.class_guid == "{5c4c3332-344d-483c-8739-259e934c9cc8}"
                or bool(self.swc_ids))


def parse_inf(text: str, name: str = "") -> InfInfo:
    """The parts of an .inf that matter for dependencies (and for the firmware check)."""
    sections: dict[str, list[tuple[str, str]]] = {}
    current = None
    pending = ""
    clean_lines = []
    for raw in text.replace("\x00", "").splitlines():
        line = _strip_comment(raw)
        if pending:
            line = pending + line
            pending = ""
        if line.endswith("\\"):
            pending = line[:-1]
            continue
        if not line:
            continue
        clean_lines.append(line)
        m = re.match(r"^\[(.+?)\]\s*$", line)
        if m:
            current = m.group(1).strip().lower()
            sections.setdefault(current, [])
            continue
        if current is None:
            continue
        key, sep, value = line.partition("=")
        sections[current].append((key.strip(), value.strip()) if sep else ("", line))
    strings = {k.lower(): v.strip().strip('"') for k, v in sections.get("strings", []) if k}

    def expand(value: str) -> str:
        return re.sub(r"%([^%]+)%", lambda m: strings.get(m.group(1).lower(), m.group(0)), value).strip().strip('"')

    version = {k.lower(): expand(v) for k, v in sections.get("version", []) if k}
    info = InfInfo(name=(name or "").replace("\\", "/").split("/")[-1].lower(),
                   class_name=version.get("class", ""), class_guid=version.get("classguid", "").lower(),
                   extension_id=version.get("extensionid", "").lower(), provider=version.get("provider", ""),
                   driver_ver=version.get("driverver", ""), body="\n".join(clean_lines))

    # [Manufacturer] -> model sections (with their target decorations) -> install sections + IDs
    model_bases = []
    for _, value in sections.get("manufacturer", []):
        parts = _split(value)
        if parts and parts[0]:
            base = parts[0].lower()
            model_bases.append(base)
            model_bases += [f"{base}.{d.strip().lower()}" for d in parts[1:] if d.strip()]
    install_bases = set()
    for sect in model_bases:
        for key, value in sections.get(sect, []):
            parts = _split(value)
            if not parts or not parts[0]:
                continue
            install_bases.add(parts[0].lower())
            for hid in parts[1:]:
                hid = expand(hid).upper()
                if hid and hid not in info.hardware_ids:
                    info.hardware_ids.append(hid)
                if hid.startswith("SWC\\") and hid not in info.swc_ids:
                    info.swc_ids.append(hid)

    def is_install_section(sect: str) -> bool:
        return any(sect == b or sect.startswith(b + ".") for b in install_bases)

    component_sections = set()
    for sect, entries in sections.items():
        if not is_install_section(sect):
            continue
        for key, value in entries:
            k = key.lower()
            if k == "include":
                for inf in _split(value):
                    inf = expand(inf).lower()
                    if inf and inf not in info.includes:
                        info.includes.append(inf)
            elif k == "needs":
                for need in _split(value):
                    if need and need not in info.needs:
                        info.needs.append(need)
            elif k == "addcomponent":
                parts = _split(value)
                if parts and parts[0]:
                    info.components.append(expand(parts[0]))
                if len(parts) >= 3 and parts[2]:
                    component_sections.add(parts[2].lower())
            elif k == "copyinf":
                for inf in _split(value):
                    inf = expand(inf).lower()
                    if inf and inf not in info.copy_infs:
                        info.copy_infs.append(inf)
    for sect in component_sections or set(sections):
        for key, value in sections.get(sect, []):
            if key.lower() == "componentids":
                for cid in _split(value):
                    cid = expand(cid).upper()
                    if cid and cid not in info.component_ids:
                        info.component_ids.append(cid)
    return info


# --------------------------------------------------------------- packages
@dataclasses.dataclass
class Package:
    key: str                                    # the plan item's id
    name: str
    infs: list[InfInfo]

    @property
    def inf_names(self) -> set[str]:
        return {i.name for i in self.infs}

    @property
    def external_includes(self) -> list[str]:
        own = self.inf_names
        return sorted({inc for i in self.infs for inc in i.includes if inc not in own})

    @property
    def provides_components(self) -> set[str]:
        return {c for i in self.infs for c in i.component_ids}

    @property
    def consumes_components(self) -> set[str]:
        return {c for i in self.infs for c in i.swc_ids}

    @property
    def hardware_ids(self) -> set[str]:
        return {h for i in self.infs for h in i.hardware_ids}

    @property
    def classes(self) -> list[str]:
        return sorted({i.class_name for i in self.infs if i.class_name})

    @property
    def is_extension_only(self) -> bool:
        return bool(self.infs) and all(i.is_extension for i in self.infs)

    @property
    def is_component_only(self) -> bool:
        return bool(self.infs) and all(i.is_component for i in self.infs)

    def class_rank(self) -> int:
        ranks = []
        for i in self.infs:
            if i.is_component:
                ranks.append(RANK_COMPONENT)
            elif i.is_extension:
                ranks.append(RANK_EXTENSION)
            elif i.class_name.lower() in BASE_CLASSES:
                ranks.append(RANK_BASE)
            else:
                ranks.append(RANK_DEVICE)
        return min(ranks) if ranks else RANK_DEVICE

    def summary(self) -> dict:
        return {"package": self.name, "infs": sorted(self.inf_names), "classes": self.classes,
                "include": self.external_includes, "needs": sorted({n for i in self.infs for n in i.needs}),
                "add_component": sorted({c for i in self.infs for c in i.components}),
                "component_ids": sorted(self.provides_components), "swc_ids": sorted(self.consumes_components),
                "copy_inf": sorted({c for i in self.infs for c in i.copy_infs}),
                "extension_id": sorted({i.extension_id for i in self.infs if i.extension_id})}


def read_package(key: str, name: str, folder: Path) -> Package:
    infs = []
    folder = Path(folder)
    for path in sorted(folder.rglob("*")):
        if path.is_file() and path.suffix.lower() == ".inf":
            infs.append(parse_inf(read_inf(path), path.name))
    return Package(key, name, infs)


def installed_infs(system_root: Path | None = None) -> set[str]:
    """Lower-case names of the .inf files Windows already has: %SystemRoot%\\INF (inbox drivers
    and the published oemNN.inf copies) plus the original name of every package in the driver
    store (its folder is DriverStore\\FileRepository\\<original>.inf_<arch>_<hash>)."""
    import os
    root = Path(system_root or os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows")
    names: set[str] = set()
    try:
        names |= {p.name.lower() for p in (root / "INF").iterdir() if p.suffix.lower() == ".inf"}
    except OSError:
        pass
    try:
        for folder in (root / "System32" / "DriverStore" / "FileRepository").iterdir():
            head, sep, _ = folder.name.lower().partition(".inf_")
            if sep and head:
                names.add(head + ".inf")
    except OSError:
        pass
    return names


# --------------------------------------------------------------- ordering
@dataclasses.dataclass
class Plan:
    order: list[str]                            # package keys, safe install order
    refused: dict[str, str]                     # key -> reason (missing prerequisite, cycle)
    depends_on: dict[str, set[str]]             # key -> keys of packages it needs first
    layer: dict[str, int]


def edges(packages: list[Package]) -> dict[str, set[str]]:
    """consumer key -> provider keys, inside this batch."""
    deps: dict[str, set[str]] = {p.key: set() for p in packages}
    for consumer in packages:
        for provider in packages:
            if provider.key == consumer.key:
                continue
            if set(consumer.external_includes) & provider.inf_names:
                deps[consumer.key].add(provider.key)
            if consumer.consumes_components & provider.provides_components:
                deps[consumer.key].add(provider.key)
            if (consumer.is_extension_only and not provider.is_extension_only and not provider.is_component_only
                    and consumer.hardware_ids & provider.hardware_ids):
                deps[consumer.key].add(provider.key)          # extension INF on the same device stack
    return deps


def _cycle_members(remaining: set[str], deps: dict[str, set[str]]) -> list[str]:
    """Nodes on a cycle (not just downstream of one), for the diagnostic."""
    graph = {k: deps[k] & remaining for k in remaining}
    on_cycle = set()
    for start in graph:
        stack, seen = [start], set()
        while stack:
            node = stack.pop()
            for nxt in graph[node]:
                if nxt == start:
                    on_cycle.add(start)
                elif nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
    return sorted(on_cycle)


def plan(packages: list[Package], system: set[str]) -> Plan:
    """Safe install order, plus refusals: a missing Include= prerequisite, or a cycle. A package
    is accepted only if every .inf it includes is on the PC or comes from a package accepted
    and ordered before it."""
    by_key = {p.key: p for p in packages}
    deps = edges(packages)
    providers = {k for ds in deps.values() for k in ds}
    layer = {p.key: (RANK_PROVIDER if p.key in providers else p.class_rank()) for p in packages}
    index = {p.key: n for n, p in enumerate(packages)}
    indegree = {k: len(ds) for k, ds in deps.items()}
    dependents: dict[str, set[str]] = {k: set() for k in deps}
    for k, ds in deps.items():
        for d in ds:
            dependents[d].add(k)
    heap = [(layer[k], index[k], k) for k, n in indegree.items() if n == 0]
    heapq.heapify(heap)
    order, refused = [], {}
    while heap:
        _, _, key = heapq.heappop(heap)
        order.append(key)
        for nxt in dependents[key]:
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                heapq.heappush(heap, (layer[nxt], index[nxt], nxt))
    remaining = set(deps) - set(order)
    if remaining:
        cycle = _cycle_members(remaining, deps)
        names = ", ".join(by_key[k].name for k in sorted(remaining, key=index.get))
        for k in remaining:
            refused[k] = (f"dependency cycle between {names}: they include or extend each other, so no safe "
                          "install order exists; nothing in the cycle is installed")
        common.audit("dependencies.cycle", packages=[by_key[k].name for k in cycle] or names.split(", "))
    accepted_infs: set[str] = set()
    final = []
    for key in order:
        pkg = by_key[key]
        missing = [inc for inc in pkg.external_includes if inc not in system and inc not in accepted_infs]
        if missing:
            refused[key] = (f"missing prerequisite: it includes {', '.join(missing)}, which is neither installed on "
                            "this PC nor provided by a package installed before it in this run")
            continue
        final.append(key)
        accepted_infs |= pkg.inf_names
    return Plan(final, refused, {k: set(v) for k, v in deps.items()}, layer)

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


@dataclass
class AlteonService:
    vport: int | str
    protocol: str = ""
    group: str | None = None
    rport: int | str | None = None
    pip: str | None = None
    raw_lines: list[str] = field(default_factory=list)


@dataclass
class AlteonVirt:
    name: str
    vip: str | None = None
    enabled: bool = True
    raw_lines: list[str] = field(default_factory=list)
    services: list[AlteonService] = field(default_factory=list)


@dataclass
class AlteonGroup:
    name: str
    metric: str | None = None
    health: str | None = None
    reals: list[str] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)


@dataclass
class AlteonReal:
    name: str
    rip: str | None = None
    pip: str | None = None
    enabled: bool = True
    raw_lines: list[str] = field(default_factory=list)


class Alteon_LB_Parser:
    """Парсер SLB-конфигурации Radware Alteon (VIP, service, group, RIP, PIP)."""

    _RE_VIRT_SVC_PIP = re.compile(r"^/c/slb/virt\s+(\S+)/service\s+(\S+)(?:\s+(\S+))?/pip\s*$")
    _RE_VIRT_SVC = re.compile(r"^/c/slb/virt\s+(\S+)/service\s+(\S+)(?:\s+(\S+))?\s*$")
    _RE_VIRT = re.compile(r"^/c/slb/virt\s+(\S+)\s*$")
    _RE_GROUP = re.compile(r"^/c/slb/group\s+(\S+)\s*$")
    _RE_REAL_PIP = re.compile(r"^/c/slb/real\s+(\S+)/adv/pip\s*$")
    _RE_REAL = re.compile(r"^/c/slb/real\s+(\S+)\s*$")
    _RE_ANY_SECTION = re.compile(r"^/\S+")
    _RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    def __init__(self, config_text: str = "", device_name: str = "") -> None:
        self.device_name = device_name
        self.virts: dict[str, AlteonVirt] = {}
        self.groups: dict[str, AlteonGroup] = {}
        self.reals: dict[str, AlteonReal] = {}

        if config_text:
            self.parse(config_text)

    @classmethod
    def from_file(cls, file_path: str | Path, device_name: str = "") -> "Alteon_LB_Parser":
        path = Path(file_path)
        text = path.read_text(encoding="utf-8", errors="replace")
        dev = device_name or path.stem
        return cls(config_text=text, device_name=dev)

    @classmethod
    def _extract_ip(cls, tokens: list[str]) -> str | None:
        for tok in tokens[1:]:
            if cls._RE_IPV4.fullmatch(tok):
                return tok
        return None

    @staticmethod
    def _is_subservice_proto(proto: str) -> bool:
        """Подуровни вида https/http, https/ssl и т.п. пропускаем."""
        return "/" in (proto or "")

    def _find_service(self, virt: AlteonVirt, vport_raw: str, proto: str) -> AlteonService | None:
        if self._is_subservice_proto(proto):
            return None
        for svc in reversed(virt.services):
            if str(svc.vport) == str(vport_raw) and (not proto or svc.protocol == proto):
                return svc
        return None

    def parse(self, config_text: str) -> None:
        self.virts.clear()
        self.groups.clear()
        self.reals.clear()

        current_kind: str | None = None
        current_virt: AlteonVirt | None = None
        current_svc: AlteonService | None = None
        current_group: AlteonGroup | None = None
        current_real: AlteonReal | None = None

        for raw_line in config_text.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue

            if self._RE_ANY_SECTION.match(stripped):
                current_kind = None
                current_svc = None

                if m := self._RE_VIRT_SVC_PIP.match(stripped):
                    vname, vport_raw, proto = m.group(1), m.group(2), m.group(3) or ""
                    virt = self.virts.setdefault(vname, AlteonVirt(name=vname))
                    svc = self._find_service(virt, vport_raw, proto)
                    if svc is not None:
                        svc.raw_lines.append(raw_line)
                        current_kind = "virt_svc_pip"
                        current_virt = virt
                        current_svc = svc
                    continue

                if m := self._RE_VIRT_SVC.match(stripped):
                    vname, vport_raw, proto = m.group(1), m.group(2), m.group(3) or ""
                    if self._is_subservice_proto(proto):
                        # Игнорируем детали вида service 37443 https/http и https/ssl
                        continue
                    virt = self.virts.setdefault(vname, AlteonVirt(name=vname))
                    vport_val: int | str = int(vport_raw) if vport_raw.isdigit() else vport_raw
                    svc = AlteonService(
                        vport=vport_val,
                        protocol=proto,
                        raw_lines=[raw_line],
                    )
                    virt.services.append(svc)
                    current_kind = "virt_svc"
                    current_virt = virt
                    current_svc = svc
                    continue

                if m := self._RE_VIRT.match(stripped):
                    vname = m.group(1)
                    virt = self.virts.setdefault(vname, AlteonVirt(name=vname))
                    virt.raw_lines.append(raw_line)
                    current_kind = "virt"
                    current_virt = virt
                    continue

                if m := self._RE_GROUP.match(stripped):
                    gname = m.group(1)
                    grp = self.groups.setdefault(gname, AlteonGroup(name=gname))
                    grp.raw_lines.append(raw_line)
                    current_kind = "group"
                    current_group = grp
                    continue

                if m := self._RE_REAL_PIP.match(stripped):
                    rname = m.group(1)
                    real = self.reals.setdefault(rname, AlteonReal(name=rname))
                    real.raw_lines.append(raw_line)
                    current_kind = "real_pip"
                    current_real = real
                    continue

                if m := self._RE_REAL.match(stripped):
                    rname = m.group(1)
                    real = self.reals.setdefault(rname, AlteonReal(name=rname))
                    real.raw_lines.append(raw_line)
                    current_kind = "real"
                    current_real = real
                    continue

                continue

            tokens = stripped.split()
            cmd = tokens[0].lower()

            if current_kind == "virt" and current_virt is not None:
                current_virt.raw_lines.append(raw_line)
                if cmd == "dis":
                    current_virt.enabled = False
                elif cmd == "ena":
                    current_virt.enabled = True
                elif cmd == "vip" and len(tokens) >= 2:
                    current_virt.vip = tokens[1]

            elif current_kind == "virt_svc" and current_svc is not None:
                current_svc.raw_lines.append(raw_line)
                if cmd == "group" and len(tokens) >= 2:
                    current_svc.group = tokens[1]
                elif cmd == "rport" and len(tokens) >= 2:
                    current_svc.rport = int(tokens[1]) if tokens[1].isdigit() else tokens[1]

            elif current_kind == "virt_svc_pip" and current_svc is not None:
                current_svc.raw_lines.append(raw_line)
                if cmd == "addr":
                    ip = self._extract_ip(tokens)
                    if ip:
                        current_svc.pip = ip

            elif current_kind == "group" and current_group is not None:
                current_group.raw_lines.append(raw_line)
                if cmd == "metric" and len(tokens) >= 2:
                    current_group.metric = tokens[1]
                elif cmd == "health" and len(tokens) >= 2:
                    current_group.health = tokens[1]
                elif cmd == "add" and len(tokens) >= 2 and tokens[1] not in current_group.reals:
                    current_group.reals.append(tokens[1])

            elif current_kind == "real" and current_real is not None:
                current_real.raw_lines.append(raw_line)
                if cmd == "dis":
                    current_real.enabled = False
                elif cmd == "ena":
                    current_real.enabled = True
                elif cmd == "rip" and len(tokens) >= 2:
                    current_real.rip = tokens[1]

            elif current_kind == "real_pip" and current_real is not None:
                current_real.raw_lines.append(raw_line)
                if cmd == "addr":
                    ip = self._extract_ip(tokens)
                    if ip:
                        current_real.pip = ip

    def _build_record(
            self,
            virt: AlteonVirt,
            svc: AlteonService,
            grp: AlteonGroup | None,
            group_reals: list[AlteonReal],
            active_count: int,
            total_count: int,
    ) -> dict:
        vip_pip = svc.pip
        reals_data = [
            {
                "name": r.name,
                "rip": r.rip,
                "pip": None if vip_pip else r.pip,
                "enabled": r.enabled,
            }
            for r in group_reals
        ]
        pip_set = set()
        if vip_pip:
            pip_set.add(vip_pip)
        for r in reals_data:
            if r["pip"]:
                pip_set.add(r["pip"])

        return {
            "device": self.device_name,
            "vendor": "Radware Alteon",
            "virt_name": virt.name,
            "vip": virt.vip,
            "vip_pip": vip_pip,
            "vport": svc.vport,
            "protocol": svc.protocol or "tcp",
            "rport": svc.rport,
            "group": svc.group,
            "active_reals_count": active_count,
            "total_reals_count": total_count,
            "metric": grp.metric if grp else None,
            "health": grp.health if grp else None,
            "reals": reals_data,
            "rip_list": [r["rip"] for r in reals_data if r["rip"]],
            "pip_list": sorted(pip_set),
        }

    def iter_active_bindings(self) -> Iterable[dict]:
        for virt in self.virts.values():
            if not virt.enabled or not virt.vip:
                continue

            for svc in virt.services:
                if self._is_subservice_proto(svc.protocol):
                    continue

                grp = self.groups.get(svc.group) if svc.group else None
                group_reals: list[AlteonReal] = []
                active_count = 0

                if grp:
                    for rname in grp.reals:
                        real = self.reals.get(rname)
                        if real and real.rip:
                            group_reals.append(real)
                            if real.enabled:
                                active_count += 1

                total_count = len(grp.reals) if grp else 0
                yield self._build_record(virt, svc, grp, group_reals, active_count, total_count)

    def search(
            self,
            *,
            vip: str | None = None,
            port: int | str | None = None,
            rip: str | None = None,
            pip: str | None = None,
    ) -> list[dict]:
        vip_q = vip.strip() if vip else None
        rip_q = rip.strip() if rip else None
        pip_q = pip.strip() if pip else None
        port_q = str(port).strip() if port is not None and str(port).strip() != "" else None

        results: list[dict] = []
        for rec in self.iter_active_bindings():
            if vip_q and rec["vip"] != vip_q:
                continue
            if port_q is not None and str(rec["vport"]) != port_q:
                continue
            if rip_q and rip_q not in rec["rip_list"]:
                continue
            if pip_q and pip_q not in rec["pip_list"]:
                continue
            results.append(rec)

        return results
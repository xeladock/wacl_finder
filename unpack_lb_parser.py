from __future__ import annotations
import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


@dataclass
class AlteonGslbMetric:
    metric_id: str
    gmetric: str | None = None
    networks: list[str] = field(default_factory=list)


@dataclass
class AlteonGslbRule:
    rule_id: str
    dname: str = ""
    rr: int = 2
    enabled: bool = True
    metrics: list[AlteonGslbMetric] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)


@dataclass
class AlteonGslbNetwork:
    net_id: str
    enabled: bool = True
    reals: list[tuple[str, str | None]] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)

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
    backup: str | None = None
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
    _RE_GSLB_RULE_METRIC = re.compile(r"^/c/slb/gslb/rule\s+(\S+)/metric\s+(\S+)\s*$")
    _RE_GSLB_RULE = re.compile(r"^/c/slb/gslb/rule\s+(\S+)\s*$")
    _RE_GSLB_NET = re.compile(r"^/c/slb/gslb/network\s+(\S+)\s*$")

    def __init__(self, config_text: str = "", device_name: str = "") -> None:

        self.device_name = device_name
        self.virts: dict[str, AlteonVirt] = {}
        self.groups: dict[str, AlteonGroup] = {}
        self.reals: dict[str, AlteonReal] = {}
        self.gslb_rules: dict[str, AlteonGslbRule] = {}
        self.gslb_networks: dict[str, AlteonGslbNetwork] = {}
        # print("class")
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
        self.gslb_rules.clear()
        self.gslb_networks.clear()

        current_kind: str | None = None
        current_virt: AlteonVirtDetail | None = None
        current_svc: AlteonServiceDetail | None = None
        current_group: AlteonGroupDetail | None = None
        current_hc: AlteonHealthCheckDetail | None = None
        current_real: AlteonRealDetail | None = None
        current_gslb_rule: AlteonGslbRuleDetail | None = None
        current_gslb_metric: AlteonGslbMetricDetail | None = None
        current_gslb_net: AlteonGslbNetworkDetail | None = None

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
                if m := self._RE_GSLB_RULE_METRIC.match(stripped):
                    rule_id, metric_id = m.group(1), m.group(2)
                    rule = self.gslb_rules.setdefault(rule_id, AlteonGslbRule(rule_id=rule_id))
                    rule.raw_lines.append(raw_line)
                    metric = AlteonGslbMetric(metric_id=metric_id)
                    rule.metrics.append(metric)
                    current_kind = "gslb_metric"
                    current_gslb_rule = rule
                    current_gslb_metric = metric
                    continue

                if m := self._RE_GSLB_RULE.match(stripped):
                    rule_id = m.group(1)
                    rule = self.gslb_rules.setdefault(rule_id, AlteonGslbRule(rule_id=rule_id))
                    rule.raw_lines.append(raw_line)
                    current_kind = "gslb_rule"
                    current_gslb_rule = rule
                    current_gslb_metric = None
                    continue

                if m := self._RE_GSLB_NET.match(stripped):
                    net_id = m.group(1)
                    net = self.gslb_networks.setdefault(net_id, AlteonGslbNetwork(net_id=net_id))
                    net.raw_lines.append(raw_line)
                    current_kind = "gslb_net"
                    current_gslb_net = net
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
                elif cmd == "backup" and len(tokens) >= 2:
                    current_group.backup = tokens[1]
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
            elif current_kind == "gslb_rule" and current_gslb_rule is not None:
                if cmd == "ena":
                    current_gslb_rule.enabled = True
                elif cmd == "dis":
                    current_gslb_rule.enabled = False
                elif cmd == "ttl" and len(tokens) >= 2 and tokens[1].isdigit():
                    current_gslb_rule.ttl = int(tokens[1])
                elif cmd == "rr" and len(tokens) >= 2 and tokens[1].isdigit():
                    current_gslb_rule.rr = int(tokens[1])
                elif cmd == "dname":
                    m_dname = re.match(r'^dname\s+"([^"]+)"\s*$', stripped, flags=re.I) or re.match(
                        r"^dname\s+(\S+)\s*$", stripped, flags=re.I
                    )
                    if m_dname:
                        current_gslb_rule.dname = m_dname.group(1).strip()

            elif current_kind == "gslb_metric" and current_gslb_metric is not None:
                if cmd == "gmetric" and len(tokens) >= 2:
                    current_gslb_metric.gmetric = tokens[1]
                elif cmd == "addnet" and len(tokens) >= 2 and tokens[1] not in current_gslb_metric.networks:
                    current_gslb_metric.networks.append(tokens[1])

            elif current_kind == "gslb_net" and current_gslb_net is not None:
                if cmd == "ena":
                    current_gslb_net.enabled = True
                elif cmd == "dis":
                    current_gslb_net.enabled = False
                elif cmd == "sip" and len(tokens) >= 2:
                    current_gslb_net.sip = tokens[1]
                elif cmd == "addreal" and len(tokens) >= 2:
                    rname = tokens[1]
                    weight = tokens[2] if len(tokens) >= 3 else None
                    current_gslb_net.reals.append((rname, weight))

    def iter_active_gslb_bindings(self) -> Iterable[dict]:
        """Возвращает активные правила GSLB, отсортированные по приоритету (weight)."""
        for rule in self.gslb_rules.values():
            if not rule.enabled or not rule.dname:
                continue

            targets: list[dict] = []
            rip_list: list[str] = []
            net_ids: list[str] = []
            seen_reals: set[str] = set()

            for metric in rule.metrics:
                for net_id in metric.networks:
                    if net_id not in net_ids:
                        net_ids.append(net_id)
                    net = self.gslb_networks.get(net_id)
                    if not net or not net.enabled:
                        continue

                    for rname, weight in net.reals:
                        key = f"{net_id}:{rname}"
                        if key in seen_reals:
                            continue
                        seen_reals.add(key)

                        real = self.reals.get(rname)
                        rip = real.rip if real else None
                        enabled = real.enabled if real else True
                        weight_num = int(weight) if weight and weight.isdigit() else None

                        if rip and rip not in rip_list:
                            rip_list.append(rip)

                        targets.append({
                            "name": rname,
                            "rip": rip,
                            "weight": weight,
                            "weight_num": weight_num,
                            "network": net_id,
                            "gmetric": metric.gmetric,
                            "enabled": enabled,
                        })

            # for rule in list(self.gslb_rules.values())[:5]:
            #     print(
            #         "[GSLB DEBUG]",
            #         "id=", rule.rule_id,
            #         "ena=", rule.enabled,
            #         "dname=", repr(rule.dname),
            #         "rr=", rule.rr,
            #         "metrics=", [(m.metric_id, m.gmetric, m.networks) for m in rule.metrics],
            #         flush=True,
            #     )

            # Сортируем от самого приоритетного (меньшее значение weight) к менее приоритетному
            targets.sort(
                key=lambda item: (
                    item["weight_num"] is None,
                    item["weight_num"] if item["weight_num"] is not None else 10 ** 9,
                    item["name"],
                )
            )

            total_count = len(targets)
            active_count = sum(1 for t in targets if t["enabled"])
            dns_lookup_count = rule.rr * len(net_ids) if net_ids else rule.rr
            # print("net ids is",dns_lookup_count)
            yield {
                "kind": "GSLB",
                "device": self.device_name,
                "vendor": "Radware Alteon",
                "rule_id": rule.rule_id,
                "dname": rule.dname,
                "rr": rule.rr,
                "dns_lookup": dns_lookup_count,
                "active_reals_count": active_count,
                "total_reals_count": total_count,
                "networks": net_ids,
                "targets": targets,
                "rip_list": rip_list,
            }
        # with_dname = [r for r in self.gslb_rules.values() if r.dname]
        # print("[GSLB DEBUG] rules with non-empty dname:", len(with_dname), flush=True)
        # for r in with_dname[:5]:
        #     print("[GSLB DEBUG] dname rule:", r.rule_id, repr(r.dname), flush=True)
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

        backup_group: str | None = None
        backup_reals: list[dict] = []

        backup_target = grp.backup if grp else None
        if backup_target:
            resolved_real_name = backup_target if backup_target in self.reals else None
            if not resolved_real_name and backup_target.startswith("r"):
                candidate = backup_target[1:]
                if candidate in self.reals:
                    resolved_real_name = candidate

            if backup_target in self.groups:
                backup_group = backup_target
                bgrp = self.groups[backup_target]
                for rname in bgrp.reals:
                    real = self.reals.get(rname)
                    if real and real.rip:
                        backup_reals.append({
                            "name": real.name,
                            "rip": real.rip,
                            "pip": None if vip_pip else real.pip,
                            "enabled": real.enabled,
                        })
            elif resolved_real_name:
                real = self.reals[resolved_real_name]
                if real.rip:
                    backup_reals.append({
                        "name": real.name,
                        "rip": real.rip,
                        "pip": None if vip_pip else real.pip,
                        "enabled": real.enabled,
                    })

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
            "backup": grp.backup if grp else None,
            "backup_group": backup_group,
            "backup_reals": backup_reals,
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
            name: str | None = None,
    ) -> list[dict]:
        vip_q = vip.strip() if vip else None
        rip_q = rip.strip() if rip else None
        pip_q = pip.strip() if pip else None
        name_q = name.strip().lower() if name else None
        port_q = str(port).strip() if port is not None and str(port).strip() != "" else None

        results: list[dict] = []
        for rec in self.iter_active_bindings():
            if vip_q and rec["vip"] != vip_q:
                continue
            if port_q is not None and str(rec["vport"]) != port_q:
                continue

            backup_reals = rec.get("backup_reals") or []
            backup_rips = {b.get("rip") for b in backup_reals if b.get("rip")}
            backup_pips = {b.get("pip") for b in backup_reals if b.get("pip")}

            if rip_q and rip_q not in rec["rip_list"] and rip_q not in backup_rips:
                continue
            if pip_q and pip_q not in rec["pip_list"] and pip_q not in backup_pips:
                continue

            if name_q:
                haystack = [
                    str(rec.get("virt_name") or ""),
                    str(rec.get("group") or ""),
                    str(rec.get("backup") or ""),
                    str(rec.get("backup_group") or ""),
                ]
                for r in rec.get("reals") or []:
                    if r.get("name"):
                        haystack.append(str(r["name"]))
                for r in backup_reals:
                    if r.get("name"):
                        haystack.append(str(r["name"]))
                if not any(name_q in item.lower() for item in haystack):
                    continue

            results.append(rec)

        return results


#CITRIX

@dataclass
class CitrixServer:
    name: str
    rip: str | None = None
    enabled: bool = True


@dataclass
class CitrixService:
    name: str
    server_name: str | None = None
    rport: int | str | None = None
    enabled: bool = True


@dataclass
class CitrixLbVserver:
    full_name: str
    protocol: str = "tcp"
    vip: str | None = None
    vport: int | str | None = None
    enabled: bool = True
    backup_vserver: str | None = None
    services: list[str] = field(default_factory=list)
    persistence_type: str | None = None
    persistence_backup: str | None = None
    lb_method: str | None = None
    certkeys: list[str] = field(default_factory=list)
    additional: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class CitrixSnip:
    ip: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network

@dataclass
class CitrixGslbService:
    name: str
    server_name: str | None = None
    public_ip: str | None = None
    rport: int | str | None = None
    enabled: bool = True


@dataclass
class CitrixGslbVserver:
    name: str
    protocol: str = "tcp"
    domain_name: str | None = None
    mir_enabled: bool = False
    enabled: bool = True
    # (service_name, order)
    bindings: list[tuple[str, int | None]] = field(default_factory=list)

class Citrix_LB_Parser:
    """Парсер LB-конфигурации Citrix ADC / NetScaler."""

    def __init__(self, config_text: str = "", device_name: str = "") -> None:
        self.device_name = device_name
        self.vservers: list[CitrixLbVserver] = []
        self.services: dict[str, CitrixService] = {}
        self.servers: dict[str, CitrixServer] = {}
        self.snips: list[CitrixSnip] = []
        self.vservers_by_name: dict[str, CitrixLbVserver] = {}
        self.gslb_vservers: dict[str, CitrixGslbVserver] = {}
        self.gslb_services: dict[str, CitrixGslbService] = {}
        self.monitors: dict[str, str] = {}
        self.service_monitors: dict[str, list[str]] = {}
        self.gslb_service_monitors: dict[str, list[str]] = {}
        if config_text:
            self.parse(config_text)



    @classmethod
    def from_file(cls, file_path: str | Path, device_name: str = "") -> "Citrix_LB_Parser":
        path = Path(file_path)
        text = path.read_text(encoding="utf-8", errors="replace")
        dev = device_name or path.stem
        return cls(config_text=text, device_name=dev)

    @staticmethod
    def _get_flag_value(tokens: list[str], flag: str) -> str | None:
        flag_low = flag.lower()
        for i, tok in enumerate(tokens[:-1]):
            if tok.lower() == flag_low:
                return tokens[i + 1]
        return None

    @staticmethod
    def _iter_commands(config_text: str) -> Iterable[list[str]]:
        """Склеивает переносы строк с '-' в конце и безопасно разбивает токены."""
        buf = ""
        for raw_line in config_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.endswith("-"):
                buf += line[:-1].rstrip() + " "
                continue
            full_cmd = (buf + " " + line).strip() if buf else line
            buf = ""
            try:
                tokens = shlex.split(full_cmd, posix=True)
            except ValueError:
                tokens = full_cmd.split()
            if tokens:
                yield tokens

    @staticmethod
    def _format_monitor_spec(tokens: list[str]) -> str:
        # tokens: ['add', 'lb', 'monitor', '<name>', '<type>', ...]
        parts: list[str] = []
        i = 4
        while i < len(tokens):
            tok = tokens[i]
            if tok.lower() == "-devno":
                i += 2
                continue
            if " " in tok or '"' in tok:
                escaped = tok.replace('"', '\\"')
                parts.append(f'"{escaped}"')
            else:
                parts.append(tok)
            i += 1
        return " ".join(parts)

    @staticmethod
    def _extract_virt_name(full_name: str) -> str:
        """Из 'time.corp.lv:443  TASK-6541' извлекает 'time.corp.lv'."""
        head = re.split(r"\s{2,}|\s+TASK-", full_name.strip(), maxsplit=1)[0].strip()
        if ":" in head:
            host_part = head.split(":", 1)[0].strip()
            if host_part:
                return host_part
        return head or full_name.strip()

    @staticmethod
    def _extract_group_name(full_name: str) -> str:
        """Из 'time.corp.lv:443  TASK-6541' оставляет 'time.corp.lv:443'."""
        return re.split(r"\s{2,}|\s+TASK-", full_name.strip(), maxsplit=1)[0].strip()

    @staticmethod
    def _has_disabled_state(tokens: list[str]) -> bool:
        for i, tok in enumerate(tokens[:-1]):
            if tok == "-state" and tokens[i + 1].upper() == "DISABLED":
                return True
        return False

    def _find_snip_for_rip(self, rip: str | None) -> str | None:
        if not rip:
            return None
        try:
            ip_obj = ipaddress.ip_address(rip)
        except ValueError:
            return None

        for snip in self.snips:
            if ip_obj.version == snip.network.version and ip_obj in snip.network:
                return snip.ip
        return None

    def parse(self, config_text: str) -> None:
        self.vservers.clear()
        self.services.clear()
        self.servers.clear()
        self.snips.clear()
        self.monitors.clear()
        self.service_monitors.clear()
        self.vservers_by_name.clear()
        self.gslb_vservers.clear()
        self.gslb_services.clear()
        # 1447



        vserver_by_name: dict[str, CitrixLbVserver] = {}
        pending_certs: dict[str, list[str]] = {}
        for tokens in self._iter_commands(config_text):
            if len(tokens) < 3:
                continue

            # add ns ip <IP> <MASK> ...
            if tokens[:3] == ["add", "ns", "ip"] and len(tokens) >= 5:
                ip_str, mask_str = tokens[3], tokens[4]
                try:
                    net = ipaddress.ip_network(f"{ip_str}/{mask_str}", strict=False)
                    self.snips.append(CitrixSnip(ip=ip_str, network=net))
                except ValueError:
                    pass

            # add server "<name>" <IP> ...
            elif tokens[:2] == ["add", "server"] and len(tokens) >= 4:
                srv_name, rip = tokens[2], tokens[3]
                enabled = not self._has_disabled_state(tokens)
                self.servers[srv_name] = CitrixServer(
                    name=srv_name,
                    rip=rip,
                    enabled=enabled,
                )

            # add service <svc_name> "<srv_name>" <PROTO> <PORT> ...
            elif tokens[:2] == ["add", "service"] and len(tokens) >= 6:
                svc_name, srv_name, _proto, port_raw = tokens[2], tokens[3], tokens[4], tokens[5]
                rport: int | str = int(port_raw) if port_raw.isdigit() else port_raw
                enabled = not self._has_disabled_state(tokens)
                self.services[svc_name] = CitrixService(
                    name=svc_name,
                    server_name=srv_name,
                    rport=rport,
                    enabled=enabled,
                )

            # add lb vserver "<name>" <PROTO> <VIP> <VPORT> ...
                # add lb monitor <name> <type> ...
            # elif tokens[:3] == ["add", "lb", "monitor"] and len(tokens) >= 5:
            #     mon_name = tokens[3]
            #     spec = self._format_monitor_spec(tokens)
            #     if spec:
            #         self.monitors[mon_name] = spec
                    # bind lb monitor <mon_name> <svc_name>
            elif tokens[:3] == ["bind", "lb", "monitor"] and len(tokens) >= 5:
                    mon_name, svc_name = tokens[3], tokens[4]
                    if not svc_name.startswith("-"):
                        mons = self.service_monitors.setdefault(svc_name, [])
                        if mon_name not in mons:
                            mons.append(mon_name)

            # bind service <svc_name> -monitorName <mon_name> ...
            elif tokens[:2] == ["bind", "service"] and len(tokens) >= 5:
                svc_name = tokens[2]
                mon_name = self._get_flag_value(tokens, "-monitorName")
                if mon_name:
                    mons = self.service_monitors.setdefault(svc_name, [])
                    if mon_name not in mons:
                        mons.append(mon_name)

            elif tokens[:3] == ["bind", "gslb", "service"] and len(tokens) >= 6:
                        svc_name = tokens[3]
                        mon_name = self._get_flag_value(tokens, "-monitorName")
                        if mon_name:
                            mons = self.gslb_service_monitors.setdefault(svc_name, [])
                            if mon_name not in mons:
                                mons.append(mon_name)
                        # add / set lb monitor <name> <type> ...
            elif tokens[:3] in (["add", "lb", "monitor"], ["set", "lb", "monitor"]) and len(tokens) >= 5:
                        cmd_kind = tokens[0]
                        mon_name = tokens[3]
                        spec = self._format_monitor_spec(tokens)
                        if spec:
                            if cmd_kind == "set" and mon_name in self.monitors:
                                # Если монитор уже был добавлен через add, дописываем/обновляем параметры
                                self.monitors[mon_name] = f"{self.monitors[mon_name]} {spec}".strip()
                            else:
                                self.monitors[mon_name] = spec
            elif tokens[:3] == ["add", "lb", "vserver"] and len(tokens) >= 6:
                vs_name = tokens[3]
                proto = tokens[4].lower()
                vip = tokens[5]
                vport_raw = tokens[6] if len(tokens) >= 7 else ""
                vport: int | str | None = (
                    int(vport_raw) if vport_raw.isdigit() else (vport_raw or None)
                )
                enabled = not self._has_disabled_state(tokens)
                backup_vs = self._get_flag_value(tokens, "-backupVServer")
                # persistence_type = self._get_flag_value(tokens, "-persistenceType")
                persistence_type = self._get_flag_value(tokens, "-persistenceType")
                if persistence_type and persistence_type.strip().upper() == "NONE":
                    persistence_type = None
                vs = CitrixLbVserver(
                    full_name=vs_name,
                    protocol=proto,
                    vip=vip,
                    vport=vport,
                    enabled=enabled,
                    backup_vserver=backup_vs,
                    persistence_type=persistence_type,
                )
                if persistence_type:
                    vs.additional.append(("persistenceType", persistence_type))
                for cert in pending_certs.pop(vs_name, []):
                    if cert not in vs.certkeys:
                        vs.certkeys.append(cert)
                        vs.additional.append(("certkeyName", cert))

                self.vservers.append(vs)
                vserver_by_name[vs_name] = vs
                self.vservers_by_name[vs_name] = vs
            elif tokens[:3] == ["bind", "ssl", "vserver"] and len(tokens) >= 5:
                vs_name = tokens[3]
                cert_name = self._get_flag_value(tokens, "-certkeyName")
                if cert_name:
                    vs = vserver_by_name.get(vs_name)
                    if vs is not None:
                        if cert_name not in vs.certkeys:
                            vs.certkeys.append(cert_name)
                        entry = ("certkeyName", cert_name)
                        if entry not in vs.additional:
                            vs.additional.append(entry)
                    else:
                        pending_certs.setdefault(vs_name, []).append(cert_name)


            # bind lb vserver "<vs_name>" <svc_name>
            elif tokens[:3] == ["bind", "lb", "vserver"] and len(tokens) >= 5:
                vs_name, svc_name = tokens[3], tokens[4]
                if svc_name.startswith("-"):
                    continue
                vs = vserver_by_name.get(vs_name)
                if vs is not None and svc_name not in vs.services:
                    vs.services.append(svc_name)

                # add gslb vserver <name> <PROTO> ...
            elif tokens[:3] == ["add", "gslb", "vserver"] and len(tokens) >= 5:
                    vs_name = tokens[3]
                    proto = tokens[4].lower()
                    enabled = not self._has_disabled_state(tokens)
                    mir_val = self._get_flag_value(tokens, "-MIR")
                    mir_enabled = bool(mir_val and mir_val.upper() == "ENABLED")

                    self.gslb_vservers[vs_name] = CitrixGslbVserver(
                        name=vs_name,
                        protocol=proto,
                        mir_enabled=mir_enabled,
                        enabled=enabled,
                    )

                    # add gslb service <svc_name> <srv_name> <PROTO> <PORT> ...
            elif tokens[:3] == ["add", "gslb", "service"] and len(tokens) >= 7:
                    svc_name, srv_name, _proto, port_raw = tokens[3], tokens[4], tokens[5], tokens[6]
                    rport: int | str = int(port_raw) if port_raw.isdigit() else port_raw
                    public_ip = self._get_flag_value(tokens, "-publicIP")
                    enabled = not self._has_disabled_state(tokens)

                    self.gslb_services[svc_name] = CitrixGslbService(
                        name=svc_name,
                        server_name=srv_name,
                        public_ip=public_ip,
                        rport=rport,
                        enabled=enabled,
                    )

                    # bind gslb vserver <vs_name> -serviceName <svc_name> [-order N] ...
            elif tokens[:3] == ["bind", "gslb", "vserver"] and len(tokens) >= 5:
                vs_name = tokens[3]
                vs = self.gslb_vservers.get(vs_name)
                if vs is None:
                    continue

                domain_val = self._get_flag_value(tokens, "-domainName")
                if domain_val and not vs.domain_name:
                    vs.domain_name = domain_val.strip('"')

                svc_name = self._get_flag_value(tokens, "-serviceName")
                if svc_name:
                    order_raw = self._get_flag_value(tokens, "-order")
                    order_val = int(order_raw) if order_raw and order_raw.isdigit() else None
                    vs.bindings.append((svc_name, order_val))
                persistence_backup = self._get_flag_value(tokens, "-persistenceBackup")
                if persistence_backup and persistence_backup.strip().upper() == "NONE":
                    persistence_backup = None

                lb_method_raw = self._get_flag_value(tokens, "-lbMethod")
                lb_method = (
                    lb_method_raw.strip().replace("_", " ")
                    if lb_method_raw and lb_method_raw.strip()
                    else "LEAST CONNECTION"
                )
    def iter_active_bindings(self) -> Iterable[dict]:
        for vs in self.vservers:
            if not vs.enabled or not vs.vip:
                continue

            reals_data: list[dict] = []
            rports: list[str] = []
            active_count = 0
            matched_snip: str | None = None

            for svc_name in vs.services:
                svc = self.services.get(svc_name)
                if not svc:
                    continue

                if svc.rport is not None and str(svc.rport) != "":
                    rp_str = str(svc.rport)
                    if rp_str not in rports:
                        rports.append(rp_str)

                srv = self.servers.get(svc.server_name) if svc.server_name else None
                rip = srv.rip if srv else None
                is_enabled = (srv.enabled if srv else True) and svc.enabled

                snip = self._find_snip_for_rip(rip)
                if snip and not matched_snip:
                    matched_snip = snip

                if is_enabled:
                    active_count += 1

                reals_data.append({
                    "name": svc.server_name or svc_name,
                    "rip": rip,
                    "snip": snip,
                    "enabled": is_enabled,
                })

            total_count = len(reals_data)
            rport_value = rports[0] if len(rports) == 1 else (", ".join(rports) if rports else None)

            backup_vs_name = vs.backup_vserver
            backup_vs = (
                self.vservers_by_name.get(backup_vs_name)
                if backup_vs_name
                else None
            )
            backup_vip = backup_vs.vip if backup_vs else None
            backup_snip = (
                self._find_snip_for_rip(backup_vip) or matched_snip
                if backup_vip
                else None
            )
            backup_reals: list[dict] = []
            if backup_vs_name or backup_vip:
                backup_reals.append({
                    "name": backup_vs_name,
                    "rip": backup_vip,
                    "snip": backup_snip,
                    "enabled": backup_vs.enabled if backup_vs else True,
                })

            pip_list = [matched_snip] if matched_snip else []
            if backup_snip and backup_snip not in pip_list:
                pip_list.append(backup_snip)

            yield {
                "device": self.device_name,
                "vendor": "Citrix ADC",
                "virt_name": self._extract_virt_name(vs.full_name),
                "vip": vs.vip,
                "vip_pip": matched_snip,
                "vip_snip": matched_snip,
                "vport": vs.vport,
                "protocol": vs.protocol or "tcp",
                "rport": rport_value,
                "group": self._extract_group_name(vs.full_name),
                "active_reals_count": active_count,
                "total_reals_count": total_count,
                "reals": reals_data,
                "backup": backup_vs_name,
                "backup_vip": backup_vip,
                "backup_snip": backup_snip,
                "backup_reals": backup_reals,
                "rip_list": [r["rip"] for r in reals_data if r["rip"]],
                "pip_list": pip_list,
            }

    def iter_active_gslb_bindings(self) -> Iterable[dict]:
        # print("gslb")

        """Возвращает активные GSLB vserver Citrix ADC, отсортированные по -order."""
        for vs in self.gslb_vservers.values():
            if not vs.enabled:
                continue
            display_name = (
                f"{vs.name} ({vs.domain_name})"
                if vs.domain_name and vs.domain_name != vs.name
                else vs.name
            )

            targets: list[dict] = []
            rip_list: list[str] = []
            orders: list[int] = []

            for svc_name, order_val in vs.bindings:
                svc = self.gslb_services.get(svc_name)
                srv = self.servers.get(svc.server_name) if (svc and svc.server_name) else None

                rip = (srv.rip if srv and srv.rip else None) or (svc.public_ip if svc else None)
                enabled = (srv.enabled if srv else True) and (svc.enabled if svc else True)

                if order_val is not None:
                    orders.append(order_val)
                if rip and rip not in rip_list:
                    rip_list.append(rip)

                targets.append({
                    "name": (svc.server_name if svc and svc.server_name else svc_name),
                    "rip": rip,
                    "weight": str(order_val) if order_val is not None else None,
                    "weight_num": order_val,
                    "enabled": enabled,
                })

            targets.sort(
                key=lambda item: (
                    item["weight_num"] is None,
                    item["weight_num"] if item["weight_num"] is not None else 10 ** 9,
                    item["name"],
                )
            )

            total_count = len(targets)
            active_count = sum(1 for t in targets if t["enabled"])

            if vs.mir_enabled:
                dns_lookup = total_count
            elif orders:
                dns_lookup = max(orders)
            else:
                dns_lookup = total_count

            yield {
                "kind": "GSLB",
                "device": self.device_name,
                "vendor": "Citrix ADC",
                "dname": display_name,
                "raw_name": vs.name,
                "domain_name": vs.domain_name,
                "mir": vs.mir_enabled,
                "dns_lookup": dns_lookup,
                "active_reals_count": active_count,
                "total_reals_count": total_count,
                "targets": targets,
                "rip_list": rip_list,
            }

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

# DETAIL ALTEON





@dataclass
class AlteonHealthCheckDetail:
    name: str
    hc_type: str = ""
    dport: int | str | None = None
    interval: int = 5          # inter (default 5)
    retries_fail: int = 4      # retry (default 4)
    retries_restore: int = 2   # restr (default 2)
    timeout: int = 5           # timeout (default 5)
    path: str | None = None
    logexp: str | None = None
    extra_lines: list[str] = field(default_factory=list)


@dataclass
class AlteonGroupDetail:
    name: str
    metric: str | None = None
    health: str | None = None
    backup: str | None = None
    reals: list[str] = field(default_factory=list)


@dataclass
class AlteonServiceDetail:
    vport: int | str
    protocol: str = ""
    pip: str | None = None
    group: str | None = None
    rport: int | str | None = None
    ptmout: int | str | None = None
    redirect: str | None = None
    dbind: str | None = None
    srvrcert: str | None = None
    sslpol: str | None = None
    httpmod: str | None = None
    xforward: str | None = None
    pbind: str | None = None
    action: str | None = None
    applicid: str | None = None
    rcount: str | None = None
    additional: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class AlteonVirtDetail:
    name: str
    vip: str | None = None
    enabled: bool = True
    services: list[AlteonServiceDetail] = field(default_factory=list)


@dataclass
class AlteonRealDetail:
    name: str
    rip: str | None = None
    enabled: bool = True
    pip: str | None = None
    health: str | None = None

@dataclass
class AlteonGslbMetricDetail:
    metric_id: str
    gmetric: str | None = None
    networks: list[str] = field(default_factory=list)


@dataclass
class AlteonGslbNetworkDetail:
    net_id: str
    enabled: bool = True
    sip: str | None = None
    reals: list[tuple[str, str | None]] = field(default_factory=list)


@dataclass
class AlteonGslbRuleDetail:
    rule_id: str
    dname: str = ""
    ttl: int | None = None
    rr: int = 2
    enabled: bool = True
    metrics: list[AlteonGslbMetricDetail] = field(default_factory=list)


class Detail_lb_Alteon:
    """Извлекает детальную информацию по LB-балансировкам из конфига Radware Alteon."""

    """Извлекает детальную информацию по LB-балансировкам из конфига Radware Alteon."""

    _RE_VIRT = re.compile(r"^/c/slb/virt\s+(\S+)\s*$", re.I)
    # _RE_VIRT_SVC = re.compile(
    #     r"^/c/slb/virt\s+(\S+)/service\s+(\S+?)(?:/(\S+))?(?:\s+(.+))?$", re.I
    # )
    _RE_VIRT_SVC = re.compile(
        r"^/c/slb/virt\s+(\S+)/service\s+(\S+?)(?:/(\S+))?(?:\s+(.+))?$", re.I
    )
    _RE_VIRT_SVC_PIP = re.compile(
        r"^/c/slb/virt\s+(\S+)/service\s+(\S+?)(?:/(.+?))?/pip\s*$", re.I
    )
    _RE_REAL_PIP = re.compile(r"^/c/slb/real\s+(\S+)/adv/pip\s*$", re.I)
    _RE_GROUP = re.compile(r"^/c/slb/group\s+(\S+)\s*$", re.I)
    _RE_HC = re.compile(r"^/c/slb/advhc/health\s+(\S+)(?:\s+(\S+))?\s*$", re.I)
    _RE_HC_SUB = re.compile(r"^/c/slb/advhc/health\s+(\S+)(?:\s+(\S+))?/(\S+)\s*$", re.I)
    _RE_ANY_SECTION = re.compile(r"^/\S+")
    _RE_REAL = re.compile(r"^/c/slb/real\s+(\S+)\s*$", re.I)
    _RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    _RE_GSLB_RULE_METRIC = re.compile(r"^/c/slb/gslb/rule\s+(\S+)/metric\s+(\S+)\s*$", re.I)
    _RE_GSLB_RULE = re.compile(r"^/c/slb/gslb/rule\s+(\S+)\s*$", re.I)
    _RE_GSLB_NET = re.compile(r"^/c/slb/gslb/network\s+(\S+)\s*$", re.I)

    def __init__(self, config_text: str = "") -> None:
        self.virts: dict[str, AlteonVirtDetail] = {}
        self.groups: dict[str, AlteonGroupDetail] = {}
        self.healthchecks: dict[str, AlteonHealthCheckDetail] = {}
        self.reals: dict[str, AlteonRealDetail] = {}
        self.gslb_rules: dict[str, AlteonGslbRuleDetail] = {}
        self.gslb_networks: dict[str, AlteonGslbNetworkDetail] = {}

        if config_text:
            self.parse(config_text)

    @staticmethod
    def _split_tokens(line: str) -> list[str]:
        try:
            return shlex.split(line, posix=True)
        except ValueError:
            return line.split()

    @staticmethod
    def _to_int_or_str(val: str) -> int | str:
        return int(val) if val.isdigit() else val

    @staticmethod
    def _normalize_port(val: int | str | None) -> str:
        if val is None:
            return ""
        return str(val).strip().lower().rsplit("/", 1)[-1]

    @staticmethod
    def _format_first_word_colon(raw: str) -> str:
        text = raw.strip()
        if not text:
            return ""
        parts = text.split(None, 1)
        if len(parts) == 1:
            return parts[0]
        return f"{parts[0]}: {parts[1]}"

    @classmethod
    def _add_additional(cls, svc: AlteonServiceDetail, key: str, value: str) -> None:
        clean_key = key.strip().lower()
        clean_val = value.strip()
        if not clean_key or not clean_val:
            return
        entry = (clean_key, clean_val)
        if entry not in svc.additional:
            svc.additional.append(entry)

    def _build_hc_dict(self, hc_name: str | None) -> dict | None:
        if not hc_name:
            return None
        hc = self.healthchecks.get(hc_name)
        interval = hc.interval if hc else 5
        retries_fail = hc.retries_fail if hc else 4
        retries_restore = hc.retries_restore if hc else 2
        timeout = hc.timeout if hc else 5
        return {
            "name": hc_name,
            "type": hc.hc_type if hc else "",
            "dport": hc.dport if hc else None,
            "interval": interval,
            "retries_fail": retries_fail,
            "retries_restore": retries_restore,
            "timeout": timeout,
            "path": hc.path if hc else None,
            "logexp": hc.logexp if hc else None,
            "extra_lines": list(hc.extra_lines) if hc else [],
            "timing_summary": f"{interval}/{retries_fail}/{retries_restore}/{timeout}",
        }

    @staticmethod
    def _format_hc_metrics(hc: dict | None) -> str | None:
        if not hc:
            return None
        hc_logexp = hc.get("logexp")
        if hc_logexp:
            return f"logexp {hc_logexp}"
        hc_type = (hc.get("type") or "").strip()
        hc_dport = hc.get("dport")
        timing = hc.get("timing_summary") or "5/4/2/5"
        type_port = (
            f"{hc_type}/{hc_dport}"
            if (hc_type and hc_dport is not None)
            else (hc_type or "-")
        )
        line = f"{type_port} ({timing})"
        hc_path = hc.get("path")
        if hc_path:
            line += f", path {hc_path}"
        return line

    def _resolve_backup_detail(
            self,
            backup_target: str | None,
            rport: int | str | None,
            pips_map: dict[str, str],
    ) -> dict | None:
        if not backup_target:
            return None

        # 1. Резервная группа
        if backup_target in self.groups:
            bgrp = self.groups[backup_target]
            members: list[str] = []
            for bname in bgrp.reals:
                breal = self.reals.get(bname)
                bip = (breal.rip if breal and breal.rip else None) or bname
                b_str = f"{bip}:{rport}" if rport is not None else bip
                b_pip = (
                        pips_map.get(bname)
                        or pips_map.get(bip)
                        or (breal.pip if breal else None)
                )
                if b_pip:
                    b_str += f" (pip: {b_pip})"
                if breal and not breal.enabled:
                    b_str += " | OFF"
                members.append(b_str)

            target_label = (
                f"{backup_target} ({', '.join(members)})" if members else backup_target
            )
            return {
                "kind": "group",
                "name": backup_target,
                "label": target_label,
                "healthcheck": self._build_hc_dict(bgrp.health),
            }

        # 2. Отдельный real-сервер (с fallback на имя без ведущего 'r')
        resolved_real_name = backup_target if backup_target in self.reals else None
        if not resolved_real_name and backup_target.lower().startswith("r"):
            candidate = backup_target[1:]
            if candidate in self.reals:
                resolved_real_name = candidate

        if resolved_real_name:
            breal = self.reals[resolved_real_name]
            bip = (breal.rip if breal.rip else None) or resolved_real_name
            b_str = f"{bip}:{rport}" if rport is not None else bip
            b_pip = (
                    pips_map.get(resolved_real_name)
                    or pips_map.get(backup_target)
                    or pips_map.get(bip)
                    or breal.pip
            )
            if b_pip:
                b_str += f" (pip: {b_pip})"
            if not breal.enabled:
                b_str += " | OFF"
            return {
                "kind": "real",
                "name": resolved_real_name,
                "label": b_str,
                "healthcheck": self._build_hc_dict(breal.health),
            }

        return {
            "kind": "unknown",
            "name": backup_target,
            "label": backup_target,
            "healthcheck": None,
        }

    def _get_or_create_service(
        self, virt: AlteonVirtDetail, vport_raw: str, proto: str
    ) -> AlteonServiceDetail:
        vport_val = self._to_int_or_str(vport_raw)
        base_proto = proto.split("/", 1)[0].lower()
        for svc in virt.services:
            if str(svc.vport) == str(vport_val) and (
                not base_proto or not svc.protocol or svc.protocol.lower() == base_proto
            ):
                if base_proto and not svc.protocol:
                    svc.protocol = base_proto
                return svc
        svc = AlteonServiceDetail(vport=vport_val, protocol=base_proto)
        virt.services.append(svc)
        return svc

    def _format_gslb_hc(self, hc_name: str | None) -> str | None:
        hc_dict = self._build_hc_dict(hc_name)
        if not hc_dict:
            return None

        parts: list[str] = []
        base = self._format_hc_metrics(hc_dict)
        if base and base != "- (5/4/2/5)":
            parts.append(base)

        hc_obj = self.healthchecks.get(hc_name) if hc_name else None
        if hc_obj and hc_obj.extra_lines:
            parts.append("; ".join(hc_obj.extra_lines))

        if not parts:
            return hc_name
        return " | ".join(parts) if len(parts) > 1 else parts[0]

    def _find_gslb_rule_by_domain(self, domain: str) -> AlteonGslbRuleDetail | None:
        target = domain.strip().lower()
        for rule in self.gslb_rules.values():
            if (rule.dname or "").strip().lower() == target:
                return rule
        return None

    def format_gslb_lines(self, domain: str) -> str:
        rule = self._find_gslb_rule_by_domain(domain)
        if not rule:
            return f"Domain: {domain}\nСтатус: не найден в конфиге"

        net_ids: list[str] = []
        sips: list[str] = []
        targets: list[tuple[str, str | None, bool, str | None]] = []
        seen: set[tuple[str, str]] = set()

        for metric in rule.metrics:
            for net_id in metric.networks:
                if net_id not in net_ids:
                    net_ids.append(net_id)
                net = self.gslb_networks.get(net_id)
                if not net or not net.enabled:
                    continue
                if net.sip and net.sip not in sips:
                    sips.append(net.sip)

                for rname, weight in net.reals:
                    key = (net_id, rname)
                    if key in seen:
                        continue
                    seen.add(key)
                    real = self.reals.get(rname)
                    rip = real.rip if real and real.rip else rname
                    enabled = real.enabled if real else True
                    hc_name = real.health if real else None
                    targets.append((rip, weight, enabled, hc_name))

        total_cnt = len(targets)
        active_cnt = sum(1 for _rip, _w, enabled, _hc in targets if enabled)
        dns_lookup = rule.rr * len(net_ids) if net_ids else rule.rr

        lines = [
            f"Domain: {rule.dname}",
            f"DNS lookup: ({dns_lookup}/{total_cnt})",
            f"Active Servers: ({active_cnt}/{total_cnt})",
        ]
        if rule.ttl is not None:
            lines.append(f"TTL: {rule.ttl}")
        if sips:
            lines.append(f"SIP: {', '.join(sips)}")

        for idx, (rip, weight, enabled, hc_name) in enumerate(targets, start=1):
            rip_line = f"RIP {idx}: {rip}"
            if weight:
                rip_line += f" ({weight})"
            if not enabled:
                rip_line += " | OFF"
            lines.append(rip_line)

            hc_text = self._format_gslb_hc(hc_name)
            if hc_text:
                lines.append(f"RIP HC {idx}: {hc_text}")

        return "\n".join(lines)

    def parse(self, config_text: str) -> None:
        self.virts.clear()
        self.groups.clear()
        self.healthchecks.clear()
        self.reals.clear()
        # self.vservers_by_name.clear()

        self.gslb_rules.clear()
        self.gslb_networks.clear()



        current_gslb_rule: AlteonGslbRuleDetail | None = None
        current_gslb_metric: AlteonGslbMetricDetail | None = None
        current_gslb_net: AlteonGslbNetworkDetail | None = None

        current_kind: str | None = None
        current_virt: AlteonVirtDetail | None = None
        current_svc: AlteonServiceDetail | None = None
        current_group: AlteonGroupDetail | None = None
        current_hc: AlteonHealthCheckDetail | None = None
        current_real: AlteonRealDetail | None = None



        for raw_line in config_text.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue

            if self._RE_ANY_SECTION.match(stripped):
                current_kind = None
                current_svc = None
                current_hc = None
                current_real = None
                current_gslb_rule = None
                current_gslb_metric = None
                current_gslb_net = None

                if m := self._RE_HC_SUB.match(stripped):
                    hc_name, hc_type, _sub = m.group(1), m.group(2) or "", m.group(3)
                    hc = self.healthchecks.setdefault(
                        hc_name, AlteonHealthCheckDetail(name=hc_name, hc_type=hc_type)
                    )
                    if hc_type and not hc.hc_type:
                        hc.hc_type = hc_type
                    current_kind = "hc_sub"
                    current_hc = hc
                    continue

                if m := self._RE_REAL_PIP.match(stripped):
                    rname = m.group(1)
                    real_obj = self.reals.setdefault(rname, AlteonRealDetail(name=rname))
                    current_kind = "real_pip"
                    current_real = real_obj
                    continue

                if m := self._RE_VIRT_SVC_PIP.match(stripped):
                    vname, vport_raw = m.group(1), m.group(2)
                    proto_part = (m.group(3) or "").strip().lower()
                    virt = self.virts.setdefault(vname, AlteonVirtDetail(name=vname))
                    svc = self._get_or_create_service(virt, vport_raw, proto_part)
                    current_kind = "virt_svc_pip"
                    current_virt = virt
                    current_svc = svc
                    continue

                if m := self._RE_REAL.match(stripped):
                    rname = m.group(1)
                    real_obj = self.reals.setdefault(rname, AlteonRealDetail(name=rname))
                    current_kind = "real"
                    current_real = real_obj
                    continue

                if m := self._RE_HC.match(stripped):
                    hc_name, hc_type = m.group(1), m.group(2) or ""
                    hc = self.healthchecks.setdefault(
                        hc_name, AlteonHealthCheckDetail(name=hc_name, hc_type=hc_type)
                    )
                    if hc_type and not hc.hc_type:
                        hc.hc_type = hc_type
                    current_kind = "hc"
                    current_hc = hc
                    continue

                import re

                if m := self._RE_VIRT_SVC.match(stripped):
                    vname, vport_raw = m.group(1), m.group(2)
                    sub_path = (m.group(3) or "").strip().lower()
                    tail = (m.group(4) or "").strip()

                    proto_part = sub_path
                    inline_sub = ""
                    pbind_val = ""

                    if "/" in sub_path:
                        proto_part, inline_sub = sub_path.split("/", 1)
                        if inline_sub == "pbind":
                            pbind_val = tail

                    if not pbind_val and tail:
                        m_inline = re.match(
                            r"^(?:([a-z0-9_-]+)/)?pbind(?:\s+(.+))?$",
                            tail,
                            re.I,
                        )
                        if m_inline:
                            if m_inline.group(1) and not proto_part:
                                proto_part = m_inline.group(1).lower()
                            inline_sub = "pbind"
                            pbind_val = (m_inline.group(2) or "").strip()
                            tail = ""

                    virt = self.virts.setdefault(vname, AlteonVirtDetail(name=vname))
                    svc = self._get_or_create_service(virt, vport_raw, proto_part)

                    if inline_sub == "pbind" and pbind_val:
                        svc.pbind = pbind_val
                        self._add_additional(svc, "pbind", pbind_val)

                    current_kind = "virt_svc"
                    current_virt = virt
                    current_svc = svc
                    continue

                if m := self._RE_VIRT.match(stripped):
                    vname = m.group(1)
                    virt = self.virts.setdefault(vname, AlteonVirtDetail(name=vname))
                    current_kind = "virt"
                    current_virt = virt
                    continue

                if m := self._RE_GROUP.match(stripped):
                    gname = m.group(1)
                    grp = self.groups.setdefault(gname, AlteonGroupDetail(name=gname))
                    current_kind = "group"
                    current_group = grp
                    continue

                if m := self._RE_REAL.match(stripped):
                    rname = m.group(1)
                    real_obj = self.reals.setdefault(rname, AlteonRealDetail(name=rname))
                    current_kind = "real"
                    current_real = real_obj
                    continue

                if m := self._RE_GSLB_RULE_METRIC.match(stripped):
                    rule_id, metric_id = m.group(1), m.group(2)
                    rule = self.gslb_rules.setdefault(
                        rule_id, AlteonGslbRuleDetail(rule_id=rule_id)
                    )
                    metric = AlteonGslbMetricDetail(metric_id=metric_id)
                    rule.metrics.append(metric)
                    current_kind = "gslb_metric"
                    current_gslb_rule = rule
                    current_gslb_metric = metric
                    continue

                if m := self._RE_GSLB_RULE.match(stripped):
                    rule_id = m.group(1)
                    rule = self.gslb_rules.setdefault(
                        rule_id, AlteonGslbRuleDetail(rule_id=rule_id)
                    )
                    current_kind = "gslb_rule"
                    current_gslb_rule = rule
                    current_gslb_metric = None
                    continue

                if m := self._RE_GSLB_NET.match(stripped):
                    net_id = m.group(1)
                    net = self.gslb_networks.setdefault(
                        net_id, AlteonGslbNetworkDetail(net_id=net_id)
                    )
                    current_kind = "gslb_net"
                    current_gslb_net = net
                    continue

                continue

            tokens = self._split_tokens(stripped)
            if not tokens:
                continue
            cmd = tokens[0].lower()
            rest = stripped[len(tokens[0]):].strip()

            if current_kind == "virt" and current_virt is not None:
                if cmd == "ena":
                    current_virt.enabled = True
                elif cmd == "dis":
                    current_virt.enabled = False
                elif cmd == "vip" and len(tokens) >= 2:
                    current_virt.vip = tokens[1]

            elif current_kind == "virt_svc" and current_svc is not None:

                if cmd == "group" and len(tokens) >= 2:
                    current_svc.group = tokens[1]

                elif cmd == "rport" and len(tokens) >= 2:
                    current_svc.rport = self._to_int_or_str(tokens[1])
                elif cmd == "ptmout" and len(tokens) >= 2:
                    current_svc.ptmout = self._to_int_or_str(tokens[1])
                    self._add_additional(current_svc, "ptmout", rest)
                elif cmd == "redirect" and rest:
                    current_svc.redirect = rest
                    self._add_additional(current_svc, "redirect", rest)
                elif cmd == "dbind" and rest:
                    current_svc.dbind = rest
                    self._add_additional(current_svc, "dbind", rest)
                elif cmd == "srvrcert" and rest:
                    clean_cert = re.sub(r"^cert\s+", "", rest, flags=re.I).strip()
                    current_svc.srvrcert = clean_cert
                    self._add_additional(current_svc, "srvrcert", clean_cert)
                elif cmd == "sslpol" and rest:
                    current_svc.sslpol = rest
                    self._add_additional(current_svc, "sslpol", rest)
                elif cmd == "httpmod" and rest:
                    current_svc.httpmod = rest
                    self._add_additional(current_svc, "httpmod", rest)
                elif cmd == "xforward" and rest:
                    current_svc.xforward = rest
                    self._add_additional(current_svc, "xforward", rest)
                elif cmd == "pbind" and rest:
                    clean_pbind = rest.split("//", 1)[0].strip()
                    if clean_pbind:
                        current_svc.pbind = clean_pbind
                        self._add_additional(current_svc, "pbind", clean_pbind)
                elif cmd == "action" and rest:
                    current_svc.action = rest
                    if rest.lower() != "slb":
                        self._add_additional(current_svc, "action", rest)
                elif cmd == "applicid" and rest:
                    current_svc.applicid = rest
                    self._add_additional(current_svc, "applicid", rest)
                elif cmd == "rcount" and rest:
                    current_svc.rcount = rest
                    self._add_additional(current_svc, "rcount", rest)
                elif cmd == "addr":
                    m_ip = self._RE_IPV4.search(stripped)
                    if m_ip and not current_svc.pip:
                        current_svc.pip = m_ip.group(0)
                elif cmd == "mode":
                    pass
                elif rest:
                    self._add_additional(current_svc, cmd, rest)

            elif current_kind == "group" and current_group is not None:
                if cmd == "metric" and len(tokens) >= 2:
                    current_group.metric = tokens[1]
                elif cmd == "health" and len(tokens) >= 2:
                    current_group.health = tokens[1]
                elif cmd == "backup" and len(tokens) >= 2:
                    current_group.backup = tokens[1]
                elif cmd == "add" and len(tokens) >= 2 and tokens[1] not in current_group.reals:
                    current_group.reals.append(tokens[1])

            elif current_kind == "real" and current_real is not None:
                if cmd == "ena":
                    current_real.enabled = True
                elif cmd == "dis":
                    current_real.enabled = False
                elif cmd == "rip" and len(tokens) >= 2:
                    current_real.rip = tokens[1]
                elif cmd == "health" and len(tokens) >= 2:
                    current_real.health = tokens[1]

            elif current_kind == "real_pip" and current_real is not None:
                if cmd == "addr":
                    m_ip = self._RE_IPV4.search(stripped)
                    if m_ip:
                        current_real.pip = m_ip.group(0)

            elif current_kind == "virt_svc_pip" and current_svc is not None:
                if cmd == "addr":
                    m_ip = self._RE_IPV4.search(stripped)
                    if m_ip:
                        current_svc.pip = m_ip.group(0)

            # elif cmd in ("mode", "addr"):
            #     pass
            # elif rest:
            #     self._add_additional(current_svc, cmd, rest)

            elif current_kind in ("hc", "hc_sub") and current_hc is not None:
                if cmd == "dport" and len(tokens) >= 2:
                    current_hc.dport = self._to_int_or_str(tokens[1])
                elif cmd == "inter" and len(tokens) >= 2 and tokens[1].isdigit():
                    current_hc.interval = int(tokens[1])
                elif cmd == "retry" and len(tokens) >= 2 and tokens[1].isdigit():
                    current_hc.retries_fail = int(tokens[1])
                elif cmd == "restr" and len(tokens) >= 2 and tokens[1].isdigit():
                    current_hc.retries_restore = int(tokens[1])
                elif cmd == "timeout" and len(tokens) >= 2 and tokens[1].isdigit():
                    current_hc.timeout = int(tokens[1])
                elif cmd == "path" and rest:
                    current_hc.path = rest
                elif cmd == "logexp" and rest:
                    current_hc.logexp = rest
                elif rest:
                    current_hc.extra_lines.append(self._format_first_word_colon(stripped))

            elif current_kind == "gslb_rule" and current_gslb_rule is not None:
                if cmd == "ena":
                    current_gslb_rule.enabled = True
                elif cmd == "dis":
                    current_gslb_rule.enabled = False
                elif cmd == "ttl" and len(tokens) >= 2 and tokens[1].isdigit():
                    current_gslb_rule.ttl = int(tokens[1])
                elif cmd == "rr" and len(tokens) >= 2 and tokens[1].isdigit():
                    current_gslb_rule.rr = int(tokens[1])
                elif cmd == "dname":
                    m_dname = re.match(r'^dname\s+"([^"]+)"\s*$', stripped, flags=re.I) or re.match(
                        r"^dname\s+(\S+)\s*$", stripped, flags=re.I
                    )
                    if m_dname:
                        current_gslb_rule.dname = m_dname.group(1).strip()

            elif current_kind == "gslb_metric" and current_gslb_metric is not None:
                if cmd == "gmetric" and len(tokens) >= 2:
                    current_gslb_metric.gmetric = tokens[1]
                elif cmd == "addnet" and len(tokens) >= 2 and tokens[1] not in current_gslb_metric.networks:
                    current_gslb_metric.networks.append(tokens[1])

            elif current_kind == "gslb_net" and current_gslb_net is not None:
                if cmd == "ena":
                    current_gslb_net.enabled = True
                elif cmd == "dis":
                    current_gslb_net.enabled = False
                elif cmd == "sip" and len(tokens) >= 2:
                    current_gslb_net.sip = tokens[1]
                elif cmd == "addreal" and len(tokens) >= 2:
                    rname = tokens[1]
                    weight = tokens[2] if len(tokens) >= 3 else None
                    current_gslb_net.reals.append((rname, weight))


    def _find_virt(self, virt_name: str) -> tuple[str | None, AlteonVirtDetail | None]:
        if virt_name in self.virts:
            return virt_name, self.virts[virt_name]
        target = virt_name.strip().lower()
        for key, virt_obj in self.virts.items():
            if key.strip().lower() == target:
                return key, virt_obj
        return None, None

    def get_virt_detail(
        self, virt_name: str, vport: int | str | None = None
    ) -> dict | None:
        matched_name, virt = self._find_virt(virt_name)
        if not virt or not matched_name:
            return None



        target_port = self._normalize_port(vport)
        services_out: list[dict] = []
        for svc in virt.services:
            if target_port and self._normalize_port(svc.vport) != target_port:
                continue

            grp = self.groups.get(svc.group) if svc.group else None
            hc = self.healthchecks.get(grp.health) if (grp and grp.health) else None

            hc_dict = None
            if grp and grp.health:
                interval = hc.interval if hc else 5
                retries_fail = hc.retries_fail if hc else 4
                retries_restore = hc.retries_restore if hc else 2
                timeout = hc.timeout if hc else 5
                hc_dict = {
                    "name": grp.health,
                    "type": hc.hc_type if hc else "",
                    "dport": hc.dport if hc else None,
                    "interval": interval,
                    "retries_fail": retries_fail,
                    "retries_restore": retries_restore,
                    "timeout": timeout,
                    "path": hc.path if hc else None,
                    "logexp": hc.logexp if hc else None,
                    "extra_lines": list(hc.extra_lines) if hc else [],
                    "timing_summary": f"{interval}/{retries_fail}/{retries_restore}/{timeout}",
                }

            services_out.append({
                "vport": svc.vport,
                "protocol": svc.protocol,
                "pip": svc.pip,
                "rport": svc.rport,
                "group": svc.group,
                "metric": grp.metric if grp else None,
                "backup": grp.backup if grp else None,
                "reals": grp.reals if grp else [],
                "ptmout": svc.ptmout,
                "redirect": svc.redirect,
                "dbind": svc.dbind,
                "srvrcert": svc.srvrcert,
                "sslpol": svc.sslpol,
                "httpmod": svc.httpmod,
                "xforward": svc.xforward,
                "pbind": svc.pbind,
                "action": svc.action,
                "applicid": svc.applicid,
                "rcount": svc.rcount,
                "additional": list(svc.additional),
                "healthcheck": hc_dict,
            })
        # d = Detail_lb_Alteon.get_virt_detail("argus_vs", vport=443)
        # print(d["services"][0]["pbind"])
        # print(d["services"][0]["additional"])
        return {
            "vendor": "Radware Alteon",
            "virt_name": virt.name,
            "vip": virt.vip,
            "enabled": virt.enabled,
            "services": services_out,
        }

    def format_lines(
        self,
        virt_name: str,
        vport: int | str | None = None,
        real_pips: dict[str, str] | None = None,
    ) -> str:
        matched_name, virt_obj = self._find_virt(virt_name)
        if not virt_obj or not matched_name:
            return f"Name: {virt_name}\nСтатус: не найден в конфиге"

        detail = self.get_virt_detail(matched_name, vport=vport)
        if not detail:
            return f"Name: {matched_name}"

        pips_map = real_pips or {}
        svc = detail["services"][0] if detail["services"] else {}
        svc_vport = svc.get("vport") if svc.get("vport") is not None else vport
        vip_str = (
            f"{detail['vip']}:{svc_vport}"
            if detail.get("vip") and svc_vport is not None
            else (detail.get("vip") or "-")
        )

        svc_pip = svc.get("pip")
        vip_str = (
            f"{detail['vip']}:{svc_vport}"
            if detail.get("vip") and svc_vport is not None
            else (detail.get("vip") or "-")
        )
        if svc_pip and detail.get("vip"):
            vip_str = f"{vip_str} (PIP: {svc_pip})"

        grp_name = svc.get("group") or "-"
        metric = svc.get("metric") or "leastcon"
        hc = svc.get("healthcheck") or {}
        hc_name = hc.get("name") or "-"
        status_suffix = "" if detail.get("enabled", True) else " | DISABLED"

        lines = [
            f"Name: {detail['virt_name']}{status_suffix}",
            f"VIP: {vip_str}",
            f"Group: {grp_name}",
            f"Healthcheck Group: {hc_name} ({metric})",
        ]

        if hc:
            hc_type = (hc.get("type") or "").strip()
            hc_dport = hc.get("dport")
            timing = hc.get("timing_summary") or "5/4/2/5"
            hc_path = hc.get("path")
            hc_logexp = hc.get("logexp")

            if hc_logexp:
                lines.append(f"Healthcheck Metrics: logexp {hc_logexp}")
            else:
                type_port = f"{hc_type}/{hc_dport}" if (hc_type and hc_dport is not None) else (hc_type or "-")
                hc_line = f"Healthcheck Metrics: {type_port} ({timing})"
                if hc_path:
                    hc_line += f", path {hc_path}"
                lines.append(hc_line)

        rport = svc.get("rport")
        for idx, rname in enumerate(svc.get("reals") or [], start=1):
            real_obj = self.reals.get(rname)
            ip_val = (real_obj.rip if real_obj and real_obj.rip else None) or rname
            rip_str = f"{ip_val}:{rport}" if rport is not None else ip_val
            pip_val = (
                    pips_map.get(rname)
                    or pips_map.get(ip_val)
                    or (real_obj.pip if real_obj else None)
            )
            if pip_val:
                rip_str += f" (pip: {pip_val})"
            if real_obj and not real_obj.enabled:
                rip_str += " | OFF"
            lines.append(f"RIP {idx}: {rip_str}")

        backup_detail = self._resolve_backup_detail(
            svc.get("backup"),
            rport=svc.get("rport"),
            pips_map=pips_map,
        )
        if backup_detail:
            lines.append(f"Backup Server/Groups: {backup_detail['label']}")
            backup_hc_info = self._format_hc_metrics(backup_detail.get("healthcheck"))
            if backup_hc_info:
                lines.append(f"Backup Healthcheck Metrics: {backup_hc_info}")


        additional = svc.get("additional") or []
        if additional:
            for key, val in additional:
                # print(key)
                if key == "pbind":
                    # print(key, val)
                    lines.append(f"{key}: {val}")


        return "\n".join(lines)

    def get_details(
            self,
            line_num: int = 1,
            virt_name: str | None = None,
            vport: int | str | None = None,
            real_pips: dict[str, str] | None = None,
    ) -> str:
        if virt_name:
            matched_name, virt_obj = self._find_virt(virt_name)
            if virt_obj and matched_name:
                return self.format_lines(matched_name, vport=vport, real_pips=real_pips)

            if self._find_gslb_rule_by_domain(virt_name) is not None:
                return self.format_gslb_lines(virt_name)

            return f"Виртуальный сервер '{virt_name}' не найден в конфиге."


# citrix Detail




@dataclass
class CitrixVserverDetail:
    virt_name: str
    full_name: str
    group: str
    vip: str | None
    vport: int | str | None
    protocol: str
    enabled: bool
    rport: int | str | None
    snip: str | None
    reals: list[dict]
    backup: str | None
    backup_vip: str | None
    backup_vport: int | str | None
    persistence_type: str | None
    certkeys: list[str]
    additional: list[tuple[str, str]]
    persistence_type: str | None
    persistence_backup: str | None
    lb_method: str


class Detail_lb_Citrix:
    """Формирует детальные карточки LB/GSLB vserver для Citrix ADC / NetScaler."""

    def __init__(
        self,
        config_text: str = "",
        device_name: str = "",
        parser: Citrix_LB_Parser | None = None,
    ) -> None:
        self.device_name = device_name

        if parser is not None:
            self.parser = parser
            if device_name and not self.parser.device_name:
                self.parser.device_name = device_name
        else:
            self.parser = Citrix_LB_Parser(config_text=config_text, device_name=device_name)


    def parse(self, config_text: str) -> None:
        self.parser.parse(config_text)

    @staticmethod
    def _extract_hc_dest_port(hc_text: str | None) -> str | None:
        if not hc_text:
            return None
        match = re.search(r"-destPort\s+(\d+)", str(hc_text), flags=re.IGNORECASE)
        return match.group(1) if match else None

    @staticmethod
    def _clean_monitor_spec(mon_name: str, raw_spec: str) -> str:
        spec = str(raw_spec or "").strip()
        if not spec:
            return ""

        name_re = re.escape(str(mon_name or "").strip())
        if name_re:
            spec = re.sub(
                rf'^\s*add\s+lb\s+monitor\s+"?{name_re}"?\s+',
                "",
                spec,
                flags=re.IGNORECASE,
            )
            spec = re.sub(
                rf'^\s*set\s+lb\s+monitor\s+\S+\s+"?{name_re}"?\s+',
                "",
                spec,
                flags=re.IGNORECASE,
            )

        spec = re.sub(r"\s+-devno\s+\d+\s*$", "", spec, flags=re.IGNORECASE).strip()
        if len(spec) >= 2 and spec[0] == '"' and spec[-1] == '"':
            spec = spec[1:-1].strip()
        return spec


    def _resolve_gslb_monitors(self, svc_name: str, svc=None) -> list[str]:
        p = self.parser
        monitors_map = getattr(p, "monitors", {}) or {}
        monitors_ci = {str(k).lower(): k for k in monitors_map}

        candidates_svc = [str(svc_name or "").strip()]
        srv_name = self._extract_field(svc, "server_name", "server", "servername")
        if srv_name:
            candidates_svc.append(str(srv_name).strip())
        svc_low_set = {s.lower() for s in candidates_svc if s}

        raw_names: list[str] = []
        for attr in ("gslb_service_monitors", "service_monitors", "gslb_monitors"):
            m_map = getattr(p, attr, None)
            if not isinstance(m_map, dict):
                continue
            for k, v in m_map.items():
                if str(k).strip().lower() in svc_low_set and v:
                    if isinstance(v, (list, tuple, set)):
                        raw_names.extend(str(x) for x in v if x)
                    else:
                        raw_names.append(str(v))
            if raw_names:
                break

        if not raw_names and svc is not None:
            for attr in ("monitor_name", "monitorName", "monitors"):
                val = self._extract_field(svc, attr)
                if val:
                    if isinstance(val, (list, tuple, set)):
                        raw_names.extend(str(x) for x in val if x)
                    else:
                        raw_names.append(str(val))
                    break

        resolved: list[str] = []
        for m in raw_names:
            key = m if m in monitors_map else monitors_ci.get(str(m).lower())
            if key is not None:
                cleaned = self._clean_monitor_spec(key, monitors_map[key])
                if cleaned and cleaned not in resolved:
                    resolved.append(cleaned)
        return resolved

    def _find_gslb_vserver(self, virt_name: str):
        p = self.parser
        raw = virt_name.strip().strip('"').lower()
        raw_no_cnt = re.sub(r"\s+\(\d+\)$", "", raw).strip()

        candidates: list[str] = []
        for val in (raw_no_cnt, raw):
            if val and val not in candidates:
                candidates.append(val)

        m = re.search(r"^(.*?)\s*\(([^()]+)\)\s*$", raw_no_cnt)
        if m:
            left, inside = m.group(1).strip(), m.group(2).strip()
            for val in (inside, left):
                if val and val not in candidates:
                    candidates.append(val)

        gslb_map = getattr(p, "gslb_vservers", None) or {}
        items = list(gslb_map.values()) if isinstance(gslb_map, dict) else list(gslb_map)

        # 1. Поиск по domainName / domains
        for gvs in items:
            domain = str(getattr(gvs, "domain_name", "") or "").strip().strip('"').lower()
            domains = [
                str(d).strip().strip('"').lower()
                for d in (getattr(gvs, "domains", None) or [])
            ]
            if any(c == domain or c in domains for c in candidates if domain or domains):
                return gvs

        # 2. Фолбэк по имени vserver
        for gvs in items:
            name = (
                str(getattr(gvs, "name", "") or getattr(gvs, "full_name", ""))
                .strip()
                .strip('"')
                .lower()
            )
            if any(c == name or name.startswith(c + ":") for c in candidates if name):
                return gvs

        return None
    # def _find_gslb_vserver(self, virt_name: str):
    #     p = self.parser
    #     target = re.sub(r"\s+\(\d+\)$", "", virt_name.strip().strip('"')).lower()
    #     gslb_map = getattr(p, "gslb_vservers", None) or {}
    #     items = list(gslb_map.values()) if isinstance(gslb_map, dict) else list(gslb_map)
    #
    #     # 1. Точка распутывания — domainName
    #     for gvs in items:
    #         domain = str(getattr(gvs, "domain_name", "") or "").strip().strip('"').lower()
    #         domains = [str(d).strip().strip('"').lower() for d in (getattr(gvs, "domains", None) or [])]
    #         if target == domain or target in domains:
    #             return gvs
    #
    #     # 2. Фолбэк по имени vserver
    #     for gvs in items:
    #         name = str(getattr(gvs, "name", "") or getattr(gvs, "full_name", "")).strip().strip('"').lower()
    #         if target == name or name.startswith(target + ":"):
    #             return gvs
    #
    #     return None


    @staticmethod
    def _norm_port(val: int | str | None) -> str:
        if val is None:
            return ""
        return str(val).strip().lower().rsplit("/", 1)[-1]

    def _find_vserver(
            self, virt_name: str, vport: int | str | None = None
    ) -> CitrixLbVserver | None:
        p = self.parser
        target = re.sub(r"\s+\(\d+\)$", "", virt_name.strip().strip('"')).lower()
        # target = virt_name.strip().strip('"').lower()
        target_port = self._norm_port(vport)

        candidates = []
        for vs in p.vservers:
            full = vs.full_name.strip().strip('"').lower()
            grp = p._extract_group_name(vs.full_name).strip().lower()  # [cite: 2]
            virt = p._extract_virt_name(vs.full_name).strip().lower()  # [cite: 2]
            if target in (full, grp, virt) or full.startswith(target + ":"):
                candidates.append(vs)

        if not candidates:
            return None
        if target_port:
            for vs in candidates:
                if self._norm_port(vs.vport) == target_port:
                    return vs
        return candidates[0]



    def _extract_field(self, obj, *names):
        if obj is None:
            return None
        for name in names:
            if isinstance(obj, dict) and name in obj and obj[name] is not None:
                return obj[name]
            val = getattr(obj, name, None)
            if val is not None:
                return val
        return None

    def get_gslb_vserver_detail(self, virt_name: str) -> dict | None:
        p = self.parser
        gvs = self._find_gslb_vserver(virt_name)
        if not gvs:
            return None

        monitors_map = getattr(p, "monitors", {}) or {}
        service_monitors_map = (
                getattr(p, "gslb_service_monitors", None)
                or getattr(p, "service_monitors", {})
                or {}
        )
        gslb_services_map = (
                getattr(p, "gslb_services", None)
                or getattr(p, "services", {})
                or {}
        )
        servers_map = getattr(p, "servers", {}) or {}

        svc_names = list(
            getattr(gvs, "services", None)
            or getattr(gvs, "bindings", None)
            or []
        )
        reals_out: list[dict] = []

        for entry in svc_names:
            svc_name = str(entry[0]) if isinstance(entry, (tuple, list)) and entry else str(entry)

            svc = None
            if isinstance(gslb_services_map, dict):
                svc = (
                        gslb_services_map.get(svc_name)
                        or gslb_services_map.get(svc_name.lower())
                        or gslb_services_map.get(entry)
                )

            server_name = self._extract_field(svc, "server_name", "server", "servername")
            srv = servers_map.get(server_name) if (isinstance(servers_map, dict) and server_name) else None

            ip = (
                    self._extract_field(svc, "public_ip", "publicIP", "ip", "rip", "ip_address")
                    or self._extract_field(srv, "rip", "ip", "ip_address")
            )
            port = self._extract_field(svc, "port", "rport", "public_port", "publicPort")
            enabled = (
                    bool(self._extract_field(srv, "enabled") if srv is not None else True)
                    and bool(self._extract_field(svc, "enabled") if svc is not None else True)
            )

            mon_names = list(
                service_monitors_map.get(svc_name)
                or service_monitors_map.get(svc_name.lower())
                or []
            )
            svc_mons = self._extract_field(svc, "monitors", "monitor_names")
            if isinstance(svc_mons, (list, tuple, set)):
                for m in svc_mons:
                    if m not in mon_names:
                        mon_names.append(m)

            if not mon_names:
                for m_name, spec in monitors_map.items():
                    if m_name.lower() == "tcp" or str(spec).upper().startswith("TCP "):
                        mon_names.append(m_name)
                        break

            hc_specs = self._resolve_gslb_monitors(svc_name, svc=svc)
            hc_text = " | ".join(hc_specs) if hc_specs else ("*" if port is not None else None)

            snip = p._find_snip_for_rip(ip) if (ip and hasattr(p, "_find_snip_for_rip")) else None

            reals_out.append({
                "name": server_name or svc_name,
                "service_name": svc_name,
                "rip": ip,
                "rport": port,
                "snip": snip,
                "hc": hc_text,
                "enabled": enabled,
            })

        domain_name = getattr(gvs, "domain_name", None)
        if not domain_name:
            domains = getattr(gvs, "domains", None) or []
            domain_name = domains[0] if domains else None

        ttl = getattr(gvs, "ttl", None)
        if ttl is None and domain_name:
            for attr in ("domain_ttls", "ttls", "ttl_by_domain"):
                mapping = getattr(gvs, attr, None) or getattr(p, attr, None)
                if isinstance(mapping, dict) and domain_name in mapping:
                    ttl = mapping[domain_name]
                    break
        if ttl is None:
            ttl = 300

        # print(
        #     "GSLB_HC_DEBUG:",
        #     "gvs=", getattr(gvs, "name", None),
        #     "svc_name=", svc_name,
        #     "svc_type=", type(svc).__name__,
        #     "gslb_svc_mons=", getattr(p, "gslb_service_monitors", None),
        #     "svc_mons=", getattr(p, "service_monitors", None),
        #     "mon_keys_sample=", list((getattr(p, "monitors", {}) or {}).keys())[:10],
        # )

        # print("GSLB_SVC_ATTRS:", getattr(svc, "__dict__", svc))
        # print("PARSER_KEYS:",
        #       [k for k in vars(self.parser).keys() if "mon" in k.lower() or "gslb" in k.lower() or "bind" in k.lower()])

        return {
            "kind": "GSLB",
            "vendor": "Citrix ADC",
            "device": p.device_name or self.device_name,
            "virt_name": getattr(gvs, "name", None) or virt_name,
            "domain_name": domain_name,
            "enabled": getattr(gvs, "enabled", True),
            "reals": reals_out,
            "ttl": ttl,
        }

    def get_vserver_detail(
        self, virt_name: str, vport: int | str | None = None
    ) -> dict | None:
        p = self.parser
        vs = self._find_vserver(virt_name, vport=vport)
        if not vs:
            return None
        if vport is not None and str(vs.vport) != str(vport):
            return None

        reals_out: list[dict] = []
        rports: list[str] = []
        matched_snip: str | None = None

        monitors_map = getattr(p, "monitors", {}) or {}
        service_monitors_map = getattr(p, "service_monitors", {}) or {}



        for svc_name in vs.services:
            svc = p.services.get(svc_name)
            if not svc:
                continue
            if svc.rport is not None and str(svc.rport) not in rports:
                rports.append(str(svc.rport))

            srv = p.servers.get(svc.server_name) if svc.server_name else None
            rip = srv.rip if srv else None
            snip = p._find_snip_for_rip(rip)
            if snip and not matched_snip:
                matched_snip = snip

            mon_names = service_monitors_map.get(svc_name, [])
            if not mon_names:
                # На случай встроенного tcp-default в GUI: берем монитор tcp, если он задан в конфиге
                for m_name, spec in monitors_map.items():
                    if m_name.lower() == "tcp" or spec.upper().startswith("TCP "):
                        mon_names.append(m_name)
                        break
            hc_specs = [monitors_map[m] for m in mon_names if m in monitors_map]
            hc_text = " | ".join(hc_specs) if hc_specs else None
            if not hc_text and (svc.rport is not None):
                hc_text = "*"

            reals_out.append({
                "name": svc.server_name or svc_name,
                "service_name": svc_name,
                "rip": rip,
                "rport": svc.rport,
                "snip": snip,
                "hc": hc_text,
                "enabled": (srv.enabled if srv else True) and svc.enabled,
            })

        backup_vs = (
            p.vservers_by_name.get(vs.backup_vserver)
            if vs.backup_vserver
            else None
        )
        backup_vip = backup_vs.vip if backup_vs else None
        backup_snip = (
            p._find_snip_for_rip(backup_vip) or matched_snip
            if backup_vip
            else None
        )

        additional = list(getattr(vs, "additional", []) or [])
        persistence_type = getattr(vs, "persistence_type", None)
        certkeys = list(getattr(vs, "certkeys", []) or [])

        if persistence_type and ("persistenceType", persistence_type) not in additional:
            additional.insert(0, ("persistenceType", persistence_type))
        for cert in certkeys:
            if ("certkeyName", cert) not in additional:
                additional.append(("certkeyName", cert))

        persistence_backup = getattr(vs, "persistence_backup", None)
        lb_method = (getattr(vs, "lb_method", None) or "LEAST CONNECTION").strip()

        if persistence_backup and ("persistenceBackup", persistence_backup) not in additional:
            additional.append(("persistenceBackup", persistence_backup))

        return {
            "vendor": "Citrix ADC",
            "device": p.device_name or self.device_name,
            "virt_name": p._extract_virt_name(vs.full_name),
            "full_name": vs.full_name,
            "group": p._extract_group_name(vs.full_name),
            "vip": vs.vip,
            "vport": vs.vport,
            "protocol": vs.protocol,
            "enabled": vs.enabled,
            "rport": rports[0] if len(rports) == 1 else (", ".join(rports) if rports else None),
            "snip": matched_snip,
            "reals": reals_out,
            "backup": vs.backup_vserver,
            "backup_vip": backup_vs.vip if backup_vs else None,
            "backup_vport": backup_vs.vport if backup_vs else None,
            "backup_snip": backup_snip,
            "persistence_type": persistence_type,
            "certkeys": certkeys,
            "additional": additional,
            "persistence_backup": persistence_backup,
            "lb_method": lb_method,
        }

    def format_lines(
        self,
        virt_name: str,
        vport: int | str | None = None,
        real_pips: dict[str, str] | None = None,
    ) -> str:
        detail = self.get_vserver_detail(virt_name, vport=vport)
        if not detail:
            return f"Name: {virt_name}\nСтатус: не найден в конфиге"

        pips_map = real_pips or {}
        status_suffix = "" if detail["enabled"] else " | DISABLED"
        vip_str = (
            f"{detail['vip']}:{detail['vport']}"
            if detail["vip"] and detail["vport"] is not None
            else (detail["vip"] or "-")
        )

        lb_method = detail.get("lb_method") or "LEAST CONNECTION"
        lines = [
            f"Name: {detail['virt_name']}{status_suffix}",
            f"VIP: {vip_str}",
            f"Group: {detail['group'] or '-'} ({lb_method})",
        ]

        for idx, r in enumerate(detail["reals"], start=1):
            rip = r["rip"] or r["name"]
            rport = r["rport"] or detail["rport"]
            rip_str = f"{rip}:{rport}" if rport is not None else rip
            snip = pips_map.get(r["name"]) or pips_map.get(rip) or r["snip"]
            if snip:
                rip_str += f" (snip: {snip})"
            if not r["enabled"]:
                rip_str += " | OFF"
            lines.append(f"RIP {idx}: {rip_str}")
            if r.get("hc"):
                hc_val = r["hc"]
                lines.append(f"RIP HC {idx}: {hc_val}" if hc_val == "*" else f'RIP HC {idx}: "{hc_val}"')

        if detail["backup"]:
            if detail["backup_vip"]:
                b_str = (
                    f"{detail['backup_vip']}:{detail['backup_vport']}"
                    if detail["backup_vport"] is not None
                    else detail["backup_vip"]
                )
            else:
                b_str = detail["backup"]

            b_snip = (
                    pips_map.get(detail["backup"])
                    or (pips_map.get(detail["backup_vip"]) if detail["backup_vip"] else None)
                    or detail.get("backup_snip")
            )
            if b_snip:
                b_str += f" (snip: {b_snip})"
            lines.append(f"Backup: {b_str}")

        for key, val in detail["additional"]:
            lines.append(f"{key}: {val}")

        return "\n".join(lines)

    def format_gslb_lines(
            self,
            virt_name: str,
            real_pips: dict[str, str] | None = None,
    ) -> str | None:
        detail = self.get_gslb_vserver_detail(virt_name)
        if not detail:
            return None

        pips_map = real_pips or {}
        status_suffix = "" if detail["enabled"] else " | DISABLED"
        lines = [f"Name: {detail['virt_name']}{status_suffix}"]

        if detail.get("domain_name"):
            lines.append(f"Domain: {detail['domain_name']}")

        for idx, r in enumerate(detail["reals"], start=1):
            rip = r["rip"] or r["name"]
            rport = r.get("rport") or self._extract_hc_dest_port(r.get("hc"))
            rip_str = f"{rip}:{rport}" if rport is not None else str(rip)
            snip = pips_map.get(r["name"]) or pips_map.get(rip) or r.get("snip")
            if snip:
                rip_str += f" (snip: {snip})"
            if not r["enabled"]:
                rip_str += " | OFF"
            lines.append(f"RIP {idx}: {rip_str}")
            if r.get("hc"):
                hc_val = r["hc"]
                lines.append(
                    f"RIP HC {idx}: {hc_val}"
                    if hc_val == "*"
                    else f'RIP HC {idx}: "{hc_val}"'
                )

        lines.append(f"TTL: {detail.get('ttl') if detail.get('ttl') is not None else 300}")

        return "\n".join(lines)

    def get_details(
            self,
            line_num: int = 1,
            virt_name: str | None = None,
            vport: int | str | None = None,
            real_pips: dict[str, str] | None = None,
    ) -> str:
        if not virt_name:
            return "Виртуальный сервер не указан."
        if self._find_vserver(virt_name, vport=vport) is not None:
            return self.format_lines(virt_name, vport=vport, real_pips=real_pips)
        gslb_text = self.format_gslb_lines(virt_name, real_pips=real_pips)
        if gslb_text is not None:
            return gslb_text
        return self.format_lines(virt_name, vport=vport, real_pips=real_pips)


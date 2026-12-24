import ipaddress
import os
from fastapi import HTTPException
from collections import defaultdict

from path import DATA_DIR
from unpack_lb_parser import (Alteon_LB_Parser, Citrix_LB_Parser)

BASE_DIR = os.path.join(DATA_DIR, "config_files_clear")

vendor_map = {
    "AlteonOS": Alteon_LB_Parser,
    "Citrix MPX": Citrix_LB_Parser,
}


def find_device_config(device: str) -> str | None:
    for root, _dirs, files in os.walk(BASE_DIR):
        if device in files:
            return os.path.join(root, device)
    return None


def resolve_device_parser(device: str):
    print("resolve")
    clean_device = device.strip().split(":")[0].strip()
    if not clean_device:
        raise HTTPException(status_code=400, detail="Не указано имя устройства.")

    file_path = find_device_config(clean_device)
    print('file path is', file_path)
    if not file_path:
        raise HTTPException(status_code=404, detail="Устройство не найдено.")

    vendor = os.path.basename(os.path.dirname(file_path))
    parser_class = vendor_map.get(vendor)
    print(parser_class)
    if not parser_class:
        raise HTTPException(status_code=400, detail="Вендор не поддерживается.")

    return file_path, vendor, parser_class


def _format_lb_rule(rec: dict, index: int) -> dict:
    vip = rec.get("vip") or "-"
    is_citrix = rec.get("vendor") == "Citrix ADC"
    vip_addr_aux = rec.get("vip_snip") if is_citrix else rec.get("vip_pip")
    aux_label = "snip" if is_citrix else "pip"

    vport = rec.get("vport") or "-"
    proto = rec.get("protocol") or "tcp"
    group_name = rec.get("group") or "-"
    rport = rec.get("rport")
    active_cnt = rec.get("active_reals_count", 0)
    total_cnt = rec.get("total_reals_count", 0)

    vip_line = (
        f"vip: {vip}"
        if is_citrix
        else (f"vip: {vip} ({aux_label}: {vip_addr_aux})" if vip_addr_aux else f"vip: {vip}")
    )

    lines = [
        vip_line,
        f"vip port: {proto}/{vport}",
        f"group name: {group_name} | серверов ({active_cnt}/{total_cnt})",
    ]
    backup_vip = rec.get("backup_vip")
    backup_snip = rec.get("backup_snip")
    backup_name = rec.get("backup")




    if rport is not None and str(rport) != "":
        lines.append(f"rip port: {rport}")

    for idx, r in enumerate(rec.get("reals") or [], start=1):
        rip_val = r.get("rip") or "-"
        rip_aux = r.get("snip") if is_citrix else r.get("pip")
        is_enabled = r.get("enabled", True)

        line = f"rip {idx}: {rip_val} ({aux_label}: {rip_aux})" if rip_aux else f"rip {idx}: {rip_val}"
        if not is_enabled:
            line += " | OFF"
        lines.append(line)

    backup_group = rec.get("backup_group")
    backup_reals = rec.get("backup_reals") or []

    if backup_group:
        lines.append(f"backup group: {backup_group}")
        for idx, b in enumerate(backup_reals, start=1):
            b_rip = b.get("rip") or "-"
            b_aux = b.get("snip") if is_citrix else b.get("pip")
            line = f"backup {idx}: {b_rip} ({aux_label}: {b_aux})" if b_aux else f"backup {idx}: {b_rip}"
            if not b.get("enabled", True):
                line += " | OFF"
            lines.append(line)
    elif backup_reals:
        b = backup_reals[0]
        b_rip = b.get("rip") or backup_vip or b.get("name") or "-"
        b_aux = (b.get("snip") if is_citrix else b.get("pip")) or (backup_snip if is_citrix else None)
        line = f"backup: {b_rip} ({aux_label}: {b_aux})" if b_aux else f"backup: {b_rip}"
        if not b.get("enabled", True):
            line += " | OFF"
        lines.append(line)
    elif backup_vip:
        line = f"backup: {backup_vip}"
        if backup_snip:
            line += f" ({aux_label}: {backup_snip})"
        lines.append(line)
    elif backup_name:
        lines.append(f"backup: {backup_name}")
    # d = Detail_lb_Alteon.get_virt_detail("argus_vs", vport=443)
    # print(d["services"][0]["pbind"])
    # print(d["services"][0]["additional"])

    return {
        "line_number": index,
        "virt_name": rec.get("virt_name") or "-",
        "lb_type": "LB",
        "raw_line": "\n".join(lines),
        "raw": rec,
    }




def group_lb_items_by_name(items: list[dict], *, renumber: bool = False) -> list[dict]:
    buckets: dict[str, list[dict]] = defaultdict(list)

    for item in items:
        raw = item.get("raw") if isinstance(item.get("raw"), dict) else item
        name = (
            raw.get("virt_name")
            or raw.get("dname")
            or item.get("virt_name")
            or ""
        ).strip()
        buckets[name].append(item)

    grouped: list[dict] = []
    for bucket in buckets.values():
        grouped.extend(bucket)

    if renumber:
        for idx, item in enumerate(grouped, start=1):
            item["line_number"] = idx

    return grouped

def _format_gslb_rule(rec: dict, index: int) -> dict:
    dname = rec.get("dname") or "-"
    dns_lookup = rec.get("dns_lookup", rec.get("rr", 2))
    active_cnt = rec.get("active_reals_count", 0)
    total_cnt = rec.get("total_reals_count", 0)
    # print("gslb")

    lines = [
        f"DNS lookup ({dns_lookup}/{total_cnt})",
        f"servers: ({active_cnt}/{total_cnt})",
    ]

    for idx, t in enumerate(rec.get("targets") or [], start=1):
        rip_val = t.get("rip") or t.get("name") or "-"
        weight = t.get("weight")
        is_enabled = t.get("enabled", True)

        line = (
            f"rip {idx}: {rip_val} ({weight})"
            if weight is not None and str(weight) != ""
            else f"rip {idx}: {rip_val}"
        )
        if not is_enabled:
            line += " | OFF"
        lines.append(line)

    return {
        "line_number": index,
        "virt_name": dname,
        "lb_type": "GSLB",
        "raw_line": "\n".join(lines),
        "raw": rec,
    }


def run_lb_search(device: str, query: str = "") -> dict:
    file_path, vendor, parser_class = resolve_device_parser(device)

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            config_text = f.read()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка чтения конфига: {e}")

    try:
        parser = parser_class(config_text, device_name=device)
        q = (query or "").strip()
        slb_records: list[dict] = []
        gslb_records: list[dict] = []

        if not q:
            slb_records = list(parser.iter_active_bindings())
            if hasattr(parser, "iter_active_gslb_bindings"):
                gslb_records = list(parser.iter_active_gslb_bindings())
        elif ":" in q:
            host_q, port_q = [part.strip() for part in q.split(":", 1)]
            slb_records = parser.search(vip=host_q or None, port=port_q or None)
        elif q.isdigit():
            slb_records = parser.search(port=int(q))
        else:
            seen_keys: set[tuple] = set()
            merged: list[dict] = []

            def _matches_snip_or_pip(rec: dict, target_ip: str) -> bool:
                top_fields = (
                    rec.get("snip"),
                    rec.get("pip"),
                    rec.get("vip_pip"),
                )
                if any(str(val).strip() == target_ip for val in top_fields if val):
                    return True

                for ip_val in rec.get("pip_list") or []:
                    if str(ip_val).strip() == target_ip:
                        return True

                for r in (rec.get("reals") or []) + (rec.get("backup_reals") or []):
                    for key in ("snip", "pip"):
                        val = r.get(key)
                        if val and str(val).strip() == target_ip:
                            return True
                return False

            def _add_records(recs: list[dict]) -> None:
                for r in recs:
                    key = (
                        r.get("vendor"),
                        r.get("virt_name"),
                        r.get("vip"),
                        r.get("vport"),
                        r.get("group"),
                    )
                    if key not in seen_keys:
                        seen_keys.add(key)
                        merged.append(r)

            _add_records(parser.search(vip=q))
            _add_records(parser.search(rip=q))
            _add_records(parser.search(pip=q))

            # Поиск по SNIP / PIP внутри reals и backup_reals (работает и для IPv4)
            _add_records([
                rec for rec in parser.iter_active_bindings()
                if _matches_snip_or_pip(rec, q)
            ])

            is_ip = False
            try:
                ipaddress.ip_address(q)
                is_ip = True
            except ValueError:
                pass

            if not is_ip:
                try:
                    _add_records(parser.search(name=q))
                except TypeError:
                    pass

                q_low = q.lower()
                _add_records([
                    rec for rec in parser.iter_active_bindings()
                    if (
                            (rec.get("backup_vip") or "").lower() == q_low
                            or (rec.get("backup") or "").lower() == q_low
                            or q_low in (rec.get("virt_name") or "").lower()
                            or q_low in (rec.get("group") or "").lower()
                            or q_low in (rec.get("service_name") or "").lower()
                    )
                ])

            # q_low = q.lower()
            # _add_records([
            #     rec for rec in parser.iter_active_bindings()
            #     if (rec.get("backup_vip") or "").lower() == q_low
            #        or (rec.get("backup") or "").lower() == q_low
            # ])
            slb_records = merged
            if hasattr(parser, "iter_active_gslb_bindings"):
                q_low = q.lower()
                for rec in parser.iter_active_gslb_bindings():
                    dname_match = q_low in (rec.get("dname") or "").lower()
                    dom_match = q_low in (rec.get("domain_name") or "").lower()
                    rip_match = q in (rec.get("rip_list") or [])
                    if dname_match or dom_match or rip_match:
                        gslb_records.append(rec)

        slb_records = group_lb_items_by_name(slb_records, renumber=False)
        gslb_records = group_lb_items_by_name(gslb_records, renumber=False)

        rules: list[dict] = []
        for rec in slb_records:
            rules.append(_format_lb_rule(rec, len(rules) + 1))
        for rec in gslb_records:
            rules.append(_format_gslb_rule(rec, len(rules) + 1))
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка парсинга LB ({vendor}): {e}")

    return {
        "device": device,
        "vendor": vendor,
        "total_found": len(rules),
        "rules": rules,
    }
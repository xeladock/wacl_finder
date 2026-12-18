import os
from fastapi import HTTPException

from path import DATA_DIR
from unpack_lb_parser import (Alteon_LB_Parser, Citrix_LB_Parser)

BASE_DIR = DATA_DIR + "/config_files_clear"
# print(BASE_DIR)

def find_device_config(device: str) -> str | None:
    for root, dirs, files in os.walk(BASE_DIR):
        if device in files:
            return os.path.join(root, device)
    return None

vendor_map = {
        "AlteonOS": Alteon_LB_Parser,
        "Citrix MPX":Citrix_LB_Parser,
    }



# def get_lb_parser_class(vendor: str):
#
#     return vendor_map.get(vendor)


def resolve_device_parser(device: str):
    clean_device = device.strip().split(":")[0].strip()
    if not clean_device:
        raise HTTPException(status_code=400, detail="Не указано имя устройства.")

    file_path = find_device_config(clean_device)
    print(file_path)
    if not file_path:
        raise HTTPException(status_code=404, detail=f"Устройство не найдено.")

    vendor = os.path.basename(os.path.dirname(file_path))
    # print("vendor is", vendor)
    parser_class = vendor_map.get(vendor)

    print("pc is", parser_class)
    if not parser_class:
        raise HTTPException(status_code=400, detail=f"Вендор не поддерживается.")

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

    vip_line = f"vip: {vip} ({aux_label}: {vip_addr_aux})" if vip_addr_aux else f"vip: {vip}"
    lines = [
        vip_line,
        f"vip port: {proto}/{vport}",
        f"group name: {group_name} | серверов ({active_cnt}/{total_cnt})",
    ]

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

    return {
        "line_number": index,
        "virt_name": rec.get("virt_name") or "-",
        "lb_type": "LB",
        "raw_line": "\n".join(lines),
        "raw": rec,
    }
# def _format_gslb_rule(rec: dict, index: int) -> dict:
#     print("gslb")
#     # print("[PARSER FILE]", Alteon_LB_Parser.__module__, Alteon_LB_Parser.__file__, flush=True)
#     dname = rec.get("dname") or "-"
#     rr = rec.get("rr", 1)
#     active_cnt = rec.get("active_reals_count", 0)
#     total_cnt = rec.get("total_reals_count", 0)
#
#     lines = [
#         f"DNS lookup ({rr}/{total_cnt})",
#         f"servers: ({active_cnt}/{total_cnt})",
#     ]
#
#     for idx, t in enumerate(rec.get("targets") or [], start=1):
#         rip_val = t.get("rip") or t.get("name") or "-"
#         weight = t.get("weight")
#         if weight is not None and str(weight) != "":
#             lines.append(f"rip {idx}: {rip_val} ({weight})")
#         else:
#             lines.append(f"rip {idx}: {rip_val}")
#
#     return {
#         "line_number": index,
#         "virt_name": dname,
#         "lb_type": "GSLB",
#         "raw_line": "\n".join(lines),
#         "raw": rec,
#     }
def _format_gslb_rule(rec: dict, index: int) -> dict:
    dname = rec.get("dname") or "-"
    dns_lookup = rec.get("dns_lookup", rec.get("rr", 2))
    active_cnt = rec.get("active_reals_count", 0)
    total_cnt = rec.get("total_reals_count", 0)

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
            slb_records = parser.search(vip=q)
            if not slb_records:
                slb_records = parser.search(rip=q)
            if not slb_records:
                slb_records = parser.search(pip=q)

            if hasattr(parser, "iter_active_gslb_bindings"):
                q_low = q.lower()
                for rec in parser.iter_active_gslb_bindings():
                    dname_match = q_low in (rec.get("dname") or "").lower()
                    dom_match = q_low in (rec.get("domain_name") or "").lower()
                    rip_match = q in (rec.get("rip_list") or [])
                    if dname_match or dom_match or rip_match:
                        gslb_records.append(rec)

        rules: list[dict] = []
        for rec in slb_records:
            rules.append(_format_lb_rule(rec, len(rules) + 1))
        for rec in gslb_records:
            rules.append(_format_gslb_rule(rec, len(rules) + 1))
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка парсинга LB ({vendor}): {e}")
    # print("[LB] gslb_rules count:", len(getattr(parser, "gslb_rules", {})), flush=True)
    # print("[LB] gslb_records matched:", len(gslb_records), flush=True)
    return {
        "device": device,
        "vendor": vendor,
        "total_found": len(rules),
        "rules": rules,
    }
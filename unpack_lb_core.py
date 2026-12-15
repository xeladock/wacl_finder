import os
from fastapi import HTTPException

from path import DATA_DIR
from unpack_lb_parser import Alteon_LB_Parser

BASE_DIR = os.path.join(DATA_DIR, "config_files_clear")
print(BASE_DIR)

def find_device_config(device: str) -> str | None:
    for root, dirs, files in os.walk(BASE_DIR):
        if device in files:
            return os.path.join(root, device)
    return None


def get_lb_parser_class(vendor: str):
    vendor_map = {
        "AlteonOS": Alteon_LB_Parser,
    }
    return vendor_map.get(vendor)


def resolve_device_parser(device: str):
    clean_device = device.strip().split(":")[0].strip()
    if not clean_device:
        raise HTTPException(status_code=400, detail="Не указано имя устройства")

    file_path = find_device_config(clean_device)
    if not file_path:
        raise HTTPException(status_code=404, detail=f"Устройство '{clean_device}' не найдено")

    vendor = os.path.basename(os.path.dirname(file_path))
    print("vendor is", vendor)
    parser_class = get_lb_parser_class(vendor)
    print("pc is", parser_class)
    if not parser_class:
        raise HTTPException(status_code=400, detail=f"Вендор '{vendor}' не поддерживается")

    return file_path, vendor, parser_class


def _format_lb_rule(rec: dict, index: int) -> dict:
    vip = rec.get("vip") or "-"
    vip_pip = rec.get("vip_pip")
    vport = rec.get("vport") or "-"
    proto = rec.get("protocol") or "tcp"
    group_name = rec.get("group") or "-"
    rport = rec.get("rport")
    active_cnt = rec.get("active_reals_count", 0)
    total_cnt = rec.get("total_reals_count", 0)

    vip_line = f"vip: {vip} (pip: {vip_pip})" if vip_pip else f"vip: {vip}"
    lines = [
        vip_line,
        f"vip port: {proto}/{vport}",
        f"group name: {group_name} | серверов {{{active_cnt}/{total_cnt}}}",
    ]

    if rport is not None and str(rport) != "":
        lines.append(f"rip port: {rport}")

    for idx, r in enumerate(rec.get("reals") or [], start=1):
        rip_val = r.get("rip") or "-"
        rip_pip = r.get("pip")
        is_enabled = r.get("enabled", True)

        line = f"rip {idx}: {rip_val} (pip: {rip_pip})" if rip_pip else f"rip {idx}: {rip_val}"
        if not is_enabled:
            line += " | OFF"
        lines.append(line)

    return {
        "line_number": index,
        "virt_name": rec.get("virt_name") or "-",
        "lb_type": "SLB",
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
        if not q:
            raw_records = list(parser.iter_active_bindings())
        elif ":" in q:
            host_q, port_q = [part.strip() for part in q.split(":", 1)]
            raw_records = parser.search(vip=host_q or None, port=port_q or None)
        elif q.isdigit():
            raw_records = parser.search(port=int(q))
        else:
            raw_records = parser.search(vip=q)
            if not raw_records:
                raw_records = parser.search(rip=q)
            if not raw_records:
                raw_records = parser.search(pip=q)

        rules = [_format_lb_rule(rec, idx) for idx, rec in enumerate(raw_records, start=1)]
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
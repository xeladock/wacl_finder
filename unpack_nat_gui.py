# unpack_nat_gui.py
import os
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from path import DATA_DIR
from unpack_nat_core import get_object_group
from fastapi.responses import FileResponse
# from unpack_nat_core import detect_vendor as dv
BASE_DIR = DATA_DIR + "/config_files_clear"
from unpack_nat_parser import (Detail_FXOS_Parser, Detail_ASA_Parser,Detail_IOS_XE_Parser,Detail_IOS_Parser, Detail_FortiOS_Parser,Detail_Huawei_Parser,Detail_Juniper_Parser,Detail_Eltex_Parser,Detail_PIX_Parser)


class NatSearchRequest(BaseModel):
    device: str
    group: str = ""  # Это поле "NAT / IP / Port" из вашей формы
    # ip: str = ""


router = APIRouter(prefix="/api/nat", tags=["NAT Viewer"])

parser_table={
    "FortiOS":Detail_FortiOS_Parser,
    "Cisco IOS":Detail_IOS_Parser,
    "Cisco IOS XE":Detail_IOS_XE_Parser,
    "Cisco ASA":Detail_ASA_Parser,
    "Cisco FXOS":Detail_FXOS_Parser,
    "Huawei VRP": Detail_Huawei_Parser,
    "Juniper Junos": Detail_Juniper_Parser,
    "Eltex": Detail_Eltex_Parser,
    "Eltex ESR": Detail_Eltex_Parser,
    "Cisco PIX":Detail_PIX_Parser,

}

@router.post("/search")
async def search_nat_rules(req: NatSearchRequest):
    device = req.device.strip().split(':')[0].strip()
    if not device:
        raise HTTPException(status_code=400, detail="Не указано имя устройства")

    # Получаем путь, парсер и возможную ошибку за один вызов
    file_path, parser_class, err = get_object_group(device)
    if err:
        raise HTTPException(status_code=400, detail=err)

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            config_text = f.read()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка чтения конфига: {str(e)}")

    try:
        parser = parser_class(config_text)
        all_rules = parser.parse_all_nat_rules()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка парсинга NAT: {str(e)}")

    query = req.group.strip()
    if not query:
        matched_rules = all_rules
    else:
        matched_rules = [r for r in all_rules if parser.rule_matches_query(r, query)]

    return {
        "device": req.device,
        "total_found": len(matched_rules),
        "rules": matched_rules
    }

page_router = APIRouter(tags=["Pages"])
@router.get("/nat_viewer_exp.html")
async def get_nat_exp_page():
    # Определяем абсолютный путь к папке со скриптом и поднимаемся к static
    base_path = os.path.dirname(os.path.abspath(__file__))
    file_path = os.path.join(base_path, "static", "html", "nat_viewer_exp.html") # или "static", "html", "nat_viewer_exp.html"
    return FileResponse(file_path)


from exp_nat_parser import parse_device_config, expand_object_name
from unpack_group_core import find_device_config
from typing import Union, Optional



@router.get("/detail")
async def get_nat_rule_detail(
        device: str,
        line: Union[int, str] = 1,
        index: Optional[Union[int, str]] = None
):
    try:
        line_num = int(line)
    except (TypeError, ValueError):
        try:
            line_num = int(index) if index is not None else 1
        except (TypeError, ValueError):
            line_num = 1

    file_path = find_device_config(device)
    if not file_path:
        raise HTTPException(status_code=404, detail=f"Конфиг устройства {device} не найден")

    vendor = os.path.basename(os.path.dirname(file_path))
    # vendor_lower = vendor.lower()

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            config_text = f.read()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка чтения конфига: {str(e)}")
    print("vendor lower is", vendor)
    # Чистое разделение по классам вендоров
    # if "fxos" in vendor_lower:
    #     parser = Detail_FXOS_Parser(config_text)
    #     return parser.get_details(line_num)
    #
    # elif "asa" in vendor_lower:
    #     # Аналогично вынесем в Detail_ASA_Parser следующим шагом
    #     parser = Detail_ASA_Parser(config_text)  # пока временно через тот же класс или фоллбэк
    #     return parser.get_details(line_num)
    #
    # elif "ios xe" in vendor_lower:
    #     print("vendor is", vendor_lower)
    #     parser = Detail_IOS_XE_Parser(config_text)
    #     return parser.get_details(line_num)
    #
    # elif "ios" in vendor_lower:  # Чистый классический IOS (например, папка 'cisco_ios')
    #     parser = Detail_IOS_Parser(config_text)
    #     return parser.get_details(line_num)

    # if "fortios" in vendor_lower:
    #     print("forti class")
    #     print("vendor is", vendor_lower)
    #     # FortiOS / FortiGate
    #     parser = parser_table.get()(config_text)
    #     return parser.get_details(line_num)
    try:
        parser = parser_table.get(vendor)(config_text)
    except: parser = None
    if not parser:
        raise HTTPException(status_code=400, detail=f"Неподдерживаемый вендор: {vendor}")

    return parser.get_details(line_num)


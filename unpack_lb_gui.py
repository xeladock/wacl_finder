import os
from typing import Optional, Union

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from unpack_group_core import find_device_config
from unpack_lb_core import run_lb_search
from unpack_lb_parser import (Detail_lb_Alteon, Detail_lb_Citrix)

parser_table = {
    "AlteonOS": Detail_lb_Alteon,
    "Citrix MPX": Detail_lb_Citrix,
}


class LbSearchRequest(BaseModel):
    device: str
    group: str = ""  # Поле ввода IP / SVC / FQDN из формы LB Viewer


router = APIRouter(prefix="/api/lb", tags=["LB Viewer"])
page_router = APIRouter(tags=["Pages"])


@router.post("/search")
async def search_lb_rules(req: LbSearchRequest):
    return run_lb_search(device=req.device, query=req.group.strip())


@router.get("/lb_viewer_exp.html")
async def get_lb_exp_page():
    base_path = os.path.dirname(os.path.abspath(__file__))
    file_path = os.path.join(base_path, "static", "html", "lb_viewer_exp.html")
    return FileResponse(file_path)


@router.get("/detail")
async def get_lb_rule_detail(
    device: str,
    line: Union[int, str] = 1,
    index: Optional[Union[int, str]] = None,
    virt: Optional[str] = None,
    vport: Optional[Union[int, str]] = None,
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

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            config_text = f.read()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка чтения конфига: {str(e)}")

    # parser_cls = parser_table.get(vendor)


    # if not parser_cls:
    #     raise HTTPException(status_code=400, detail=f"Неподдерживаемый вендор: {vendor}")
    # for line in config_text.splitlines():
    #     if "argus_vs" in line and "pbind" in line:
    #         print("FOUND:", line)
    try:
        parser = parser_table.get(vendor)(config_text)
    except:  raise HTTPException(status_code=400, detail=f"Вендор не является балансировщиком.")

    # if hasattr(parser, "get_details"):
    #     try:
    return parser.get_details(line_num, virt_name=virt, vport=vport)
        # except TypeError:
        #     return parser.get_details(line_num)

    # raise HTTPException(status_code=500, detail="Парсер не поддерживает get_details")
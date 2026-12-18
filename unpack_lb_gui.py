import os
from pydantic import BaseModel
from fastapi import APIRouter, HTTPException

from unpack_lb_core import run_lb_search
from unpack_lb_parser import Detail_lb_Alteon
parser_table = {
    "AlteonOS":Detail_lb_Alteon
}



class LbSearchRequest(BaseModel):
    device: str
    group: str = ""  # Поле ввода IP / SVC / FQDN из формы LB Viewer


router = APIRouter(prefix="/api/lb", tags=["LB Viewer"])


@router.post("/search")
async def search_lb_rules(req: LbSearchRequest):
    return run_lb_search(device=req.device, query=req.group.strip())

from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse



page_router = APIRouter(tags=["Pages"])

from unpack_group_core import find_device_config
from typing import Union, Optional

@router.get("/lb_viewer_exp.html")
async def get_lb_exp_page():
    print("detail")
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
    print("lb detail")
    try:
        line_num = int(line)
    except (TypeError, ValueError):
        try:
            line_num = int(index) if index is not None else 1
        except (TypeError, ValueError):
            line_num = 1

    file_path = find_device_config(device)
    print(file_path)
    if not file_path:
        raise HTTPException(status_code=404, detail=f"Конфиг устройства {device} не найден")

    vendor = os.path.basename(os.path.dirname(file_path))

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            config_text = f.read()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка чтения конфига: {str(e)}")

    print(f"[LB DETAIL] device={device} line={line_num} index={index} virt={virt!r} vport={vport!r}")

    parser_cls = parser_table.get(vendor)
    if not parser_cls:
        raise HTTPException(status_code=400, detail=f"Неподдерживаемый вендор: {vendor}")

    parser = parser_cls(config_text)
    if hasattr(parser, "virts"):
        print(f"[LB DETAIL] virt in parser.virts: {bool(virt and virt in parser.virts)}")

    # parser = parser_cls(config_text)
    if hasattr(parser, "get_details"):
        try:
            return parser.get_details(line_num, virt_name=virt, vport=vport)
        except TypeError:
            return parser.get_details(line_num)

    raise HTTPException(status_code=500, detail="Парсер не поддерживает get_details")
    # print("parces is", parser)

    # if hasattr(parser, "get_details"):
    #     try:
    #         return parser.get_details(line_num, virt_name=virt, vport=vport)
    #     except TypeError:
    #         return parser.get_details(line_num)

    # raise HTTPException(status_code=500, detail="Парсер не поддерживает get_details")
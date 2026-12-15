from fastapi import APIRouter
from pydantic import BaseModel

from unpack_lb_core import run_lb_search


class LbSearchRequest(BaseModel):
    device: str
    group: str = ""  # Поле ввода IP / SVC / FQDN из формы LB Viewer


router = APIRouter(prefix="/api/lb", tags=["LB Viewer"])


@router.post("/search")
async def search_lb_rules(req: LbSearchRequest):
    print("2")
    return run_lb_search(device=req.device, query=req.group.strip())
# unpack_nat_core.py
import os
from unpack_nat_parser import (CiscoASA_NAT_Parser, CiscoIOS_NAT_Parser, CiscoIOSXE_NAT_Parser, CiscoFXOS_NAT_Parser,Fortigate_NAT_Parser,Juniper_NAT_Parser,Huawei_NAT_Parser, Eltex_NAT_Parser, Cisco_PIX_NAT_Parser)
from path import DATA_DIR
BASE_DIR = DATA_DIR + "/config_files_clear"


def find_device_config(device):

    for root, dirs, files in os.walk(BASE_DIR):
        for f in files:
            if f == device:
                return os.path.join(root, f)
    return None


def get_object_group(device):
    path = find_device_config(device)
    print('path is', path)
    if not path:
        return None, None, "Устройство не найдено."

    # Кроссплатформенно извлекаем вендора из пути (например, "Cisco ASA")
    vendor = os.path.basename(os.path.dirname(path))
    print(vendor)
    # Единый словарь соответствия вендоров и их NAT-парсеров
    detect_vendor_map = {
        "Cisco ASA": CiscoASA_NAT_Parser,
        "Cisco IOS": CiscoIOS_NAT_Parser,
        "Cisco IOS XE": CiscoIOSXE_NAT_Parser,
        "Cisco FXOS": CiscoFXOS_NAT_Parser,
        "FortiOS":Fortigate_NAT_Parser,
        "Juniper Junos":Juniper_NAT_Parser,
        "Huawei VRP":Huawei_NAT_Parser,
        "Eltex":Eltex_NAT_Parser,
        "Eltex ESR": Eltex_NAT_Parser,
        "Cisco PIX": Cisco_PIX_NAT_Parser,

        # При необходимости здесь можно добавить другие вендоры в будущем
    }

    try:
        parser_class = detect_vendor_map.get(vendor)
    except: parser_class = None
    if not parser_class:
        return None, None, "Вендор не поддерживается или не имеет функции NAT."

    return path, parser_class, None
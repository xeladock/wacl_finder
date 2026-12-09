import ipaddress
import re

from fastapi import HTTPException


class CiscoASA_NAT_Parser:
    def __init__(self, config_text):
        self.config = config_text
        self.lines = config_text.splitlines()
        # Используем единое название self.all_objects
        self.all_objects = self.parse_all_object_networks()

    def parse_all_object_networks(self):
        """Автономный сбор объектов сети: сохраняем чистые объекты IPv4Network напрямую"""
        objects = {}
        i = 0
        while i < len(self.lines):
            line = self.lines[i].strip()
            if line.startswith("object network"):
                parts = line.split()
                if len(parts) >= 3:
                    name = parts[2]
                    obj_items = []
                    j = i + 1
                    while j < len(self.lines) and self.lines[j].startswith(" "):
                        sub_line = self.lines[j].strip()
                        sub_parts = sub_line.split()
                        if sub_parts:
                            sub_cmd = sub_parts[0]
                            if sub_cmd == "host" and len(sub_parts) >= 2:
                                try:
                                    net = ipaddress.ip_network(f"{sub_parts[1]}/32", strict=False)
                                    obj_items.append(net)
                                except ValueError:
                                    pass
                            elif sub_cmd == "subnet" and len(sub_parts) >= 3:
                                try:
                                    net = ipaddress.IPv4Network((sub_parts[1], sub_parts[2]), strict=False)
                                    obj_items.append(net)
                                except ValueError:
                                    pass
                        j += 1
                    if obj_items:
                        objects[name] = obj_items
                        # print(f"[PARSER OBJECTS] Объект '{name}' содержит сети: {[str(n) for n in obj_items]}")
                    i = j - 1
            i += 1
        return objects

    def parse_all_nat_rules(self):
        rules = []
        for idx, line in enumerate(self.lines):
            line_str = line.strip()

            # Пропускаем строки, если правило явно помечено как неактивное (inactive)
            if "inactive" in line_str.lower():
                continue

            # 1. Обрабатываем глобальные Twice NAT (которые содержат source или destination)
            if line_str.startswith("nat ("):
                if "source" in line_str or "destination" in line_str:
                    rule_info = self._parse_twice_nat_line(line_str, idx + 1)
                    if rule_info:
                        rules.append(rule_info)

            # 2. Обрабатываем Object NAT строго внутри блоков object network
            elif line_str.startswith("object network"):
                parts = line_str.split()
                obj_name = parts[2] if len(parts) >= 3 else "unknown"

                j = idx + 1
                while j < len(self.lines) and self.lines[j].startswith(" "):
                    sub_line = self.lines[j].strip()

                    # Проверяем вложенную строку NAT на наличие inactive
                    if sub_line.startswith("nat (") and "inactive" not in sub_line.lower():
                        rule_info = self._parse_object_nat_line(obj_name, sub_line, j, idx + 1)
                        if rule_info:
                            rules.append(rule_info)
                    j += 1

        return rules
    def rule_matches_query(self, rule, query_str):
        """Интеллектуальный поиск: текст, IP/подсети и порты (например, tcp/443)"""
        if not query_str:
            return True

        query_lower = query_str.lower().strip()
        raw = rule.get("raw_line", "").lower()
        real_iface = rule.get("real_interface", "").lower()
        mapped_iface = rule.get("mapped_interface", "").lower()
        obj_name = rule.get("object_name", "").lower()

        # 1. ПРОВЕРКА ПОИСКА ПО ПОРТАМ (формат вроде tcp/443, udp/53 или просто порт)
        is_port_query = False
        target_proto = None
        target_port = None

        if "/" in query_lower and not any(c in query_lower for c in ". "):
            parts = query_lower.split("/")
            if len(parts) == 2 and parts[0] in ["tcp", "udp"] and parts[1].isdigit():
                target_proto = parts[0]
                target_port = int(parts[1])
                is_port_query = True

        if is_port_query:
            rule_text = rule.get("details", "") or rule.get("raw_line", "").lower()

            # Проверяем наличие протокола в правиле
            if target_proto in rule_text:
                # Ищем числовые порты или сервисы в строке правила
                words = rule_text.split()
                i = 0
                while i < len(words):
                    word = words[i].strip("()=,")
                    # Проверяем прямой порт (например, service tcp https 443 -> если это число или имя)
                    if word.isdigit() and int(word) == target_port:
                        return True
                    # Есливстретили слово диапазона типа range 10000 20000
                    if word == "range" and i + 2 < len(words):
                        try:
                            p_start = int(words[i + 1])
                            p_end = int(words[i + 2])
                            if p_start <= target_port <= p_end:
                                return True
                        except ValueError:
                            pass
                    i += 1

                # Если в запросе стандартный порт вроде 443, а в конфиге написано имя service ... https https
                if target_port == 443 and ("https" in rule_text):
                    return True
                if target_port == 80 and ("www" in rule_text or "http" in rule_text):
                    return True

            return False  # Если искали конкретный порт, но он не сошелся — правило не подходит

        # 2. ПРОВЕРКА ПОИСКА ПО IP / ПОДСЕТЯМ (ваша текущая логика)
        is_ip_query = False
        target_net = None

        try:
            target_net = ipaddress.ip_network(query_lower, strict=False)
            is_ip_query = True
        except ValueError:
            is_ip_query = False

        if is_ip_query:
            if obj_name and obj_name in self.all_objects:
                for net in self.all_objects[obj_name]:
                    if target_net.overlaps(net) or target_net.subnet_of(net):
                        return True

            rule_text = rule.get("details", "") or rule.get("raw_line", "")
            for word in rule_text.split():
                clean_word = word.strip("()=,")
                if clean_word in self.all_objects:
                    for net in self.all_objects[clean_word]:
                        if target_net.overlaps(net) or target_net.subnet_of(net):
                            return True

                try:
                    word_ip = ipaddress.ip_network(clean_word, strict=False)
                    if target_net.overlaps(word_ip):
                        return True
                except ValueError:
                    pass

            return False

        # 3. ОБЫЧНЫЙ ТЕКСТОВЫЙ ПОИСК (например, "https", имя объекта, интерфейс)
        if (query_lower == real_iface) or (query_lower == mapped_iface) or (query_lower in obj_name) or (
                query_lower in raw):
            return True

        return False

    def _determine_detailed_type(self, line_str, is_object_block=True):
        line_lower = line_str.lower()

        # Если это блок Object NAT или строка без явных source/destination на верхнем уровне
        if is_object_block or ("source" not in line_lower and "destination" not in line_lower):
            if "static" in line_lower:
                return "Object NAT (Static)"
            elif "dynamic" in line_lower:
                return "Object NAT (Dynamic)"
            return "Object NAT"
        else:
            # Глобальные правила nat (...) source / destination
            has_source = "source" in line_lower
            has_destination = "destination" in line_lower
            has_after_auto = "after-auto" in line_lower

            # Полноценный Twice NAT только если есть оба направления
            is_twice = has_source and has_destination

            if not is_twice:
                # Одностороннее глобальное правило — это Standard NAT
                base_type = "Standard NAT"
                if "source static" in line_lower:
                    base_type = "Standard NAT (Static Source)"
                elif "source dynamic" in line_lower:
                    base_type = "Standard NAT (Dynamic Source)"
                elif "dynamic" in line_lower:
                    base_type = "Standard NAT (Dynamic Interface)"

                if has_after_auto:
                    base_type += " (After-Auto)"
                return base_type
            else:
                # Настоящий Twice NAT с source и destination
                src_type = "Static Source" if "source static" in line_lower else (
                    "Dynamic Source" if "source dynamic" in line_lower else None)
                dst_type = "Static Destination" if "destination static" in line_lower else (
                    "Dynamic Destination" if "destination dynamic" in line_lower else None)

                sub_parts = [p for p in [src_type, dst_type] if p]
                base_type = f"Twice NAT ({' + '.join(sub_parts)})" if sub_parts else "Twice NAT"

                if has_after_auto:
                    base_type += " (After-Auto)"
                return base_type
    def _parse_twice_nat_line(self, line_str, line_num):
        try:
            interfaces_part = line_str[line_str.find("(") + 1: line_str.find(")")]
            interfaces = [i.strip() for i in interfaces_part.split(",")]
            return {
                "line_number": line_num,
                "raw_line": line_str,
                "nat_type": self._determine_detailed_type(line_str, is_object_block=False),
                "real_interface": interfaces[0] if len(interfaces) > 0 else "",
                "mapped_interface": interfaces[1] if len(interfaces) > 1 else "",
                "details": line_str
            }
        except Exception:
            return None

    def _parse_standalone_object_nat_line(self, line_str, line_num):
        try:
            interfaces_part = line_str[line_str.find("(") + 1: line_str.find(")")]
            interfaces = [i.strip() for i in interfaces_part.split(",")]
            return {
                "line_number": line_num,
                "raw_line": line_str,
                "nat_type": self._determine_detailed_type(line_str, is_object_block=True),
                "real_interface": interfaces[0] if len(interfaces) > 0 else "",
                "mapped_interface": interfaces[1] if len(interfaces) > 1 else "",
                "details": line_str
            }
        except Exception:
            return None

    def _parse_object_nat_line(self, obj_name, line_str, sub_line_idx, obj_start_line_num):
        try:
            interfaces_part = line_str[line_str.find("(") + 1: line_str.find(")")]
            interfaces = [i.strip() for i in interfaces_part.split(",")]
            return {
                "line_number": obj_start_line_num,
                "raw_line": f"object network {obj_name}\n  {line_str}",
                "nat_type": self._determine_detailed_type(line_str, is_object_block=True),
                "real_interface": interfaces[0] if len(interfaces) > 0 else "",
                "mapped_interface": interfaces[1] if len(interfaces) > 1 else "",
                "object_name": obj_name,
                "details": line_str
            }
        except Exception:
            return None


class CiscoIOS_NAT_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        # Словарь для хранения содержимого ACL: {"kspd_to_acs": ["permit ip host 10.168.3.62 ..."]}
        self.access_lists = self._parse_access_lists()

    def _parse_access_lists(self):
        """Извлекает все ip access-list из конфигурации"""
        acls = {}
        current_acl = None

        acl_header_pat = re.compile(r'^\s*ip\s+access-list\s+(?:extended|standard)\s+([^\s]+)', re.IGNORECASE)

        for line in self.lines:
            raw = line.strip()
            header_match = acl_header_pat.match(raw)

            if header_match:
                current_acl = header_match.group(1)
                acls[current_acl] = []
                continue

            # Если мы внутри блока ACL (строки начинаются с permit или deny)
            if current_acl and (raw.lower().startswith('permit') or raw.lower().startswith('deny')):
                acls[current_acl].append(raw)

        return acls

    def parse_all_nat_rules(self):
        rules = []

        static_pat = re.compile(r'^\s*(ip\s+nat\s+inside\s+source\s+static\s.+)', re.IGNORECASE)
        overload_pat = re.compile(r'^\s*(ip\s+nat\s+inside\s+source\s+list\s+([^\s]+).*)', re.IGNORECASE)
        pool_pat = re.compile(r'^\s*(ip\s+nat\s+pool\s.+)', re.IGNORECASE)

        for line in self.lines:
            raw = line.strip()
            if not raw or raw.startswith('!'):
                continue

            nat_type = "Unknown"
            acl_name = None

            if static_pat.match(raw):
                nat_type = "Static NAT/PAT"
            elif overload_match := overload_pat.match(raw):
                nat_type = "Dynamic NAT/PAT (Overload)"
                acl_name = overload_match.group(2)  # Имя ACL, например kspd_to_acs
            elif pool_pat.match(raw):
                nat_type = "NAT Pool"
            else:
                continue

            # Подтягиваем строки связанного ACL, если он есть
            acl_lines = self.access_lists.get(acl_name, []) if acl_name else []

            rules.append({
                "nat_type": nat_type,
                "real_interface": "inside",  # Фиксировано для IOS
                "mapped_interface": "outside",  # Фиксировано для IOS
                "raw_line": raw,
                "acl_name": acl_name,
                "acl_lines": acl_lines  # Распакованное содержимое ACL
            })

        return rules

    def rule_matches_query(self, rule, query: str) -> bool:
        """Интеллектуальный поиск по строке NAT и содержимому связанного ACL (с поддержкой подсетей)"""
        if not query or query.lower() == "any":
            return True

        q = query.strip().lower()
        raw_line = rule["raw_line"].lower()

        # 1. Прямое вхождение в саму строку NAT (например, поиск по IP интерфейса или названию ACL)
        if q in raw_line:
            return True

        # 2. Проверка по содержимому связанного ACL (если оно есть)
        acl_lines = rule.get("acl_lines", [])
        for acl_line in acl_lines:
            acl_lower = acl_line.lower()

            # Текстовое вхождение (например, имя хоста или часть строки)
            if q in acl_lower:
                return True

            # Интеллектуальная проверка IP-адресов и подсетей через ipaddress
            if self._ip_matches_acl_line(q, acl_line):
                return True

        return False

    def _ip_matches_acl_line(self, query_ip_str: str, acl_line: str) -> bool:
        """Проверяет, попадает ли искомый IP/подсеть в правило ACL"""
        try:
            # Превращаем запрос в объект сети (например, '10.191.224.9' или '10.191.224.0/24')
            query_net = ipaddress.ip_network(query_ip_str, strict=False)
        except ValueError:
            return False  # Если запрос не является валидным IP/сетью

        # Ищем все IP-адреса и маски/сети внутри строки ACL (например, хост 10.168.3.62 или сеть 10.191.224.0 0.0.3.255)
        # В IOS маски часто пишутся через wildcard (например, 0.0.3.255)
        words = acl_line.split()

        # Простой проход по словам в поисках IP
        for i, word in enumerate(words):
            if word == "host" and i + 1 < len(words):
                try:
                    host_ip = ipaddress.ip_address(words[i + 1])
                    if host_ip in query_net or query_net.overlaps(ipaddress.ip_network(str(host_ip))):
                        return True
                except ValueError:
                    continue
            else:
                try:
                    # Пробуем распарсить слово как стандартный IP
                    ip_obj = ipaddress.ip_address(word)

                    # Проверяем следующее слово на предмет wildcard-маски Cisco (например, 0.0.3.255)
                    net_obj = None
                    if i + 1 < len(words):
                        next_word = words[i + 1]
                        # Проверяем, похоже ли следующее слово на маску (содержит точки)
                        if "." in next_word and not next_word.startswith("eq") and not next_word.startswith("range"):
                            try:
                                # Конвертируем wildcard Cisco в CIDR маску (инвертируем биты или используем как есть, если это обычная маска)
                                # Для простоты вычисления пересечения сетей:
                                wildcard_bytes = [255 - int(b) for b in next_word.split('.')]
                                cidr_mask = sum(bin(b).count('1') for b in wildcard_bytes)
                                net_obj = ipaddress.ip_network(f"{word}/{cidr_mask}", strict=False)
                            except Exception:
                                pass

                    if not net_obj:
                        net_obj = ipaddress.ip_network(str(ip_obj), strict=False)

                    # Проверяем пересечение сетей или вхождение
                    if query_net.overlaps(net_obj):
                        return True
                except ValueError:
                    continue

        return False



class CiscoIOSXE_NAT_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        self.access_lists = self._parse_access_lists()
        self.route_maps = self._parse_route_maps()
        self.pools = self._parse_pools()  # Сохраняем пулы NAT

    def _parse_access_lists(self):
        acls = {}
        current_acl = None
        named_acl_pat = re.compile(r'^\s*ip\s+access-list\s+(?:extended|standard)\s+([^\s]+)', re.IGNORECASE)
        numbered_acl_pat = re.compile(r'^\s*access-list\s+(\d+)\s+(permit|deny)\s+(.+)', re.IGNORECASE)

        for line in self.lines:
            raw = line.strip()
            if not raw or raw.startswith('!'):
                continue
            named_match = named_acl_pat.match(raw)
            if named_match:
                current_acl = named_match.group(1)
                acls[current_acl] = []
                continue
            if current_acl and (raw.lower().startswith('permit') or raw.lower().startswith('deny')):
                acls[current_acl].append(raw)
                continue
            num_match = numbered_acl_pat.match(raw)
            if num_match:
                acl_num = num_match.group(1)
                if acl_num not in acls:
                    acls[acl_num] = []
                acls[acl_num].append(raw)
                current_acl = None
        return acls

    def _parse_route_maps(self):
        rmaps = {}
        current_rm = None
        rm_pat = re.compile(r'^\s*route-map\s+([^\s]+)', re.IGNORECASE)
        match_acl_pat = re.compile(r'^\s*match\s+ip\s+address\s+(?:acl-|access-list\s+)?([^\s]+)', re.IGNORECASE)

        for line in self.lines:
            raw = line.strip()
            rm_match = rm_pat.match(raw)
            if rm_match:
                current_rm = rm_match.group(1)
                rmaps[current_rm] = []
                continue
            if current_rm:
                match_m = match_acl_pat.match(raw)
                if match_m:
                    rmaps[current_rm].append(match_m.group(1))
        return rmaps

    def _parse_pools(self):
        """Извлекает диапазоны IP-адресов из ip nat pool"""
        pools = {}
        pool_pat = re.compile(r'^\s*ip\s+nat\s+pool\s+([^\s]+)\s+([^\s]+)\s+([^\s]+)', re.IGNORECASE)
        for line in self.lines:
            match = pool_pat.match(line.strip())
            if match:
                p_name = match.group(1)
                try:
                    start_ip = ipaddress.ip_address(match.group(2))
                    end_ip = ipaddress.ip_address(match.group(3))
                    pools[p_name] = (start_ip, end_ip)
                except ValueError:
                    pass
        return pools

    def parse_all_nat_rules(self):
        rules = []
        static_in_pat = re.compile(r'^\s*(ip\s+nat\s+inside\s+source\s+static\s.+)', re.IGNORECASE)
        static_out_pat = re.compile(r'^\s*(ip\s+nat\s+outside\s+source\s+static\s.+)', re.IGNORECASE)
        routemap_pat = re.compile(r'^\s*(ip\s+nat\s+inside\s+source\s+route-map\s+([^\s]+).*)', re.IGNORECASE)
        list_pat = re.compile(r'^\s*(ip\s+nat\s+inside\s+source\s+list\s+([^\s]+).*)', re.IGNORECASE)

        for line in self.lines:
            raw = line.strip()
            if not raw or raw.startswith('!'):
                continue
            if raw.startswith('p nat'):
                raw = 'ip ' + raw

            if raw.lower().startswith('ip nat pool'):
                continue  # Пулы не выводим как отдельные правила, но они сохранены в self.pools

            nat_type = "Unknown"
            linked_acl_names = []
            used_pool_name = None
            real_iface = "inside"
            mapped_iface = "outside"

            if static_in_pat.match(raw):
                # Проверяем наличие TCP/UDP портов в строке
                if " tcp " in raw.lower() or " udp " in raw.lower():
                    nat_type = "Static Inside NAT/PAT"
                else:
                    nat_type = "Static Inside NAT"
            elif static_out_pat.match(raw):
                if " tcp " in raw.lower() or " udp " in raw.lower():
                    nat_type = "Static Outside NAT/PAT"
                else:
                    nat_type = "Static Outside NAT"
                real_iface = "outside"
                mapped_iface = "inside"
            elif rm_match := routemap_pat.match(raw):
                nat_type = "Dynamic NAT (Route-Map)"
                rm_name = rm_match.group(2)
                linked_acl_names.extend(self.route_maps.get(rm_name, []))
                # Ищем имя пула в строке правила
                for p_name in self.pools:
                    if f"pool {p_name}".lower() in raw.lower():
                        used_pool_name = p_name
                        break
            elif list_match := list_pat.match(raw):
                nat_type = "Dynamic NAT/PAT (List/Overload)"
                acl_ref = list_match.group(2)
                linked_acl_names.append(acl_ref)
                for p_name in self.pools:
                    if f"pool {p_name}".lower() in raw.lower():
                        used_pool_name = p_name
                        break
            else:
                continue

            all_acl_lines = []
            for acl_name in linked_acl_names:
                if acl_name in self.access_lists:
                    all_acl_lines.extend(self.access_lists[acl_name])

            rules.append({
                "nat_type": nat_type,
                "real_interface": real_iface,
                "mapped_interface": mapped_iface,
                "raw_line": raw,
                "acl_lines": all_acl_lines,
                "used_pool": used_pool_name
            })

        return rules

    def rule_matches_query(self, rule, query: str) -> bool:
        if not query or query.lower() == "any":
            return True

        q = query.strip().lower()
        raw_line = rule["raw_line"].lower()

        # 1. Текстовое вхождение
        if q in raw_line:
            return True

        # 2. Интеллектуальная проверка IP / подсетей прямо в строке NAT (для Static NAT и др.)
        if self._line_contains_matching_ip(query, rule["raw_line"]):
            return True

        # 3. Проверка по связанному пулу (если правило использует пул и запрашиваемый IP/подсеть в него входит)
        if rule.get("used_pool") and rule["used_pool"] in self.pools:
            start_ip, end_ip = self.pools[rule["used_pool"]]
            if self._query_overlaps_ip_range(query, start_ip, end_ip):
                return True

        # 4. Проверка по содержимому связанных ACL
        acl_lines = rule.get("acl_lines", [])
        for acl_line in acl_lines:
            if q in acl_line.lower():
                return True
            if self._ip_matches_acl_line(query, acl_line):
                return True

        return False

    def _line_contains_matching_ip(self, query_str: str, line_str: str) -> bool:
        """Проверяет, пересекается ли запрашиваемая сеть/IP с любым IP-адресом, найденным в строке NAT"""
        try:
            query_net = ipaddress.ip_network(query_str, strict=False)
        except ValueError:
            return False

        words = line_str.split()
        for word in words:
            try:
                ip_obj = ipaddress.ip_address(word)
                ip_net = ipaddress.ip_network(str(ip_obj), strict=False)
                if query_net.overlaps(ip_net):
                    return True
            except ValueError:
                continue
        return False

    def _query_overlaps_ip_range(self, query_str: str, start_ip, end_ip) -> bool:
        """Проверяет, попадает ли диапазон пула под запрашиваемую сеть/IP"""
        try:
            query_net = ipaddress.ip_network(query_str, strict=False)
            curr = int(start_ip)
            end_val = int(end_ip)
            while curr <= end_val:
                ip_obj = ipaddress.ip_address(curr)
                ip_net = ipaddress.ip_network(str(ip_obj), strict=False)
                if query_net.overlaps(ip_net):
                    return True
                curr += 1
        except Exception:
            pass
        return False

    def _ip_matches_acl_line(self, query_ip_str: str, acl_line: str) -> bool:
        try:
            query_net = ipaddress.ip_network(query_ip_str, strict=False)
        except ValueError:
            return False

        words = acl_line.split()
        for i, word in enumerate(words):
            if word == "host" and i + 1 < len(words):
                try:
                    host_ip = ipaddress.ip_address(words[i + 1])
                    if query_net.overlaps(ipaddress.ip_network(str(host_ip))):
                        return True
                except ValueError:
                    continue
            else:
                try:
                    ip_obj = ipaddress.ip_address(word)
                    net_obj = None
                    if i + 1 < len(words):
                        next_word = words[i + 1]
                        if "." in next_word and not next_word.startswith("eq") and not next_word.startswith("range"):
                            try:
                                wildcard_bytes = [255 - int(b) for b in next_word.split('.')]
                                cidr_mask = sum(bin(b).count('1') for b in wildcard_bytes)
                                net_obj = ipaddress.ip_network(f"{word}/{cidr_mask}", strict=False)
                            except Exception:
                                pass

                    if not net_obj:
                        net_obj = ipaddress.ip_network(str(ip_obj), strict=False)

                    if query_net.overlaps(net_obj):
                        return True
                except ValueError:
                    continue
        return False


class CiscoFXOS_NAT_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        self.all_objects = self._parse_all_object_networks()
        self.object_groups = self._parse_object_groups()

    def _parse_all_object_networks(self):
        """Сбор одиночных объектов сети (как в ASA) для поддержки интеллектуального поиска"""
        objects = {}
        i = 0
        while i < len(self.lines):
            line = self.lines[i].strip()
            if line.startswith("object network"):
                parts = line.split()
                if len(parts) >= 3:
                    name = parts[2]
                    obj_items = []
                    j = i + 1
                    while j < len(self.lines) and self.lines[j].startswith(" "):
                        sub_line = self.lines[j].strip()
                        sub_parts = sub_line.split()
                        if sub_parts:
                            sub_cmd = sub_parts[0]
                            if sub_cmd == "host" and len(sub_parts) >= 2:
                                try:
                                    net = ipaddress.ip_network(f"{sub_parts[1]}/32", strict=False)
                                    obj_items.append(net)
                                except ValueError:
                                    pass
                            elif sub_cmd == "subnet" and len(sub_parts) >= 3:
                                try:
                                    net = ipaddress.IPv4Network((sub_parts[1], sub_parts[2]), strict=False)
                                    obj_items.append(net)
                                except ValueError:
                                    pass
                        j += 1
                    if obj_items:
                        objects[name] = obj_items
                    i = j - 1
            i += 1
        return objects

    def _parse_object_groups(self):
        """Сбор групп объектов сети (object-group network)"""
        ogroups = {}
        curr_og = None
        og_pat = re.compile(r'^\s*object-group\s+network\s+([^\s]+)', re.IGNORECASE)
        net_obj_pat = re.compile(r'^\s*network-object\s+(?:host\s+)?([^\s]+)(?:\s+([^\s]+))?', re.IGNORECASE)

        for line in self.lines:
            raw = line.strip()
            if og_m := og_pat.match(raw):
                curr_og = og_m.group(1)
                ogroups[curr_og] = []
                continue

            if curr_og:
                if net_m := net_obj_pat.match(raw):
                    ip_or_net = net_m.group(1)
                    mask = net_m.group(2)
                    try:
                        if mask:
                            net_str = f"{ip_or_net}/{mask}"
                            ogroups[curr_og].append(ipaddress.ip_network(net_str, strict=False))
                        else:
                            ip_obj = ipaddress.ip_address(ip_or_net)
                            ogroups[curr_og].append(ipaddress.ip_network(str(ip_obj), strict=False))
                    except ValueError:
                        pass
        return ogroups

    def _determine_detailed_type(self, line_str):
        """Строгое разделение на Standard NAT и Twice NAT с унифицированным форматом"""
        line_lower = line_str.lower()

        has_source = "source" in line_lower
        has_destination = "destination" in line_lower
        has_after_auto = "after-auto" in line_lower

        # Полноценный Twice NAT только если задействованы оба направления (source + destination)
        is_twice = has_source and has_destination

        if not is_twice:
            # Это Standard NAT (односторонний)
            base_type = "Standard NAT"
            if "source static" in line_lower:
                base_type = "Standard NAT (Static Source)"
            elif "source dynamic" in line_lower:
                base_type = "Standard NAT (Dynamic Source)"
            elif "dynamic" in line_lower:
                base_type = "Standard NAT (Dynamic Interface)"

            # Добавляем пометку after-auto, если она есть, но тип оставляем Standard
            if has_after_auto:
                base_type += " (After-Auto)"
            return base_type
        else:
            # Это настоящий Twice NAT (с destination)
            src_type = "Static Source" if "source static" in line_lower else (
                "Dynamic Source" if "source dynamic" in line_lower else None)
            dst_type = "Static Destination" if "destination static" in line_lower else (
                "Dynamic Destination" if "destination dynamic" in line_lower else None)

            sub_parts = [p for p in [src_type, dst_type] if p]
            base_type = f"Twice NAT ({' + '.join(sub_parts)})" if sub_parts else "Twice NAT"

            if has_after_auto:
                base_type += " (After-Auto)"
            return base_type
    def parse_all_nat_rules(self):
        rules = []
        nat_pat = re.compile(r'^\s*nat\s*\(([^,]+),\s*([^\)]+)\)\s*(.*)', re.IGNORECASE)

        for idx, line in enumerate(self.lines):
            raw = line.strip()
            if not raw or raw.startswith('!'):
                continue

            match = nat_pat.match(raw)
            if not match:
                continue
            if re.search(r'\binactive\b', raw, re.IGNORECASE):
                continue

            real_iface = match.group(1).strip()
            mapped_iface = match.group(2).strip()

            # Собираем все упомянутые объекты/группы для поиска
            referenced_entities = []
            words = raw.split()
            for word in words:
                clean_w = word.strip('()[],;')
                if clean_w in self.all_objects or clean_w in self.object_groups:
                    referenced_entities.append(clean_w)

            rules.append({
                "line_number": idx + 1,
                "nat_type": self._determine_detailed_type(raw),
                "real_interface": real_iface,
                "mapped_interface": mapped_iface,
                "raw_line": raw,
                "referenced_entities": referenced_entities,
                "details": raw
            })

        return rules

    def rule_matches_query(self, rule, query_str):
        """Интеллектуальный поиск: текст, IP-адреса, подсети (с учетом объектов и групп объектов)"""
        if not query_str:
            return True

        query_lower = query_str.lower().strip()
        raw = rule.get("raw_line", "").lower()
        real_iface = rule.get("real_interface", "").lower()
        mapped_iface = rule.get("mapped_interface", "").lower()

        # 1. Поиск по IP / подсетям
        try:
            target_net = ipaddress.ip_network(query_lower, strict=False)

            # Проверяем связанные объекты сети
            for entity in rule.get("referenced_entities", []):
                if entity in self.all_objects:
                    for net in self.all_objects[entity]:
                        if target_net.overlaps(net) or target_net.subnet_of(net):
                            return True
                if entity in self.object_groups:
                    for net in self.object_groups[entity]:
                        if target_net.overlaps(net) or target_net.subnet_of(net):
                            return True

            # Проверяем IP в самой строке NAT
            for word in raw.split():
                clean_word = word.strip("()=,;")
                if clean_word in self.all_objects:
                    for net in self.all_objects[clean_word]:
                        if target_net.overlaps(net) or target_net.subnet_of(net):
                            return True
                try:
                    word_ip = ipaddress.ip_network(clean_word, strict=False)
                    if target_net.overlaps(word_ip):
                        return True
                except ValueError:
                    pass

            return False
        except ValueError:
            pass

        # 2. Обычный текстовый поиск
        if (query_lower == real_iface) or (query_lower == mapped_iface) or (query_lower in raw):
            return True

        return False


class Fortigate_NAT_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        self.services = self._parse_firewall_services()
        self.ippools = self._parse_firewall_ippools()

    def _parse_firewall_ippools(self):
        """Парсит пулы IP-адресов FortiOS (config firewall ippool)"""
        ippools = {}
        i = 0
        n = len(self.lines)

        while i < n:
            raw = self.lines[i].strip()
            if raw.startswith("config firewall ippool"):
                i += 1
                while i < n:
                    line = self.lines[i].strip()
                    if line.startswith("end"):
                        break
                    if line.startswith("edit"):
                        pool_name = line.split(maxsplit=1)[1].strip('"\'').lower()
                        start_ip = ""
                        end_ip = ""

                        j = i + 1
                        while j < n:
                            sub_line = self.lines[j].strip()
                            if sub_line == "next" or sub_line.startswith("edit") or sub_line.startswith("end"):
                                break
                            if sub_line.startswith("set startip"):
                                parts = sub_line.split()
                                if len(parts) > 2:
                                    start_ip = parts[2].strip('"\'')
                            if sub_line.startswith("set endip"):
                                parts = sub_line.split()
                                if len(parts) > 2:
                                    end_ip = parts[2].strip('"\'')
                            j += 1

                        ippools[pool_name] = {
                            "startip": start_ip,
                            "endip": end_ip or start_ip
                        }
                        i = j - 1
                    i += 1
            i += 1
        return ippools
    def _parse_firewall_services(self):
        """Парсит как кастомные сервисы, так и группы сервисов Fortinet"""
        services = {}
        service_groups = {}
        i = 0
        n = len(self.lines)

        while i < n:
            raw = self.lines[i].strip()

            # 1. Парсим кастомные сервисы
            if raw.startswith("config firewall service custom"):
                i += 1
                while i < n:
                    line = self.lines[i].strip()
                    if line.startswith("end"):
                        break
                    if line.startswith("edit"):
                        svc_name = line.split(maxsplit=1)[1].strip('"\'').lower()
                        svc_ports = {"tcp": [], "udp": []}

                        j = i + 1
                        while j < n:
                            sub_line = self.lines[j].strip()
                            if sub_line == "next" or sub_line.startswith("edit") or sub_line.startswith("end"):
                                break

                            # ИСПРАВЛЕНИЕ: берем порты начиная с индекса 2 (пропуская 'set' и 'tcp-portrange')
                            if "tcp-portrange" in sub_line.lower():
                                parts = sub_line.split()
                                if len(parts) > 2:
                                    svc_ports["tcp"].extend(parts[2:])

                            if "udp-portrange" in sub_line.lower():
                                parts = sub_line.split()
                                if len(parts) > 2:
                                    svc_ports["udp"].extend(parts[2:])

                            j += 1
                        services[svc_name] = svc_ports
                        i = j - 1
                    i += 1

            # 2. Парсим группы сервисов (service group)
            elif raw.startswith("config firewall service group"):
                i += 1
                while i < n:
                    line = self.lines[i].strip()
                    if line.startswith("end"):
                        break
                    if line.startswith("edit"):
                        group_name = line.split(maxsplit=1)[1].strip('"\'').lower()
                        members = []

                        j = i + 1
                        while j < n:
                            sub_line = self.lines[j].strip()
                            if sub_line == "next" or sub_line.startswith("edit") or sub_line.startswith("end"):
                                break
                            if "set member" in sub_line.lower():
                                members = [m.strip('"\'').lower() for m in sub_line.split()[2:]]
                            j += 1
                        service_groups[group_name] = members
                        i = j - 1
                    i += 1
            i += 1

        self.service_groups = service_groups
        return services
    def _get_service_ports(self, svc_name: str, visited=None):
        """Рекурсивно получает порты для сервиса или группы сервисов"""
        if visited is None:
            visited = set()
        svc_lower = svc_name.lower()
        if svc_lower in visited:
            return {"tcp": [], "udp": []}
        visited.add(svc_lower)

        combined = {"tcp": [], "udp": []}

        # Если это прямой кастомный сервис
        if svc_lower in self.services:
            for proto in ["tcp", "udp"]:
                combined[proto].extend(self.services[svc_lower][proto])

        # Если это группа сервисов, обходим ее участников рекурсивно
        elif svc_lower in self.service_groups:
            for member in self.service_groups[svc_lower]:
                sub_ports = self._get_service_ports(member, visited)
                combined["tcp"].extend(sub_ports["tcp"])
                combined["udp"].extend(sub_ports["udp"])

        return combined

    def parse_all_nat_rules(self):
        rules = []
        i = 0
        n = len(self.lines)

        while i < n:
            raw_line = self.lines[i].strip()

            # Добавили условие захвата config firewall policy
            if raw_line.startswith("config firewall vip") or \
                    raw_line.startswith("config firewall central-snat-map") or \
                    raw_line.startswith("config firewall policy"):

                section_type_base = raw_line.split()[-1]
                i += 1

                while i < n:
                    line = self.lines[i].strip()
                    if line.startswith("end"):
                        break

                    if line.startswith("edit"):
                        block_lines = [line]
                        is_disabled = False
                        has_nat_disabled = False

                        j = i + 1
                        while j < n:
                            sub_line = self.lines[j].strip()
                            if sub_line == "next" or sub_line.startswith("edit") or sub_line.startswith("end"):
                                break
                            # if sub_line.startswith("set status disable"):
                            #     is_disabled = True


                            if sub_line.startswith("set status disable"):
                                is_disabled = True
                            if sub_line.startswith("set nat disable"):
                                has_nat_disabled = True

                            if "set uuid" in sub_line.lower():
                                j += 1
                                continue

                            block_lines.append(sub_line)
                            j += 1
                        if not is_disabled and not has_nat_disabled and len(block_lines) > 1:
                        # if not is_disabled and len(block_lines) > 1:
                            block_text = "\n".join(block_lines)

                            if section_type_base == "vip":
                                if "portforward enable" in block_text.lower():
                                    nat_type = "Fortinet VIP (Port Forwarding / DNAT)"
                                else:
                                    nat_type = "Fortinet VIP (Static DNAT)"
                                real_iface = "outside"
                                mapped_iface = "inside"
                            elif section_type_base == "central-snat-map":
                                nat_type = "Fortinet Central SNAT"
                                real_iface = "inside"
                                mapped_iface = "outside"
                            elif section_type_base == "policy":
                                # Проверяем, включен ли SNAT в обычной политике
                                if "nat-ippool" in block_text.lower() or "nat enable" in block_text.lower():
                                    nat_type = "Fortinet Firewall Policy (SNAT)"
                                    real_iface = "inside"
                                    mapped_iface = "outside"
                                else:
                                    i = j - 1
                                    continue  # Пропускаем политики без NAT
                            else:
                                nat_type = "Fortinet NAT Rule"
                                real_iface = "inside"
                                mapped_iface = "outside"

                            rules.append({
                                "line_number": i + 1,
                                "nat_type": nat_type,
                                "real_interface": real_iface,
                                "mapped_interface": mapped_iface,
                                "raw_line": block_text,
                                "details": block_text
                            })

                        i = j - 1
                    i += 1
            i += 1

        return rules
    def rule_matches_query(self, rule, query_str: str) -> bool:
        """Интеллектуальный поиск: игнорируем комментарии, проверяем только реальные параметры"""
        if not query_str or query_str.lower() == "any":
            return True

        query_lower = query_str.lower().strip()
        raw_lines = rule.get("raw_line", "").splitlines()

        # Исключаем строки с комментариями из анализа для поиска по портам и IP
        clean_lines = [line for line in raw_lines if not line.strip().startswith("set comment")]
        clean_block_text = "\n".join(clean_lines).lower()

        # 1. Проверяем запрос по порту (tcp/..., udp/... или точный порт)
        is_port_query = False
        target_proto = None
        target_port = None

        if "/" in query_lower and not any(c in query_lower for c in ". "):
            parts = query_lower.split("/")
            if len(parts) == 2 and parts[0] in ["tcp", "udp"] and parts[1].isdigit():
                target_proto = parts[0]
                target_port = int(parts[1])
                is_port_query = True
        elif query_lower.isdigit():
            target_port = int(query_lower)
            is_port_query = True

        if is_port_query:
            words = clean_block_text.replace('"', ' ').replace("'", ' ').split()
            match_found = False

            # Проверяем сервисы и группы сервисов (без учета комментариев!)
            for word in words:
                if word in self.services or word in self.service_groups:
                    svc_data = self._get_service_ports(word)
                    for proto, ranges in svc_data.items():
                        if target_proto and proto != target_proto:
                            continue
                        for r in ranges:
                            if self._port_in_range(target_port, r):
                                match_found = True
                                break
                    if match_found:
                        break

            # Проверяем явные поля портов в правиле (extport / mappedport)
            if not match_found:
                port_keywords = ["extport", "mappedport", "portforward"]
                for i, word in enumerate(words):
                    if any(kw in words[max(0, i - 2):i + 1] for kw in port_keywords):
                        if word.isdigit() and int(word) == target_port:
                            match_found = True
                            break

            return match_found

        # 2. Проверка по IP / подсетям (тоже по очищенному тексту без комментариев)
            # 2. Проверка по IP / подсетям (тоже по очищенному тексту без комментариев)
        try:
                target_net = ipaddress.ip_network(query_lower, strict=False)
                words = clean_block_text.replace('"', ' ').replace("'", ' ').split()

                # Прямая проверка вхождения IP в тексте правила
                for word in words:
                    try:
                        word_net = ipaddress.ip_network(word, strict=False)
                        if target_net.overlaps(word_net):
                            return True
                    except ValueError:
                        continue

                # Проверка через привязанные IP-пулы (ippool)
                for word in words:
                    if word in self.ippools:
                        pool = self.ippools[word]
                        try:
                            p_start = ipaddress.ip_address(pool["startip"])
                            p_end = ipaddress.ip_address(pool["endip"])
                            if p_start <= target_net.network_address <= p_end or \
                                    p_start <= target_net.broadcast_address <= p_end:
                                return True
                        except Exception:
                            pass

                return False
        except ValueError:
                pass

        # 3. Общий текстовый поиск (для имен объектов, интерфейсов и т.д.)
        if query_lower in clean_block_text:
            return True

        return False
    def _port_in_range(self, port: int, range_str: str) -> bool:
        """Проверяет, входит ли порт в диапазон или список (поддерживает '53', '80-90', '7003')"""
        try:
            if "-" in range_str:
                p_start, p_end = map(int, range_str.split("-"))
                return p_start <= port <= p_end
            else:
                return int(range_str) == port
        except ValueError:
            return False


class Juniper_NAT_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        self.pools = self._parse_juniper_pools()

    def _parse_juniper_pools(self):
        """Парсит пулы Juniper (source/destination pools) для использования в поиске, но не выводит их как правила"""
        pools = {}
        curr_pool = None
        i = 0
        n = len(self.lines)

        while i < n:
            line = self.lines[i].strip()
            # Ищем объявления pool имя_пула {
            if line.startswith("pool ") and line.endswith("{"):
                curr_pool = line.split()[1]
                pools[curr_pool] = []
                i += 1
                brace_count = 1
                while i < n and brace_count > 0:
                    sub_line = self.lines[i].strip()
                    if "{" in sub_line:
                        brace_count += sub_line.count("{")
                    if "}" in sub_line:
                        brace_count -= sub_line.count("}")
                        if brace_count <= 0:
                            break

                    # Ищем IP-адреса внутри адресов пула
                    parts = sub_line.replace(";", "").split()
                    for p in parts:
                        try:
                            net = ipaddress.ip_network(p, strict=False)
                            pools[curr_pool].append(net)
                        except ValueError:
                            pass
                    i += 1
            i += 1
        return pools

    def parse_all_nat_rules(self):
        """Парсит rule-set и отдельные правила NAT в Juniper, исключая отключенные (off) и проставляя PAT"""
        rules = []
        i = 0
        n = len(self.lines)

        current_rule_set = None
        rule_set_from = "inside"
        rule_set_to = "outside"

        while i < n:
            line = self.lines[i].strip()

            # Отслеживаем rule-set
            if line.startswith("rule-set ") and line.endswith("{"):
                current_rule_set = line.split()[1]
                rule_set_from = "inside"
                rule_set_to = "outside"
                i += 1
                brace_count = 1

                # Парсим содержимое rule-set
                while i < n and brace_count > 0:
                    sub_line = self.lines[i].strip()

                    if sub_line.startswith("from "):
                        rule_set_from = sub_line.replace("from", "").replace(";", "").strip()
                    elif sub_line.startswith("to "):
                        rule_set_to = sub_line.replace("to", "").replace(";", "").strip()

                    if "{" in sub_line:
                        brace_count += sub_line.count("{")
                    if "}" in sub_line:
                        brace_count -= sub_line.count("}")
                        if brace_count <= 0:
                            break

                    # Находим отдельное правило внутри rule-set: rule имя_правила {
                    if sub_line.startswith("rule ") and sub_line.endswith("{"):
                        rule_name = sub_line.split()[1]
                        rule_block_lines = [sub_line]

                        r_idx = i + 1
                        r_brace = 1
                        while r_idx < n and r_brace > 0:
                            r_line = self.lines[r_idx].strip()
                            if "{" in r_line:
                                r_brace += r_line.count("{")
                            if "}" in r_line:
                                r_brace -= r_line.count("}")
                                if r_brace <= 0:
                                    rule_block_lines.append(r_line)
                                    break
                            rule_block_lines.append(r_line)
                            r_idx += 1

                        block_text = "\n".join(rule_block_lines)
                        block_lower = block_text.lower()

                        # ПРАВКА 1: Проверяем наличие source-nat { off; } — если есть, игнорируем правило
                        if "off;" in block_lower:
                            i = r_idx
                            continue

                        # Проверяем наличие работы с портами для определения PAT
                        has_pat = "destination-port" in block_lower or "source-port" in block_lower

                        # ПРАВКА 2: Динамическое именование типов NAT с учетом PAT
                        if "destination-nat" in block_lower:
                            nat_type = "Juniper Destination NAT/PAT" if has_pat else "Juniper Destination NAT"
                            real_interface = "outside"
                            mapped_interface = "inside"
                        elif "source-nat" in block_lower:
                            nat_type = "Juniper Source NAT/PAT" if has_pat else "Juniper Source NAT"
                            real_interface = "inside"
                            mapped_interface = "outside"
                        elif "static-nat" in block_lower:
                            nat_type = "Juniper Static NAT/PAT" if has_pat else "Juniper Static NAT"
                            real_interface = "outside"
                            mapped_interface = "inside"
                        else:
                            nat_type = "Juniper NAT Rule/PAT" if has_pat else "Juniper NAT Rule"
                            real_interface = rule_set_from
                            mapped_interface = rule_set_to

                        rules.append({
                            "line_number": i + 1,
                            "nat_type": nat_type,
                            "real_interface": real_interface,
                            "mapped_interface": mapped_interface,
                            "raw_line": block_text,
                            "details": block_text
                        })

                        i = r_idx
                    i += 1
            i += 1

        return rules

    def rule_matches_query(self, rule, query_str: str) -> bool:
        """Интеллектуальный поиск для Juniper (текст, подсети/IP с учетом пулов, порты)"""
        if not query_str or query_str.lower() == "any":
            return True

        query_lower = query_str.lower().strip()
        block_text = rule.get("raw_line", "").lower()

        # 1. Поиск по портам (например, tcp/3389 или просто 3389)
        is_port_query = False
        target_proto = None
        target_port = None

        if "/" in query_lower and not any(c in query_lower for c in ". "):
            parts = query_lower.split("/")
            if len(parts) == 2 and parts[0] in ["tcp", "udp"] and parts[1].isdigit():
                target_proto = parts[0]
                target_port = int(parts[1])
                is_port_query = True
        elif query_lower.isdigit():
            target_port = int(query_lower)
            is_port_query = True

        if is_port_query:
            if target_proto and target_proto not in block_text:
                return False

            words = block_text.replace('[', ' ').replace(']', ' ').replace(';', ' ').split()
            for word in words:
                if word.isdigit() and int(word) == target_port:
                    return True
            return False

        # 2. Поиск по IP / подсетям (включая проверку через упомянутые пулы)
        try:
            target_net = ipaddress.ip_network(query_lower, strict=False)

            for pool_name, nets in self.pools.items():
                if pool_name.lower() in block_text:
                    for net in nets:
                        if target_net.overlaps(net):
                            return True

            words = block_text.replace('[', ' ').replace(']', ' ').replace(';', ' ').split()
            for word in words:
                try:
                    word_net = ipaddress.ip_network(word, strict=False)
                    if target_net.overlaps(word_net):
                        return True
                except ValueError:
                    pass
            return False
        except ValueError:
            pass

        # 3. Общий текстовый поиск
        if query_lower in block_text:
            return True

        return False


class Huawei_NAT_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()

    def parse_all_nat_rules(self):
        rules = []
        i = 0
        n = len(self.lines)

        while i < n:
            raw_line = self.lines[i].strip()

            # Пропускаем пустые строки, комментарии и заведомо нерелевантный системный мусор
            if not raw_line or raw_line.startswith('#') or \
                    raw_line.startswith("ip route-static") or \
                    raw_line.startswith("proxy-policy") or \
                    raw_line.startswith("pcp-policy") or \
                    raw_line.startswith("firewall zone") or \
                    raw_line == "aaa" or \
                    raw_line.startswith("ikev") or raw_line.startswith("ipsec"):
                i += 1
                continue

            # 1. Каждая команда "nat server" — это самостоятельное правило DNAT
            if raw_line.startswith("nat server"):
                rules.append({
                    "line_number": i + 1,
                    "nat_type": "Huawei NAT Server (DNAT)",
                    "real_interface": "outside",
                    "mapped_interface": "inside",
                    "raw_line": raw_line,
                    "details": raw_line
                })
                i += 1
                continue

            # 2. Обработка правил политик NAT (rule name ...)
            if raw_line.startswith("rule name"):
                rule_lines = [raw_line]
                is_disabled = False
                has_nat_action = False

                src_zone = "inside"
                dst_zone = "outside"

                j = i + 1
                while j < n:
                    sub_line = self.lines[j].strip()

                    # Если встретили границу следующего правила, пустую строку или блок — останавливаемся
                    if sub_line.startswith("rule name") or sub_line.startswith("#") or \
                            sub_line.startswith("nat server") or sub_line.startswith("interface") or \
                            sub_line.startswith("ip route-static"):
                        break

                    if sub_line == "disable":
                        is_disabled = True

                    if sub_line.startswith("source-zone"):
                        parts = sub_line.split()
                        if len(parts) > 1:
                            src_zone = parts[1]

                    if sub_line.startswith("destination-zone"):
                        parts = sub_line.split()
                        if len(parts) > 1:
                            dst_zone = parts[1]

                    if "action nat" in sub_line:
                        has_nat_action = True

                    rule_lines.append(sub_line)
                    j += 1

                block_text = "\n".join(rule_lines)

                # Учитываем только активные правила, у которых есть реальный NAT (action nat ...)
                if not is_disabled and has_nat_action:
                    if "easy-ip" in block_text:
                        nat_type = "Huawei NAT (Easy IP / SNAT)"
                    elif "address-group" in block_text:
                        nat_type = "Huawei NAT (Address Group / SNAT)"
                    else:
                        nat_type = "Huawei NAT Policy"

                    rules.append({
                        "line_number": i + 1,
                        "nat_type": nat_type,
                        "real_interface": src_zone,
                        "mapped_interface": dst_zone,
                        "raw_line": block_text,
                        "details": block_text
                    })

                i = j - 1
            i += 1

        return rules

    def rule_matches_query(self, rule, query_str: str) -> bool:
        """Интеллектуальный поиск для Huawei (текст, IP с масками, порты)"""
        if not query_str or query_str.lower() == "any":
            return True

        query_lower = query_str.lower().strip()
        block_text = rule.get("raw_line", "").lower()

        # 1. Текстовый поиск (если не порт и не IP)
        if "/" not in query_lower and not query_lower.isdigit():
            if query_lower in block_text:
                return True

        # 2. Поиск по порту
        is_port_query = False
        target_port = None
        if "/" in query_lower and not any(c in query_lower for c in ". "):
            parts = query_lower.split("/")
            if len(parts) == 2 and parts[1].isdigit():
                target_port = int(parts[1])
                is_port_query = True
        elif query_lower.isdigit():
            target_port = int(query_lower)
            is_port_query = True

        if is_port_query:
            words = block_text.replace(";", "").split()
            for w in words:
                if w.isdigit() and int(w) == target_port:
                    return True
            return False

        # 3. Поиск по IP / подсетям (с учетом масок Huawei вида ip mask)
        try:
            target_net = ipaddress.ip_network(query_lower, strict=False)
            tokens = block_text.replace("mask", "").split()
            i = 0
            while i < len(tokens):
                token = tokens[i]
                try:
                    net = ipaddress.ip_network(token, strict=False)
                    if target_net.overlaps(net):
                        return True
                except ValueError:
                    if i + 1 < len(tokens):
                        try:
                            masked_str = f"{token}/{tokens[i + 1]}"
                            net = ipaddress.ip_network(masked_str, strict=False)
                            if target_net.overlaps(net):
                                return True
                        except ValueError:
                            pass
                i += 1
            return False
        except ValueError:
            pass

        return False


class Eltex_NAT_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        self.net_objects, self.net_groups = self._parse_eltex_objects()
        self.pools = self._parse_eltex_pools()

    def _parse_eltex_objects(self):
        """Парсит многострочные сетевые объекты и группы объектов Eltex ESR"""
        objects = {}
        groups = {}
        i = 0
        n = len(self.lines)

        while i < n:
            line = self.lines[i].strip()
            if line.startswith("object-group network"):
                parts = line.split()
                if len(parts) >= 3:
                    obj_name = parts[2].lower()  # Приводим к lower для точного поиска
                elif len(parts) == 2:
                    obj_name = parts[1].lower()
                else:
                    i += 1
                    continue

                nets = []
                tokens = line.replace(";", "").split()
                for idx, t in enumerate(tokens):
                    if t in ["ip", "prefix"] and idx + 1 < len(tokens):
                        try:
                            net = ipaddress.ip_network(tokens[idx + 1], strict=False)
                            nets.append(net)
                        except ValueError:
                            pass

                # Читаем тело объекта до 'exit' или следующего блока
                j = i + 1
                while j < n:
                    sub_line = self.lines[j].strip()
                    if sub_line == "exit" or sub_line.startswith("object-group") or sub_line.startswith("nat source"):
                        break

                    sub_tokens = sub_line.replace(";", "").split()
                    for idx, t in enumerate(sub_tokens):
                        if t in ["ip", "prefix"] and idx + 1 < len(sub_tokens):
                            try:
                                net = ipaddress.ip_network(sub_tokens[idx + 1], strict=False)
                                nets.append(net)
                            except ValueError:
                                pass
                    j += 1

                if nets:
                    objects[obj_name] = nets
                    groups[obj_name] = nets
                i = j
            i += 1
        return objects, groups

    def _parse_eltex_pools(self):
        """Парсит пулы nat source"""
        pools = {}
        curr_pool = None
        in_nat_source = False

        for line in self.lines:
            line_str = line.strip()
            if line_str.startswith("nat source"):
                in_nat_source = True
                continue
            if in_nat_source and line_str == "exit" and not curr_pool:
                break

            if in_nat_source:
                if line_str.startswith("pool ") and "{" in line_str:
                    curr_pool = line_str.split()[1].lower()
                    pools[curr_pool] = []
                elif curr_pool:
                    if line_str == "}":
                        curr_pool = None
                    else:
                        parts = line_str.replace(";", "").split()
                        for p in parts:
                            try:
                                net = ipaddress.ip_network(p, strict=False)
                                pools[curr_pool].append(net)
                            except ValueError:
                                pass
        return pools

    def parse_all_nat_rules(self):
        """Надежный парсер правил nat source в Eltex ESR с исключением off-правил и учетом PAT"""
        rules = []
        i = 0
        n = len(self.lines)
        in_nat_source = False

        while i < n:
            line = self.lines[i].strip()

            if line.startswith("nat source"):
                in_nat_source = True
                i += 1
                continue

            if in_nat_source and line.startswith("rule "):
                rule_lines = [line]
                is_enabled = False

                j = i + 1
                while j < n:
                    sub_line = self.lines[j].strip()
                    if sub_line == "enable":
                        is_enabled = True
                    rule_lines.append(sub_line)
                    if sub_line == "exit":
                        break
                    j += 1

                block_text = "\n".join(rule_lines)
                block_lower = block_text.lower()

                # 1. Исключаем неактивные правила, со статусом disable или action source-nat off
                if not is_enabled or "disable" in block_lower or "action source-nat off" in block_lower:
                    i = j
                    continue

                # 2. Определяем наличие протокола (PAT)
                has_pat = "match protocol" in block_lower

                # 3. Формируем тип трансляции
                if "netmap" in block_lower:
                    base_type = "Eltex Source NAT (Netmap)"
                elif "interface" in block_lower:
                    base_type = "Eltex Source NAT (Interface / Overload)"
                else:
                    base_type = "Eltex Source NAT Rule"

                if has_pat:
                    nat_type = base_type.replace("Source NAT", "Source NAT/PAT")
                else:
                    nat_type = base_type

                rules.append({
                    "line_number": i + 1,
                    "nat_type": nat_type,
                    "real_interface": "inside",
                    "mapped_interface": "outside",
                    "raw_line": block_text,
                    "details": block_text
                })

                i = j
            i += 1

        return rules

    def rule_matches_query(self, rule, query_str: str) -> bool:
        """Интеллектуальный поиск для Eltex ESR с распаковкой объектов и подсетей"""
        if not query_str or query_str.lower() == "any":
            return True

        query_lower = query_str.lower().strip()
        block_text = rule.get("raw_line", "").lower()

        # 1. Поиск по порту
        if "/" not in query_lower and query_lower.isdigit():
            target_port = int(query_lower)
            words = block_text.replace(";", "").split()
            for w in words:
                if w.isdigit() and int(w) == target_port:
                    return True

        # 2. Поиск по IP / подсетям с распаковкой объектов, групп и пулов
        try:
            target_net = ipaddress.ip_network(query_lower, strict=False)
            words = block_text.replace(";", "").split()

            for word in words:
                if word in self.net_groups:
                    for net in self.net_groups[word]:
                        if target_net.overlaps(net):
                            return True
                if word in self.net_objects:
                    for net in self.net_objects[word]:
                        if target_net.overlaps(net):
                            return True
                if word in self.pools:
                    for net in self.pools[word]:
                        if target_net.overlaps(net):
                            return True

            for word in words:
                try:
                    net = ipaddress.ip_network(word, strict=False)
                    if target_net.overlaps(net):
                        return True
                except ValueError:
                    pass
            return False
        except ValueError:
            pass

        # 3. Общий текстовый поиск
        if query_lower in block_text:
            return True

        return False


class Cisco_PIX_NAT_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()

    def parse_all_nat_rules(self):
        """Парсит правила nat и static из конфигурации Cisco PIX"""
        rules = []

        for idx, line in enumerate(self.lines):
            line_str = line.strip()

            # Пропускаем комментарии и пустые строки
            if not line_str or line_str.startswith("!") or line_str.startswith(";"):
                continue

            # Ищем строки, начинающиеся с nat или static
            if line_str.startswith("nat ") or line_str.startswith("static "):
                block_lower = line_str.lower()

                # Классифицируем тип трансляции для интерфейса/представления
                if line_str.startswith("static"):
                    if "tcp" in block_lower or "udp" in block_lower:
                        nat_type = "Cisco PIX Static NAT/PAT (Port Forwarding)"
                    else:
                        nat_type = "Cisco PIX Static NAT"
                else:
                    if "access-list" in block_lower:
                        nat_type = "Cisco PIX Dynamic NAT (ACL)"
                    else:
                        nat_type = "Cisco PIX Dynamic NAT/PAT"

                rules.append({
                    "line_number": idx + 1,
                    "nat_type": nat_type,
                    "real_interface": self._extract_source_interface(line_str),
                    "mapped_interface": self._extract_destination_interface(line_str),
                    "raw_line": line_str,
                    "details": line_str
                })

        return rules

    def _extract_source_interface(self, line: str) -> str:
        """Извлекает исходный интерфейс из скобок, например nat (inside) -> inside"""
        match = re.search(r'\(([^,\)]+)', line)
        if match:
            return match.group(1).strip()
        return "unknown"

    def _extract_destination_interface(self, line: str) -> str:
        """Для static формата (dmz,inside) извлекает целевой интерфейс"""
        match = re.search(r'\(([^,]+),\s*([^\)]+)\)', line)
        if match:
            return match.group(2).strip()
        return "outside"

    def rule_matches_query(self, rule, query_str: str) -> bool:
        """Интеллектуальный поиск для Cisco PIX правил"""
        if not query_str or query_str.lower() == "any":
            return True

        query_lower = query_str.lower().strip()
        block_text = rule.get("raw_line", "").lower()

        # Поиск по подсетям, IP или ключевым словам в строке правила
        if query_lower in block_text:
            return True

        # Простой поиск по порту (если в запросе цифра)
        if query_lower.isdigit():
            if f" {query_lower} " in f" {block_text} ":
                return True

        return False
# class Eltex_NAT_Parser2:
#     def __init__(self, config_text: str):
#         self.config_text = config_text
#         self.lines = config_text.splitlines()
#         self.net_objects, self.net_groups = self._parse_eltex_objects()
#         self.pools = self._parse_eltex_pools()
#
#     def _parse_eltex_objects(self):
#         """Парсит многострочные сетевые объекты и группы объектов Eltex ESR"""
#         objects = {}
#         groups = {}
#         i = 0
#         n = len(self.lines)
#
#         while i < n:
#             line = self.lines[i].strip()
#             if line.startswith("object-group network"):
#                 parts = line.split()
#                 if len(parts) >= 3:
#                     obj_name = parts[2].lower()  # Приводим к lower для точного поиска
#                 elif len(parts) == 2:
#                     obj_name = parts[1].lower()
#                 else:
#                     i += 1
#                     continue
#
#                 nets = []
#                 tokens = line.replace(";", "").split()
#                 for idx, t in enumerate(tokens):
#                     if t in ["ip", "prefix"] and idx + 1 < len(tokens):
#                         try:
#                             net = ipaddress.ip_network(tokens[idx + 1], strict=False)
#                             nets.append(net)
#                         except ValueError:
#                             pass
#
#                 # Читаем тело объекта до 'exit' или следующего блока
#                 j = i + 1
#                 while j < n:
#                     sub_line = self.lines[j].strip()
#                     if sub_line == "exit" or sub_line.startswith("object-group") or sub_line.startswith("nat source"):
#                         break
#
#                     sub_tokens = sub_line.replace(";", "").split()
#                     for idx, t in enumerate(sub_tokens):
#                         if t in ["ip", "prefix"] and idx + 1 < len(sub_tokens):
#                             try:
#                                 net = ipaddress.ip_network(sub_tokens[idx + 1], strict=False)
#                                 nets.append(net)
#                             except ValueError:
#                                 pass
#                     j += 1
#
#                 if nets:
#                     objects[obj_name] = nets
#                     groups[obj_name] = nets
#                 i = j
#             i += 1
#         return objects, groups
#
#     def _parse_eltex_pools(self):
#         """Парсит пулы nat source"""
#         pools = {}
#         curr_pool = None
#         in_nat_source = False
#
#         for line in self.lines:
#             line_str = line.strip()
#             if line_str.startswith("nat source"):
#                 in_nat_source = True
#                 continue
#             if in_nat_source and line_str == "exit" and not curr_pool:
#                 break
#
#             if in_nat_source:
#                 if line_str.startswith("pool ") and "{" in line_str:
#                     curr_pool = line_str.split()[1].lower()
#                     pools[curr_pool] = []
#                 elif curr_pool:
#                     if line_str == "}":
#                         curr_pool = None
#                     else:
#                         parts = line_str.replace(";", "").split()
#                         for p in parts:
#                             try:
#                                 net = ipaddress.ip_network(p, strict=False)
#                                 pools[curr_pool].append(net)
#                             except ValueError:
#                                 pass
#         return pools
#
#     def parse_all_nat_rules(self):
#         """Надежный парсер правил nat source в Eltex ESR"""
#         rules = []
#         i = 0
#         n = len(self.lines)
#         in_nat_source = False
#
#         while i < n:
#             line = self.lines[i].strip()
#
#             if line.startswith("nat source"):
#                 in_nat_source = True
#                 i += 1
#                 continue
#
#             if in_nat_source and line.startswith("rule "):
#                 rule_lines = [line]
#                 is_enabled = False
#
#                 j = i + 1
#                 while j < n:
#                     sub_line = self.lines[j].strip()
#                     if sub_line == "enable":
#                         is_enabled = True
#                     rule_lines.append(sub_line)
#                     if sub_line == "exit":
#                         break
#                     j += 1
#
#                 block_text = "\n".join(rule_lines)
#                 block_lower = block_text.lower()
#
#                 # Учитываем только включенные правила без disable
#                 if is_enabled and "disable" not in block_lower:
#                     if "netmap" in block_lower:
#                         nat_type = "Eltex Source NAT (Netmap)"
#                     elif "off" in block_lower:
#                         nat_type = "Eltex Source NAT (Bypass / Off)"
#                     elif "interface" in block_lower:
#                         nat_type = "Eltex Source NAT (Interface / Overload)"
#                     else:
#                         nat_type = "Eltex Source NAT Rule"
#
#                     rules.append({
#                         "line_number": i + 1,
#                         "nat_type": nat_type,
#                         "real_interface": "inside",
#                         "mapped_interface": "outside",
#                         "raw_line": block_text,
#                         "details": block_text
#                     })
#
#                 i = j
#             i += 1
#
#         return rules
#
#     def rule_matches_query(self, rule, query_str: str) -> bool:
#         """Интеллектуальный поиск для Eltex ESR с распаковкой объектов и подсетей"""
#         if not query_str or query_str.lower() == "any":
#             return True
#
#         query_lower = query_str.lower().strip()
#         block_text = rule.get("raw_line", "").lower()
#
#         # 1. Поиск по порту
#         if "/" not in query_lower and query_lower.isdigit():
#             target_port = int(query_lower)
#             words = block_text.replace(";", "").split()
#             for w in words:
#                 if w.isdigit() and int(w) == target_port:
#                     return True
#
#         # 2. Поиск по IP / подсетям с распаковкой объектов, групп и пулов
#         try:
#             target_net = ipaddress.ip_network(query_lower, strict=False)
#             words = block_text.replace(";", "").split()
#
#             for word in words:
#                 if word in self.net_groups:
#                     for net in self.net_groups[word]:
#                         if target_net.overlaps(net):
#                             return True
#                 if word in self.net_objects:
#                     for net in self.net_objects[word]:
#                         if target_net.overlaps(net):
#                             return True
#                 if word in self.pools:
#                     for net in self.pools[word]:
#                         if target_net.overlaps(net):
#                             return True
#
#             for word in words:
#                 try:
#                     net = ipaddress.ip_network(word, strict=False)
#                     if target_net.overlaps(net):
#                         return True
#                 except ValueError:
#                     pass
#             return False
#         except ValueError:
#             pass
#
#         # 3. Общий текстовый поиск
#         if query_lower in block_text:
#             return True
#
#         return False


# =====
# классы детализации.

from unpack_nat_parser import CiscoASA_NAT_Parser
from unpack_group_parser import CiscoFirepowerParserSVC


class Detail_FXOS_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.nat_parser = CiscoASA_NAT_Parser(config_text)
        # Подключаем специализированный парсер объектов и групп FXOS/Firepower
        self.group_parser = CiscoFirepowerParserSVC(config_text)

    def get_details(self, line_num: int):
        all_rules = []
        try:
            if hasattr(self.nat_parser, "parse_all_nat_rules"):
                all_rules = self.nat_parser.parse_all_nat_rules()
        except Exception:
            pass

        # Ищем целевое правило по номеру строки
        target_rule = None
        for r in all_rules:
            if r.get("line_number") == line_num or r.get("line") == line_num or r.get("index") == line_num:
                target_rule = r
                break

        if not target_rule and all_rules:
            idx = line_num - 1
            if 0 <= idx < len(all_rules):
                target_rule = all_rules[idx]
            else:
                target_rule = all_rules[0]

        raw_line = ""
        if target_rule:
            raw_line = target_rule.get("raw_line") or target_rule.get("details") or ""

        if not raw_line and self.config_text:
            lines = self.config_text.splitlines()
            if 0 <= line_num - 1 < len(lines):
                raw_line = lines[line_num - 1].strip()

        real_interface, mapped_interface = "", ""
        intf_match = re.search(r'nat\s*\(([^,]+),\s*([^)]+)\)', raw_line)
        if intf_match:
            real_interface = intf_match.group(1).strip()
            mapped_interface = intf_match.group(2).strip()

        src_orig, src_trans, dst_orig, dst_trans = "", "", "", ""
        try:
            if target_rule:
                src_orig = target_rule.get("src_orig", "")
                src_trans = target_rule.get("src_trans", "")
                dst_orig = target_rule.get("dst_orig", "")
                dst_trans = target_rule.get("dst_trans", "")

            # Учитываем after-auto / manual и ключевые слова Twice NAT
            if not src_orig:
                src_match = re.search(r'source\s+(?:static|dynamic|after-auto)\s+(\S+)(?:\s+(\S+))?', raw_line)
                if src_match:
                    src_orig = src_match.group(1) or ""
                    src_trans = src_match.group(2) or ""

            if not dst_orig:
                dst_match = re.search(r'destination\s+(?:static|dynamic)\s+(\S+)\s+(\S+)', raw_line)
                if dst_match:
                    dst_orig = dst_match.group(1) or ""
                    dst_trans = dst_match.group(2) or ""
        except Exception:
            pass

        # Функция рекурсивной распаковки объектов и групп через CiscoFirepowerParserSVC
        def resolve_obj(obj_name, is_translated_side=False):
            obj_str = str(obj_name).strip()

            # Если это ключевое слово any или явно указан прочерк — выводим как есть
            if obj_str.lower() in ["any", "—", "-"]:
                return [obj_str]

            if obj_str.lower() == "interface" or not obj_str:
                if is_translated_side and mapped_interface:
                    return [f"dynamic interface ({mapped_interface})"]
                return [obj_str if obj_str else "—"]

            if not self.group_parser or not hasattr(self.group_parser, "get_object_group"):
                return [obj_str]

            # Получаем элементы объекта или object-group через встроенный метод парсера
            unpacked = self.group_parser.get_object_group(obj_str)
            if not unpacked:
                return [obj_str]

            res = []
            for item in unpacked:
                if isinstance(item, dict):
                    # Обработка вложенных ссылок на объекты внутри групп
                    if item.get("type") == "object_ref":
                        sub_name = item.get("name")
                        sub_unpacked = self.group_parser.get_object_group(sub_name)
                        for sub_item in sub_unpacked:
                            if isinstance(sub_item, dict):
                                net_val = sub_item.get("network") or sub_item.get("text") or sub_item.get("ip")
                                res.append(str(net_val) if net_val else str(sub_item))
                            else:
                                res.append(str(sub_item))
                    else:
                        net_val = item.get("network") or item.get("text") or item.get("ip")
                        res.append(str(net_val) if net_val else str(item))
                else:
                    res.append(str(item))
            return res if res else [obj_str]

        def format_block(unpacked_list):
            if not unpacked_list:
                return "—"
            clean_lines = [str(x).strip() for x in unpacked_list if str(x).strip()]
            return "\n".join(clean_lines) if clean_lines else "—"

        return {
            "forms": {
                "pre_snat": format_block(resolve_obj(src_orig, is_translated_side=False)),
                "post_snat": format_block(resolve_obj(src_trans, is_translated_side=True)),
                "pre_dnat": format_block(resolve_obj(dst_trans, is_translated_side=False)),
                "post_dnat": format_block(resolve_obj(dst_orig, is_translated_side=False))
            }
        }



from unpack_group_parser import CiscoASAParserSVC  # Импортируем ваш сервисный класс для ASA


class Detail_ASA_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.nat_parser = CiscoASA_NAT_Parser(config_text)
        # Подключаем специализированный парсер объектов/групп для ASA
        self.group_parser = CiscoASAParserSVC(config_text)

    def get_details(self, line_num: int):
        all_rules = []
        try:
            if hasattr(self.nat_parser, "parse_all_nat_rules"):
                all_rules = self.nat_parser.parse_all_nat_rules()
        except Exception:
            pass

        # Ищем целевое правило по номеру строки
        target_rule = None
        for r in all_rules:
            if r.get("line_number") == line_num or r.get("line") == line_num or r.get("index") == line_num:
                target_rule = r
                break

        if not target_rule and all_rules:
            idx = line_num - 1
            if 0 <= idx < len(all_rules):
                target_rule = all_rules[idx]
            else:
                target_rule = all_rules[0]

        raw_line = ""
        if target_rule:
            raw_line = target_rule.get("raw_line") or target_rule.get("details") or ""

        if not raw_line and self.config_text:
            lines = self.config_text.splitlines()
            if 0 <= line_num - 1 < len(lines):
                raw_line = lines[line_num - 1].strip()

        real_interface, mapped_interface = "", ""
        intf_match = re.search(r'nat\s*\(([^,]+),\s*([^)]+)\)', raw_line)
        if intf_match:
            real_interface = intf_match.group(1).strip()
            mapped_interface = intf_match.group(2).strip()

        src_orig, src_trans, dst_orig, dst_trans = "", "", "", ""

        try:
            # 1. Классический Twice NAT (содержит source или destination)
            if target_rule and ("source" in raw_line.lower() or "destination" in raw_line.lower()):
                src_orig = target_rule.get("src_orig", "")
                src_trans = target_rule.get("src_trans", "")
                dst_orig = target_rule.get("dst_orig", "")
                dst_trans = target_rule.get("dst_trans", "")

                if not src_orig:
                    src_match = re.search(r'source\s+(?:static|dynamic|after-auto)\s+(\S+)(?:\s+(\S+))?', raw_line)
                    if src_match:
                        src_orig = src_match.group(1) or ""
                        src_trans = src_match.group(2) or ""

                if not dst_orig:
                    dst_match = re.search(r'destination\s+(?:static|dynamic)\s+(\S+)\s+(\S+)', raw_line)
                    if dst_match:
                        dst_orig = dst_match.group(1) or ""
                        dst_trans = dst_match.group(2) or ""

            # 2. Короткий Object NAT / PAT (внутри object network)
                    # 2. Короткий Object NAT / PAT (внутри object network)
                        # 2. Короткий Object NAT / PAT (внутри object network)
            else:
                        obj_name = ""
                        if target_rule:
                            obj_name = target_rule.get("object_name", "") or target_rule.get("name", "")

                        if not obj_name and self.config_text:
                            lines = self.config_text.splitlines()
                            for i in range(max(0, line_num - 1), -1, -1):
                                line_str = lines[i].strip()
                                if line_str.startswith("object network"):
                                    parts_obj = line_str.split()
                                    if len(parts_obj) >= 3:
                                        obj_name = parts_obj[2]
                                        break
                                if line_str.startswith("nat (") or line_str.startswith("access-list"):
                                    break

                        # Извлекаем протокол из строки nat (если есть service tcp/udp)
                        proto = ""
                        if "service" in raw_line.lower():
                            parts_raw = raw_line.split()
                            try:
                                s_idx = parts_raw.index("service")
                                if s_idx + 1 < len(parts_raw):
                                    proto = parts_raw[s_idx + 1].lower()
                            except Exception:
                                pass

                        # 1. ОБРАБОТКА ORIGINAL SOURCE (с поддержкой маски, порта и протокола)
                        if obj_name and "->" in obj_name:
                            clean_name = obj_name.split()[-1] if "object" in obj_name.lower() else obj_name
                            left_side = clean_name.split("->")[0]  # Например: PAT_10.144.201.211:2123

                            if ":" in left_side and not left_side.startswith("http"):
                                parts_side = left_side.rsplit(":", 1)
                                ip_part = parts_side[0]
                                port_part = parts_side[1]

                                ip_match = re.search(r'\d{1,3}(?:\.\d{1,3}){3}', ip_part)
                                if ip_match and port_part.isdigit():
                                    # Красивый вид с /32, портом и протоколом для симметрии
                                    proto_suffix = f" ({proto})" if proto else ""
                                    src_orig = f"{ip_match.group(0)}/32:{port_part}{proto_suffix}"
                                else:
                                    src_orig = left_side
                            else:
                                ip_match = re.search(r'\d{1,3}(?:\.\d{1,3}){3}', left_side)
                                src_orig = f"{ip_match.group(0)}/32" if ip_match else left_side
                        else:
                            src_orig = obj_name if obj_name else (
                                f"interface ({real_interface})" if real_interface else "interface")

                        # 2. ОБРАБОТКА TRANSLATED SOURCE (с добавлением /32 и протокола)
                        parts = raw_line.split()
                        try:
                            if "static" in raw_line.lower():
                                static_idx = parts.index("static")
                                if static_idx + 1 < len(parts):
                                    trans_ip = parts[static_idx + 1]
                                    if "service" in raw_line.lower():
                                        s_idx = parts.index("service")
                                        if s_idx + 3 < len(parts):
                                            port_trans = parts[s_idx + 3]
                                            proto_suffix = f" ({proto})" if proto else ""
                                            # Теперь здесь тоже есть /32 для полного единообразия
                                            src_trans = f"{trans_ip}/32:{port_trans}{proto_suffix}"
                                        else:
                                            src_trans = f"{trans_ip}/32"
                                    else:
                                        src_trans = f"{trans_ip}/32"
                            elif "dynamic" in raw_line.lower():
                                dyn_idx = parts.index("dynamic")
                                if dyn_idx + 1 < len(parts):
                                    trans_ip = parts[dyn_idx + 1]
                                    src_trans = f"{trans_ip}/32"
                        except Exception:
                            pass
        except Exception:
            pass

        # Функция рекурсивной распаковки объектов и групп через CiscoASAParserSVC
            # Функция рекурсивной распаковки объектов и групп через CiscoASAParserSVC
            # Функция рекурсивной распаковки объектов и групп через CiscoASAParserSVC
        def resolve_obj(obj_name, is_translated_side=False):
                obj_str = str(obj_name).strip()

                if obj_str.lower() in ["any", "—", "-"]:
                    return [obj_str]

                if obj_str.lower() == "interface" or not obj_str:
                    if is_translated_side and mapped_interface:
                        return [f"dynamic interface ({mapped_interface})"]
                    return [obj_str if obj_str else "—"]

                if not self.group_parser or not hasattr(self.group_parser, "get_object_group"):
                    return [obj_str]

                unpacked = self.group_parser.get_object_group(obj_str)
                if not unpacked:
                    return [obj_str]

                res = []
                for item in unpacked:
                    if isinstance(item, dict):
                        text_val = str(item.get("text", "")).strip().lower()

                        # Игнорируем строки nat (...) и любые описания description
                        if text_val.startswith("nat (") or text_val.startswith("description"):
                            continue

                        if item.get("type") == "object_ref":
                            sub_name = item.get("name")
                            sub_unpacked = self.group_parser.get_object_group(sub_name)
                            for sub_item in sub_unpacked:
                                if isinstance(sub_item, dict):
                                    sub_text = str(sub_item.get("text", "")).strip().lower()
                                    if sub_text.startswith("nat (") or sub_text.startswith("description"):
                                        continue
                                    net_val = sub_item.get("network") or sub_item.get("text") or sub_item.get("ip")
                                    res.append(str(net_val) if net_val else str(sub_item))
                                else:
                                    sub_str = str(sub_item).strip()
                                    if not sub_str.lower().startswith("description"):
                                        res.append(sub_str)
                        else:
                            net_val = item.get("network") or item.get("text") or item.get("ip")
                            res.append(str(net_val) if net_val else str(item))
                    else:
                        item_str = str(item).strip()
                        if not item_str.lower().startswith("nat (") and not item_str.lower().startswith("description"):
                            res.append(item_str)
                return res if res else [obj_str]
        def format_block(unpacked_list):
            if not unpacked_list:
                return "—"
            clean_lines = [str(x).strip() for x in unpacked_list if str(x).strip()]
            return "\n".join(clean_lines) if clean_lines else "—"

        return {
            "forms": {
                "pre_snat": format_block(resolve_obj(src_orig, is_translated_side=False)),
                "post_snat": format_block(resolve_obj(src_trans, is_translated_side=True)),
                "pre_dnat": format_block(resolve_obj(dst_trans, is_translated_side=False)),
                "post_dnat": format_block(resolve_obj(dst_orig, is_translated_side=False))
            }
        }


from unpack_group_parser import CiscoIOSXEParserSVC  # Импортируем ваш сервисный класс для IOS XE




class Detail_IOS_XE_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        self.group_parser = CiscoIOSXEParserSVC(config_text)
        self.pools = self.parse_all_pools()
        self.acls = self.parse_all_acls()
        self.route_maps = self.parse_all_route_maps()

    def parse_all_pools(self):
        pools = {}
        for line in self.lines:
            line_str = line.strip()
            if line_str.startswith("ip nat pool "):
                parts = line_str.split()
                if len(parts) >= 4:
                    pool_name = parts[3]
                    start_ip = parts[4]
                    end_ip = parts[5] if len(parts) > 5 and not parts[5].startswith("net") and not parts[5].startswith(
                        "prefix") else start_ip
                    pools[pool_name] = f"{start_ip} - {end_ip}"
        return pools

    def parse_all_acls(self):
        """Парсит как расширенные именованные ACL, так и классические нумерованные access-list"""
        acls = {}
        i = 0
        while i < len(self.lines):
            line = self.lines[i].strip()

            # 1. Именованные ACL (ip access-list extended / standard <name>)
            if line.startswith("ip access-list "):
                parts = line.split()
                if len(parts) >= 3:
                    acl_name = parts[3]
                    acl_rules = []
                    j = i + 1
                    while j < len(self.lines):
                        nxt = self.lines[j]
                        if not nxt.startswith(" ") and not nxt.startswith("\t"):
                            break
                        rule_line = nxt.strip()
                        if rule_line and not rule_line.startswith("description"):
                            acl_rules.append(rule_line)
                        j += 1
                    acls[acl_name] = acl_rules
                    i = j - 1

            # 2. Нумерованные ACL (access-list <number> permit/deny ...)
            elif line.startswith("access-list "):
                parts = line.split(maxsplit=2)
                if len(parts) >= 3:
                    acl_num = parts[1]  # Например: "160"
                    rule_content = parts[2]  # Например: "permit ip 172.26.0.0 0.0.255.255 any"

                    if acl_num not in acls:
                        acls[acl_num] = []

                    if rule_content and not rule_content.startswith("description"):
                        acls[acl_num].append(rule_content)
            i += 1
        return acls
    def parse_all_route_maps(self):
        """Парсит route-map и находит привязанные ACL через match ip address"""
        route_maps = {}
        i = 0
        while i < len(self.lines):
            line = self.lines[i].strip()
            if line.startswith("route-map "):
                parts = line.split()
                if len(parts) >= 2:
                    rm_name = parts[1]
                    match_acls = []
                    j = i + 1
                    while j < len(self.lines):
                        nxt = self.lines[j]
                        if not nxt.startswith(" ") and not nxt.startswith("\t"):
                            break
                        r_line = nxt.strip()
                        if r_line.startswith("match ip address"):
                            acl_parts = r_line.split()
                            if len(acl_parts) >= 3:
                                match_acls.extend(acl_parts[3:])
                        j += 1
                    route_maps[rm_name] = match_acls
                    i = j - 1
            i += 1
        return route_maps

    def get_details(self, line_num: int):
        # (Маппинг строки оставляем как есть, через nat_lines_map, как мы отладили ранее)
        nat_lines_map = []
        for idx, l in enumerate(self.lines):
            l_str = l.strip()
            if "ip nat" in l_str.lower() and "source" in l_str.lower():
                nat_lines_map.append((idx + 1, l_str))

        raw_line = ""
        if 0 <= line_num - 1 < len(self.lines):
            candidate = self.lines[line_num - 1].strip()
            if "ip nat" in candidate.lower() and "source" in candidate.lower():
                raw_line = candidate

        if not raw_line and nat_lines_map:
            if 0 < line_num <= len(nat_lines_map):
                _, raw_line = nat_lines_map[line_num - 1]
            else:
                _, raw_line = nat_lines_map[0]

        src_orig, src_trans, dst_orig, dst_trans = "", "", "", ""

        try:
            parts = raw_line.split()

            if "nat" in raw_line.lower() and "source" in raw_line.lower():

                # 1. Портовый Static NAT / PAT
                if "static" in raw_line.lower() and ("tcp" in raw_line.lower() or "udp" in raw_line.lower()):
                    try:
                        static_idx = parts.index("static")
                        proto = parts[static_idx + 1].lower()
                        loc_ip = parts[static_idx + 2]
                        loc_port = parts[static_idx + 3]
                        glob_ip = parts[static_idx + 4]
                        glob_port = parts[static_idx + 5]

                        if "inside" in raw_line.lower():
                            src_orig = f"{loc_ip}/32:{loc_port} ({proto})"
                            src_trans = f"{glob_ip}/32:{glob_port} ({proto})"
                        else:
                            dst_trans = f"{loc_ip}/32:{loc_port} ({proto})"
                            dst_orig = f"{glob_ip}/32:{glob_port} ({proto})"
                    except Exception:
                        pass

                # 2. Обычный IP Static NAT
                elif "static" in raw_line.lower():
                    try:
                        static_idx = parts.index("static")
                        if static_idx + 2 < len(parts):
                            inside_ip = parts[static_idx + 1]
                            outside_ip = parts[static_idx + 2]

                            if "inside" in raw_line.lower():
                                src_orig = f"{inside_ip}/32"
                                src_trans = f"{outside_ip}/32"
                            elif "outside" in raw_line.lower():
                                dst_trans = f"{inside_ip}/32"
                                dst_orig = f"{outside_ip}/32"
                    except Exception:
                        pass

                # 3. Dynamic NAT через ACL и Pool (direct list)
                elif "list" in raw_line.lower() and "pool" in raw_line.lower():
                    try:
                        list_idx = parts.index("list")
                        pool_idx = parts.index("pool")
                        acl_name = parts[list_idx + 1]
                        pool_name = parts[pool_idx + 1]

                        if acl_name in self.acls:
                            src_orig = "\n".join(self.acls[acl_name])
                        else:
                            src_orig = acl_name

                        if pool_name in self.pools:
                            src_trans = f"Pool [{pool_name}]: {self.pools[pool_name]}"
                        else:
                            src_trans = pool_name
                    except Exception:
                        pass

                # 4. Dynamic NAT через route-map и Pool (НОВЫЙ БЛОК)
                        # 4. Dynamic NAT через route-map и Pool
                elif "route-map" in raw_line.lower() and "pool" in raw_line.lower():
                        try:
                            rm_idx = parts.index("route-map")
                            pool_idx = parts.index("pool")
                            rm_name = parts[rm_idx + 1]
                            pool_name = parts[pool_idx + 1]

                            # Достаем ACL через route-map
                            acl_names = self.route_maps.get(rm_name, [])
                            resolved_rules = []
                            for a_name in acl_names:
                                if a_name in self.acls:
                                    resolved_rules.extend(self.acls[a_name])
                                else:
                                    resolved_rules.append(f"ACL: {a_name}")

                            src_orig = "\n".join(resolved_rules) if resolved_rules else f"Route-map: {rm_name}"

                            # Достаем пул
                            if pool_name in self.pools:
                                src_trans = f"Pool [{pool_name}]: {self.pools[pool_name]}"
                            else:
                                src_trans = pool_name
                        except Exception:
                            pass

                    # 5. Dynamic NAT / PAT через route-map и Interface (НОВЫЙ БЛОК)
                elif "route-map" in raw_line.lower() and "interface" in raw_line.lower():
                    try:
                        rm_idx = parts.index("route-map")
                        iface_idx = parts.index("interface")
                        rm_name = parts[rm_idx + 1]
                        iface_name = parts[iface_idx + 1]

                        # Достаем ACL через route-map
                        acl_names = self.route_maps.get(rm_name, [])
                        resolved_rules = []
                        for a_name in acl_names:
                            if a_name in self.acls:
                                resolved_rules.extend(self.acls[a_name])
                            else:
                                resolved_rules.append(f"ACL: {a_name}")

                        src_orig = "\n".join(resolved_rules) if resolved_rules else f"Route-map: {rm_name}"

                        # Для translated подставляем интерфейс (с учетом overload, если есть)
                        overload_str = " overload" if "overload" in raw_line.lower() else ""
                        src_trans = f"dynamic interface ({iface_name}){overload_str}"
                    except Exception:
                        pass
        except Exception:
            pass

        def format_block(val):
            if not val:
                return "—"
            clean_lines = [str(x).strip() for x in str(val).splitlines() if str(x).strip()]
            return "\n".join(clean_lines) if clean_lines else "—"

        return {
            "forms": {
                "pre_snat": format_block(src_orig),
                "post_snat": format_block(src_trans),
                "pre_dnat": format_block(dst_trans),
                "post_dnat": format_block(dst_orig)
            }
        }



class Detail_IOS_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        self.pools = self.parse_all_pools()
        self.acls = self.parse_all_acls()

    def parse_all_pools(self):
        pools = {}
        for line in self.lines:
            line_str = line.strip()
            if line_str.startswith("ip nat pool "):
                parts = line_str.split()
                if len(parts) >= 4:
                    pool_name = parts[3]
                    start_ip = parts[4]
                    end_ip = parts[5] if len(parts) > 5 and not parts[5].startswith("net") and not parts[5].startswith(
                        "prefix") else start_ip
                    pools[pool_name] = f"{start_ip} - {end_ip}"
        return pools

    def parse_all_acls(self):
        """Парсит как именованные ACL, так и плоские нумерованные access-list классического IOS"""
        acls = {}
        i = 0
        while i < len(self.lines):
            line = self.lines[i].strip()

            # 1. Именованные ACL с отступами (ip access-list extended ...)
            if line.startswith("ip access-list "):
                parts = line.split()
                if len(parts) >= 3:
                    acl_name = parts[3]
                    acl_rules = []
                    j = i + 1
                    while j < len(self.lines):
                        nxt = self.lines[j]
                        if not nxt.startswith(" ") and not nxt.startswith("\t"):
                            break
                        rule_line = nxt.strip()
                        if rule_line and not rule_line.startswith("description"):
                            acl_rules.append(rule_line)
                        j += 1
                    acls[acl_name] = acl_rules
                    i = j - 1

            # 2. Плоские access-list классического IOS (например: access-list 102 permit ... или access-list name permit ...)
            elif line.startswith("access-list "):
                parts = line.split(maxsplit=2)
                if len(parts) >= 3:
                    acl_key = parts[1]  # Может быть числом ("102") или именем ("as12389_nat")
                    rule_content = parts[2]  # "permit ip ..."

                    if acl_key not in acls:
                        acls[acl_key] = []

                    if rule_content and not rule_content.startswith("description"):
                        acls[acl_key].append(rule_content)
            i += 1
        return acls

    def get_details(self, line_num: int):
        nat_lines_map = []
        for idx, l in enumerate(self.lines):
            l_str = l.strip()
            if "ip nat" in l_str.lower() and "source" in l_str.lower():
                nat_lines_map.append((idx + 1, l_str))

        raw_line = ""
        if 0 <= line_num - 1 < len(self.lines):
            candidate = self.lines[line_num - 1].strip()
            if "ip nat" in candidate.lower() and "source" in candidate.lower():
                raw_line = candidate

        if not raw_line and nat_lines_map:
            if 0 < line_num <= len(nat_lines_map):
                _, raw_line = nat_lines_map[line_num - 1]
            else:
                _, raw_line = nat_lines_map[0]

        src_orig, src_trans, dst_orig, dst_trans = "", "", "", ""

        try:
            parts = raw_line.split()

            if "nat" in raw_line.lower() and "source" in raw_line.lower():

                # 1. Портовый Static NAT / PAT с указанием интерфейса (ПЕРВЫМ, так как он самый специфичный)
                # Пример: ip nat inside source static tcp 192.168.217.2 55555 interface FastEthernet0.2930 55555
                if "static" in raw_line.lower() and (
                        "tcp" in raw_line.lower() or "udp" in raw_line.lower()) and "interface" in raw_line.lower():
                    try:
                        static_idx = parts.index("static")
                        proto = parts[static_idx + 1].lower()
                        loc_ip = parts[static_idx + 2]
                        loc_port = parts[static_idx + 3]

                        iface_idx = parts.index("interface")
                        iface_name = parts[iface_idx + 1]
                        glob_port = parts[iface_idx + 2] if iface_idx + 2 < len(parts) and parts[
                            iface_idx + 2].isdigit() else loc_port

                        if "inside" in raw_line.lower():
                            src_orig = f"{loc_ip}/32:{loc_port} ({proto})"
                            src_trans = f"interface ({iface_name}):{glob_port} ({proto})"
                        else:
                            dst_trans = f"{loc_ip}/32:{loc_port} ({proto})"
                            dst_orig = f"interface ({iface_name}):{glob_port} ({proto})"
                    except Exception:
                        pass

                # 2. Обычный Портовый Static NAT / PAT между IP-адресами
                # Пример: ip nat inside source static tcp 192.168.0.4 10001 85.113.204.98 10001 ...
                elif "static" in raw_line.lower() and ("tcp" in raw_line.lower() or "udp" in raw_line.lower()):
                    try:
                        static_idx = parts.index("static")
                        proto = parts[static_idx + 1].lower()
                        loc_ip = parts[static_idx + 2]
                        loc_port = parts[static_idx + 3]
                        glob_ip = parts[static_idx + 4]
                        glob_port = parts[static_idx + 5]

                        if "inside" in raw_line.lower():
                            src_orig = f"{loc_ip}/32:{loc_port} ({proto})"
                            src_trans = f"{glob_ip}/32:{glob_port} ({proto})"
                        else:
                            dst_trans = f"{loc_ip}/32:{loc_port} ({proto})"
                            dst_orig = f"{glob_ip}/32:{glob_port} ({proto})"
                    except Exception:
                        pass

                # 3. Обычный IP Static NAT (с поддержкой extendable и mapping-id)
                # Пример: ip nat inside source static 172.17.206.251 10.165.100.4 extendable
                elif "static" in raw_line.lower():
                    try:
                        static_idx = parts.index("static")
                        if static_idx + 2 < len(parts):
                            inside_ip = parts[static_idx + 1]
                            outside_ip = parts[static_idx + 2]

                            if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', inside_ip) and re.match(r'^\d{1,3}(\.\d{1,3}){3}$',
                                                                                            outside_ip):
                                if "inside" in raw_line.lower():
                                    src_orig = f"{inside_ip}/32"
                                    src_trans = f"{outside_ip}/32"
                                elif "outside" in raw_line.lower():
                                    dst_trans = f"{inside_ip}/32"
                                    dst_orig = f"{outside_ip}/32"
                    except Exception:
                        pass

                # 4. Dynamic NAT / PAT через список доступа (list) и Интерфейс (interface ... overload)
                elif "list" in raw_line.lower() and "interface" in raw_line.lower():
                    try:
                        list_idx = parts.index("list")
                        iface_idx = parts.index("interface")
                        acl_key = parts[list_idx + 1]
                        iface_name = parts[iface_idx + 1]

                        if acl_key in self.acls:
                            src_orig = "\n".join(self.acls[acl_key])
                        else:
                            src_orig = f"ACL: {acl_key}"

                        overload_str = " overload" if "overload" in raw_line.lower() else ""
                        src_trans = f"dynamic interface ({iface_name}){overload_str}"
                    except Exception:
                        pass

                # 5. Dynamic NAT через список доступа (list) и Пул (pool)
                elif "list" in raw_line.lower() and "pool" in raw_line.lower():
                    try:
                        list_idx = parts.index("list")
                        pool_idx = parts.index("pool")
                        acl_key = parts[list_idx + 1]
                        pool_name = parts[pool_idx + 1]

                        if acl_key in self.acls:
                            src_orig = "\n".join(self.acls[acl_key])
                        else:
                            src_orig = f"ACL: {acl_key}"

                        if pool_name in self.pools:
                            src_trans = f"Pool [{pool_name}]: {self.pools[pool_name]}"
                        else:
                            src_trans = pool_name
                    except Exception:
                        pass

        except Exception:
            pass

        def format_block(val):
            if not val:
                return "—"
            clean_lines = [str(x).strip() for x in str(val).splitlines() if str(x).strip()]
            return "\n".join(clean_lines) if clean_lines else "—"

        return {
            "forms": {
                "pre_snat": format_block(src_orig),
                "post_snat": format_block(src_trans),
                "pre_dnat": format_block(dst_trans),
                "post_dnat": format_block(dst_orig)
            }
        }


class Detail_FortiOS_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()

    def _find_address_subnet(self, addr_name: str, visited=None) -> list:
        """Рекурсивно ищет IP/подсети для объекта или группы объектов (addrgrp)"""
        if visited is None:
            visited = set()
        clean_name = addr_name.strip('"\'')
        if clean_name.lower() in visited or clean_name.lower() == "all":
            if clean_name.lower() == "all":
                return ["all"]
            return []
        visited.add(clean_name.lower())

        resolved_ips = []
        i = 0
        n = len(self.lines)

        while i < n:
            line = self.lines[i].strip()

            # 1. Проверяем, одиночный ли это адрес (config firewall address)
            if line.startswith("config firewall address"):
                i += 1
                while i < n:
                    sub = self.lines[i].strip()
                    if sub == "end":
                        break
                    edit_name = sub[5:].strip().strip('"\'')
                    if edit_name == clean_name:
                    # if sub.startswith("edit ") and clean_name in sub:
                        subnet_val = ""
                        j = i + 1
                        while j < n:
                            nxt = self.lines[j].strip()
                            if nxt in ("next", "end") or nxt.startswith("edit "):
                                break
                            if nxt.startswith("set subnet"):
                                parts = nxt.split()
                                if len(parts) >= 4:
                                    ip = parts[2]
                                    mask = parts[3]
                                    cidr = self._mask_to_cidr(mask)
                                    subnet_val = f"{ip}{cidr}" if cidr else f"{ip} {mask}"
                                elif len(parts) == 3:
                                    subnet_val = f"{parts[2]}/32"
                            j += 1
                        if subnet_val:
                            resolved_ips.append(subnet_val)
                    i += 1

            # 2. Проверяем, группа ли это адресов (config firewall addrgrp)
            elif line.startswith("config firewall addrgrp"):
                i += 1
                while i < n:
                    sub = self.lines[i].strip()
                    if sub == "end":
                        break
                    if sub.startswith("edit ") and clean_name in sub:
                        group_members = []
                        j = i + 1
                        while j < n:
                            nxt = self.lines[j].strip()
                            if nxt in ("next", "end") or nxt.startswith("edit "):
                                break
                            if nxt.startswith("set member"):
                                found_members = re.findall(r'"([^"]+)"', nxt)
                                if not found_members:
                                    found_members = nxt.split()[2:]
                                group_members.extend(found_members)
                            j += 1

                        # Рекурсивно раскрываем каждого участника группы
                        for mem in group_members:
                            resolved_ips.extend(self._find_address_subnet(mem, visited))
                    i += 1
            i += 1

        if not resolved_ips:
            resolved_ips.append(addr_name)

        return resolved_ips

    def _mask_to_cidr(self, mask: str) -> str:
        """Вспомогательный метод перевода маски подсети в CIDR"""
        mask_map = {
            "255.255.255.255": "/32", "255.255.255.254": "/31", "255.255.255.252": "/30",
            "255.255.255.248": "/29", "255.255.255.244": "/28", "255.255.255.224": "/27",
            "255.255.255.192": "/26", "255.255.255.128": "/25", "255.255.255.0": "/24",
            "255.255.254.0": "/23", "255.255.252.0": "/22", "255.255.240.0": "/20",
            "255.255.224.0": "/19", "255.255.192.0": "/18", "255.255.128.0": "/17",
            "255.255.0.0": "/16", "255.254.0.0": "/15", "255.252.0.0": "/14",
            "255.240.0.0": "/12", "255.224.0.0": "/11", "255.192.0.0": "/10",
            "255.128.0.0": "/9", "255.0.0.0": "/8"
        }
        return mask_map.get(mask, "")

    def _find_ippool_range(self, pool_name: str) -> str:
        """Ищет диапазон IP для пула и возвращает строго в формате pool range: {startip} - {endip}"""
        clean_name = pool_name.strip('"\'')
        i = 0
        n = len(self.lines)
        while i < n:
            line = self.lines[i].strip()
            if line.startswith("config firewall ippool"):
                i += 1
                while i < n:
                    sub = self.lines[i].strip()
                    if sub == "end":
                        break
                    if sub.startswith("edit ") and clean_name in sub:
                        start_ip, end_ip = "", ""
                        j = i + 1
                        while j < n:
                            nxt = self.lines[j].strip()
                            if nxt in ("next", "end") or nxt.startswith("edit "):
                                break
                            if nxt.startswith("set startip"):
                                parts = nxt.split()
                                if len(parts) > 2:
                                    start_ip = parts[2].strip('"\'')
                            if nxt.startswith("set endip"):
                                parts = nxt.split()
                                if len(parts) > 2:
                                    end_ip = parts[2].strip('"\'')
                            j += 1

                        if start_ip:
                            # Используем end_ip если он есть, иначе дублируем start_ip
                            actual_end = end_ip if end_ip else start_ip
                            return f"pool range: {start_ip} - {actual_end}"
                    i += 1
            i += 1

        return f"pool range: {clean_name} - {clean_name}"
    def _find_service_ports(self, svc_name: str) -> list:
        """Локально ищет порты кастомного сервиса Fortinet с указанием протокола"""
        clean_name = svc_name.strip('"\'')
        i = 0
        n = len(self.lines)
        found_entries = []
        while i < n:
            line = self.lines[i].strip()
            if line.startswith("config firewall service custom"):
                i += 1
                while i < n:
                    sub = self.lines[i].strip()
                    if sub == "end":
                        break
                    if sub.startswith(f'edit "{clean_name}"') or sub.startswith(f"edit {clean_name}"):
                        j = i + 1
                        while j < n:
                            nxt = self.lines[j].strip()
                            if nxt in ("next", "end") or nxt.startswith("edit "):
                                break
                            if "tcp-portrange" in nxt.lower():
                                parts = nxt.split()
                                if len(parts) > 2:
                                    for p in parts[2:]:
                                        found_entries.append(f"tcp/{p.strip('\"')}")
                            if "udp-portrange" in nxt.lower():
                                parts = nxt.split()
                                if len(parts) > 2:
                                    for p in parts[2:]:
                                        found_entries.append(f"udp/{p.strip('\"')}")
                            j += 1
                    i += 1
            i += 1

        if not found_entries:
            if clean_name.isdigit():
                found_entries.append(f"tcp/{clean_name}")
            else:
                found_entries.append(clean_name)

        return found_entries

    def get_details(self, line_num: int):
        edits = []
        i = 0
        while i < len(self.lines):
            line = self.lines[i].strip()
            if line.startswith("edit "):
                edit_start_idx = i + 1
                edit_line_text = line
                edit_block_lines = []

                j = i + 1
                while j < len(self.lines):
                    nxt = self.lines[j].strip()
                    if nxt.startswith("edit ") or nxt == "next" or nxt == "end":
                        break
                    if nxt.startswith("set "):
                        edit_block_lines.append(nxt)
                    j += 1

                edits.append({
                    "file_line": edit_start_idx,
                    "title": edit_line_text,
                    "lines": edit_block_lines
                })
                i = j - 1
            i += 1

        target_edit = None
        for ed in edits:
            if ed["file_line"] == line_num:
                target_edit = ed
                break

        if not target_edit and edits:
            if 0 < line_num <= len(edits):
                target_edit = edits[line_num - 1]
            else:
                target_edit = edits[0]

        src_orig, src_trans, dst_orig, dst_trans = "", "", "", ""

        if target_edit:
            params = {}
            for l in target_edit["lines"]:
                clean_l = l[4:].strip()
                parts = clean_l.split(maxsplit=1)
                if len(parts) >= 2:
                    key = parts[0]
                    val = parts[1].strip('"')
                    params[key] = val
                elif len(parts) == 1:
                    params[parts[0]] = True

            # 1. Обработка Virtual IP (VIP / DNAT)
            if "extip" in params or "mappedip" in params:
                ext_ip = params.get("extip", "—")
                mapped_ip = params.get("mappedip", "—")
                mapped_port = params.get("mappedport", "")

                services = []
                for l in target_edit["lines"]:
                    if l.startswith("set service "):
                        found_Svcs = re.findall(r'"([^"]+)"', l)
                        services.extend(found_Svcs)

                raw_ext_ports = []
                if services:
                    for s in services:
                        resolved = self._find_service_ports(s)
                        for r in resolved:
                            if r not in raw_ext_ports:
                                raw_ext_ports.append(r)
                elif mapped_port:
                    raw_ext_ports.append(f"tcp/{mapped_port}")

                all_ports_ext = raw_ext_ports

                all_ports_mapped = []
                if mapped_port:
                    for r in raw_ext_ports:
                        proto = r.split('/')[0] if '/' in r else 'tcp'
                        mapped_item = f"{proto}/{mapped_port}"
                        if mapped_item not in all_ports_mapped:
                            all_ports_mapped.append(mapped_item)
                else:
                    all_ports_mapped = raw_ext_ports

                ext_port_str = f" : {', '.join(all_ports_ext)}" if all_ports_ext else ""
                map_port_str = f" : {', '.join(all_ports_mapped)}" if all_ports_mapped else ""

                dst_orig = f"{ext_ip}{ext_port_str}"
                dst_trans = f"{mapped_ip}{map_port_str}"

            # 2. Обработка Firewall Policy с SNAT (Pool / PAT)
            elif "nat-ippool" in params or "orig-addr" in params or "src-addr" in params:
                orig_addrs = []
                for l in target_edit["lines"]:
                    if l.startswith("set orig-addr") or l.startswith("set src-addr"):
                        found_addrs = re.findall(r'"([^"]+)"', l)
                        orig_addrs.extend(found_addrs)

                resolved_orig = []
                for addr in orig_addrs:
                    resolved_orig.extend(self._find_address_subnet(addr))

                unique_orig = []
                for o in resolved_orig:
                    if o not in unique_orig:
                        unique_orig.append(o)

                src_orig = "\n".join(unique_orig) if unique_orig else params.get("orig-addr", "—")

                dst_addrs = []
                for l in target_edit["lines"]:
                    if l.startswith("set dst-addr"):
                        found_daddrs = re.findall(r'"([^"]+)"', l)
                        dst_addrs.extend(found_daddrs)

                if not dst_addrs:
                    dst_addrs = ["all"]

                resolved_dst = []
                for d in dst_addrs:
                    resolved_dst.extend(self._find_address_subnet(d))

                unique_dst = []
                for d in resolved_dst:
                    if d not in unique_dst:
                        unique_dst.append(d)

                dst_val = "\n".join(unique_dst) if unique_dst else "all"

                dst_orig = dst_val
                dst_trans = dst_val

                nat_pool = params.get("nat-ippool", "")
                if nat_pool:
                    pool_range = self._find_ippool_range(nat_pool)
                    src_trans = f"{pool_range}"
                else:
                    src_trans = "Interface IP (PAT)"
                    # 2. Обработка Firewall Policy с SNAT (Pool / PAT / Interface NAT)
            elif (
                            "srcaddr" in params
                            or "dstaddr" in params
                            or "nat-ippool" in params
                            or "poolname" in params
                            or "orig-addr" in params
                            or "src-addr" in params
                    ):
                    services = []
                    for l in target_edit["lines"]:
                        if l.startswith("set service "):
                            found_svcs = re.findall(r'"([^"]+)"', l)
                            if not found_svcs:
                                found_svcs = l.split()[2:]
                            services.extend(found_svcs)

                    resolved_ports = []
                    for svc in services:
                        for p in self._find_service_ports(svc):
                            if p not in resolved_ports:
                                resolved_ports.append(p)

                    port_suffix = f" : {', '.join(resolved_ports)}" if resolved_ports else ""

                    orig_addrs = []
                    for l in target_edit["lines"]:
                        if l.startswith(("set srcaddr", "set orig-addr", "set src-addr")):
                            found_addrs = re.findall(r'"([^"]+)"', l)
                            if not found_addrs:
                                found_addrs = l.split()[2:]
                            orig_addrs.extend(found_addrs)

                    resolved_orig = []
                    for addr in orig_addrs:
                        resolved_orig.extend(self._find_address_subnet(addr))

                    unique_orig = []
                    for o in resolved_orig:
                        if o not in unique_orig:
                            unique_orig.append(o)

                    base_src_orig = unique_orig if unique_orig else [
                        params.get("srcaddr") or params.get("orig-addr") or "—"]
                    src_orig = "\n".join(
                        f"{item}{port_suffix}" if item != "—" else item
                        for item in base_src_orig
                    )

                    dst_addrs = []
                    for l in target_edit["lines"]:
                        if l.startswith(("set dstaddr", "set dst-addr")):
                            found_daddrs = re.findall(r'"([^"]+)"', l)
                            if not found_daddrs:
                                found_daddrs = l.split()[2:]
                            dst_addrs.extend(found_daddrs)

                    if not dst_addrs:
                        dst_addrs = ["all"]

                    resolved_dst = []
                    for d in dst_addrs:
                        resolved_dst.extend(self._find_address_subnet(d))

                    unique_dst = []
                    for d in resolved_dst:
                        if d not in unique_dst:
                            unique_dst.append(d)

                    base_dst = unique_dst if unique_dst else ["all"]
                    dst_formatted = "\n".join(f"{item}{port_suffix}" for item in base_dst)

                    dst_orig = dst_formatted
                    dst_trans = dst_formatted

                    nat_pool = params.get("poolname") or params.get("nat-ippool") or ""
                    nat_enabled = str(params.get("nat", "")).lower() == "enable"
                    if nat_pool:
                        src_trans = self._find_ippool_range(nat_pool)
                    elif nat_enabled:
                        dst_intf = params.get("dstintf", "")
                        src_trans = f"Interface IP ( Dynamic PAT) [{dst_intf}]" if dst_intf else "Interface IP (PAT)"
                    else:
                        src_trans = src_orig
                    # if nat_pool:
                    #     pool_range = self._find_ippool_range(nat_pool)
                    #     src_trans = f"{pool_range}{port_suffix}"
                    # elif nat_enabled:
                    #     dst_intf = params.get("dstintf", "")
                    #     base_pat = f"Interface IP (PAT) [{dst_intf}]" if dst_intf else "Interface IP (PAT)"
                    #     src_trans = f"{base_pat}{port_suffix}"
                    # else:
                    #     src_trans = src_orig
        def format_block(val):
            if not val:
                return "—"
            clean_lines = [str(x).strip() for x in str(val).splitlines() if str(x).strip()]
            return "\n".join(clean_lines) if clean_lines else "—"

        return {
            "forms": {
                "pre_snat": format_block(src_orig),
                "post_snat": format_block(src_trans),
                "pre_dnat": format_block(dst_trans),
                "post_dnat": format_block(dst_orig)
            }
        }


class Detail_Huawei_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()

    def _find_huawei_address_set(self, set_name: str, visited=None) -> list:
        """Рекурсивно точечно ищет IP/подсети в ip address-set Huawei без захвата чужих похожих имен"""
        if visited is None:
            visited = set()
        clean_name = set_name.strip('"\'')

        if clean_name.lower() in visited or clean_name.lower() in ("any", "all", "trust", "untrust", "dmz", "local"):
            return []
        visited.add(clean_name.lower())

        resolved_ips = []
        i = 0
        n = len(self.lines)

        while i < n:
            line = self.lines[i].strip()
            if line.startswith("ip address-set"):
                # Строго разбиваем строку, чтобы убедиться, что имя сета совпадает точь-в-точь
                parts = line.split()
                # Обычно формат: ip address-set <name> [type ...]
                if len(parts) >= 3:
                    set_id_name = parts[2].strip('"\'')
                    if set_id_name.lower() == clean_name.lower():
                        j = i + 1
                        while j < n:
                            nxt = self.lines[j].strip()
                            # Если начался следующий блок или пустая строка далеко
                            if nxt.startswith("ip address-set") or nxt.startswith("nat ") or nxt.startswith("rule "):
                                break

                            if nxt.startswith("address "):
                                addr_parts = nxt.split()
                                if len(addr_parts) >= 5:
                                    ip = addr_parts[2]
                                    mask_val = addr_parts[4]
                                    if mask_val.isdigit():
                                        subnet_val = f"{ip}/{mask_val}"
                                    else:
                                        cidr = self._mask_to_cidr(mask_val)
                                        subnet_val = f"{ip}{cidr}" if cidr else f"{ip} {mask_val}"
                                    resolved_ips.append(subnet_val)

                            if "member" in nxt.lower():
                                found_members = re.findall(r'"([^"]+)"', nxt)
                                for mem in found_members:
                                    resolved_ips.extend(self._find_huawei_address_set(mem, visited))

                            j += 1
            i += 1

        if not resolved_ips and any(c.isdigit() for c in clean_name):
            resolved_ips.append(clean_name)

        return resolved_ips

    def _find_huawei_ippool_range(self, pool_name: str) -> str:
        """Ищет диапазон для nat address-group, раскрывает address-set или возвращает Interface IP (PAT), если секция не задана"""
        clean_name = pool_name.strip('"\'')
        i = 0
        n = len(self.lines)

        found_group = False
        has_section = False
        start_ip, end_ip = "", ""

        # 1. Проверяем, есть ли такой nat address-group
        while i < n:
            line = self.lines[i].strip()
            if line.startswith("nat address-group") and clean_name in line:
                found_group = True
                j = i + 1
                while j < n:
                    nxt = self.lines[j].strip()
                    if nxt.startswith("section "):
                        has_section = True
                        parts = nxt.split()
                        if len(parts) >= 4:
                            start_ip = parts[2]
                            end_ip = parts[3]
                    if nxt.startswith("nat address-group") or nxt.startswith("ip address-set") or nxt.startswith(
                            "rule "):
                        break
                    j += 1
            i += 1

        if found_group:
            if has_section and start_ip:
                actual_end = end_ip if end_ip else start_ip
                return f"pool range: {start_ip} - {actual_end}"
            else:
                # Группа есть, но секция не указана -> это PAT на интерфейс
                return "Interface IP (PAT)"

        # 2. Если это не nat address-group, проверяем, не address-set ли это
        resolved_as = self._find_huawei_address_set(clean_name)
        if resolved_as:
            return "\n".join(resolved_as)

        return f"pool range: {clean_name} - {clean_name}"
    def _mask_to_cidr(self, mask: str) -> str:
        mask_map = {
            "255.255.255.255": "/32", "255.255.255.254": "/31", "255.255.255.252": "/30",
            "255.255.255.248": "/29", "255.255.255.244": "/28", "255.255.255.224": "/27",
            "255.255.255.192": "/26", "255.255.255.128": "/25", "255.255.255.0": "/24",
            "255.255.254.0": "/23", "255.255.252.0": "/22", "255.255.240.0": "/20",
            "255.255.224.0": "/19", "255.255.192.0": "/18", "255.255.128.0": "/17",
            "255.255.0.0": "/16", "255.254.0.0": "/15", "255.252.0.0": "/14",
            "255.240.0.0": "/12", "255.224.0.0": "/11", "255.192.0.0": "/10",
            "255.128.0.0": "/9", "255.0.0.0": "/8"
        }
        return mask_map.get(mask, "")

    def get_details(self, line_num: int):
        """Основной метод получения детальной информации о NAT-правиле Huawei по номеру строки"""
        if not (1 <= line_num <= len(self.lines)):
            return {"forms": {"pre_snat": "—", "post_snat": "—", "pre_dnat": "—", "post_dnat": "—"}}

        target_line = self.lines[line_num - 1].strip()

        src_orig, src_trans, dst_orig, dst_trans = "any", "Interface IP (PAT)", "any", "any"

        # 1. Обработка DNAT (nat server ...)

        if target_line.startswith("nat server"):
                parts = target_line.split()
                proto = "tcp"
                if "protocol" in parts:
                    p_idx = parts.index("protocol")
                    if p_idx + 1 < len(parts):
                        proto = parts[p_idx + 1]

                global_ip, global_port = "—", ""
                inside_ip, inside_port = "—", ""

                if "global" in parts:
                    g_idx = parts.index("global")
                    if g_idx + 1 < len(parts):
                        global_ip = parts[g_idx + 1]
                    if g_idx + 2 < len(parts) and not parts[g_idx + 2].startswith("inside"):
                        global_port = parts[g_idx + 2]

                if "inside" in parts:
                    i_idx = parts.index("inside")
                    if i_idx + 1 < len(parts):
                        inside_ip = parts[i_idx + 1]
                    if i_idx + 2 < len(parts) and not parts[i_idx + 2].startswith("no-reverse"):
                        inside_port = parts[i_idx + 2]

                g_port_str = f" : {proto}/{global_port}" if global_port else ""
                i_port_str = f" : {proto}/{inside_port}" if inside_port else ""

                # Для nat server (DNAT) источник всегда любой (any), так как это входящий трафик
                src_orig = "any"
                src_trans = "any"

                dst_orig = f"{global_ip}{g_port_str}"
                dst_trans = f"{inside_ip}{i_port_str}"

        # 2. Обработка SNAT / Policy (rule name ... с action nat address-group)
            # 2. Обработка SNAT / Policy (rule name ...)

                # 2. Обработка SNAT / Policy (rule name ...)
        elif target_line.startswith("rule name") or target_line.startswith(
                    "nat-policy") or "address-group" in target_line or "source-address" in target_line or "source-zone" in target_line:
                block_lines = [target_line]
                j = line_num
                while j < len(self.lines):
                    nxt = self.lines[j].strip()
                    if nxt.startswith("rule name") or nxt.startswith("nat server"):
                        break
                    if nxt:
                        block_lines.append(nxt)
                    j += 1
                    if j >= len(self.lines) or j > line_num + 15:
                        break

                src_addr_name = ""
                src_zone_name = ""
                address_group = ""
                dst_addr_name = ""
                dst_zone_name = ""

                for bl in block_lines:
                    if bl.startswith("source-address"):
                        parts = bl.split()
                        for idx, p in enumerate(parts):
                            if p == "address-set" and idx + 1 < len(parts):
                                src_addr_name = parts[idx + 1]
                            elif idx == 1 and not src_addr_name:
                                src_addr_name = p
                    elif bl.startswith("source-zone"):
                        parts = bl.split()
                        if len(parts) > 1:
                            src_zone_name = parts[1]
                    elif bl.startswith("destination-address"):
                        parts = bl.split()
                        for idx, p in enumerate(parts):
                            if p == "address-set" and idx + 1 < len(parts):
                                dst_addr_name = parts[idx + 1]
                            elif idx == 1 and not dst_addr_name:
                                dst_addr_name = p
                    elif bl.startswith("destination-zone"):
                        parts = bl.split()
                        if len(parts) > 1:
                            dst_zone_name = parts[1]
                    elif "address-group" in bl:
                        parts = bl.split()
                        for idx, p in enumerate(parts):
                            if p == "address-group" and idx + 1 < len(parts):
                                address_group = parts[idx + 1]
                    elif "easy-ip" in bl:
                        address_group = "easy-ip"

                # Источник: если есть address-set, раскрываем его. Если нет, но есть зона — пишем зону!
                if src_addr_name:
                    resolved_src = self._find_huawei_address_set(src_addr_name)
                    src_orig = "\n".join(resolved_src) if resolved_src else f"source-zone: {src_zone_name}"
                elif src_zone_name:
                    src_orig = f"source-zone: {src_zone_name}"
                else:
                    src_orig = "—"

                # Трансляция источника
                # if address_group == "easy-ip":
                #     src_trans = "Interface IP (PAT) [Easy-IP]"
                # elif address_group:
                #     src_trans = self._find_huawei_ippool_range(address_group)
                # else:
                #     src_trans = "Interface IP (PAT)"

                    # Трансляция источника
                if address_group == "easy-ip":
                        # Если известна зона назначения, подставим её для наглядности
                        if dst_zone_name:
                            src_trans = f"Interface ({dst_zone_name}) IP (PAT) [Easy-IP]"
                        else:
                            src_trans = "Interface IP (PAT) [Easy-IP]"
                elif address_group:
                        src_trans = self._find_huawei_ippool_range(address_group)
                else:
                        src_trans = "Interface IP (PAT)"

                # Назначение: аналогично для destination
                if dst_addr_name:
                    resolved_dst = self._find_huawei_address_set(dst_addr_name)
                    dst_val = "\n".join(resolved_dst) if resolved_dst else f"destination-zone: {dst_zone_name}"
                elif dst_zone_name:
                    dst_val = f"destination-zone: {dst_zone_name}"
                else:
                    dst_val = "—"

                dst_orig = dst_val
                dst_trans = dst_val

        def format_block(val):
            if not val:
                return "—"
            clean_lines = [str(x).strip() for x in str(val).splitlines() if str(x).strip()]
            return "\n".join(clean_lines) if clean_lines else "—"

        return {
            "forms": {
                "pre_snat": format_block(src_orig),
                "post_snat": format_block(src_trans),
                "pre_dnat": format_block(dst_trans),
                "post_dnat": format_block(dst_orig)
            }
        }

class Detail_Juniper_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        self._addr_map, self._set_map = self._parse_address_books_and_sets()

    def _find_juniper_pool_content(self, pool_name: str) -> list:
        """Надежный поиск и распаковка пулов Juniper со строгим совпадением имени пула"""
        clean_name = pool_name.strip('"\'')
        i = 0
        n = len(self.lines)
        results = []

        while i < n:
            line = self.lines[i].strip()

            # Строгая проверка: имя пула должно совпадать целиком, а не как подстрока
            tokens = line.replace("{", "").split()
            if len(tokens) >= 2 and tokens[0] == "pool" and tokens[1].strip('"\'') == clean_name:
                j = i + 1
                brace_count = 1
                in_routing_instance = False
                routing_brace_count = 0

                while j < n:
                    sub = self.lines[j].strip()

                    # Пропускаем routing-instance если встретится
                    if "routing-instance" in sub:
                        in_routing_instance = True
                        if "{" in sub:
                            routing_brace_count += sub.count("{")
                        j += 1
                        continue

                    if in_routing_instance:
                        if "{" in sub:
                            routing_brace_count += sub.count("{")
                        if "}" in sub:
                            routing_brace_count -= sub.count("}")
                            if routing_brace_count <= 0:
                                in_routing_instance = False
                        j += 1
                        continue

                    if "{" in sub:
                        brace_count += sub.count("{")
                    if "}" in sub:
                        brace_count -= sub.count("}")
                        if brace_count <= 0:
                            break

                    # Пропускаем служебные строки и заголовки address {
                    if not sub or sub in ("{", "}") or sub.startswith(
                            "description") or sub == "address {" or sub.startswith("address"):
                        if "address" in sub and ("/" in sub or "." in sub):
                            clean_addr = sub.replace("address", "").strip(" {;}")
                            if clean_addr:
                                results.append(clean_addr)
                        j += 1
                        continue

                    if sub.endswith(";"):
                        clean_sub = sub.rstrip(";")
                        if "/" in clean_sub or "." in clean_sub:
                            results.append(clean_sub)
                    j += 1
                break
            i += 1

        return results if results else [f"pool: {clean_name}"]
    def _parse_address_field(self, line_str: str) -> list:
        res = []
        if "[" in line_str and "]" in line_str:
            match = re.search(r'\[(.*?)\]', line_str)
            if match:
                items = match.group(1).split()
                for item in items:
                    res.append(item.strip(';'))
        else:
            val = line_str.replace("source-address", "").replace("destination-address", "").strip('; ')
            if val:
                res.append(val)
        return res

    def _parse_address_books_and_sets(self):
        """Парсит секции address-book и извлекает соответствия имен адресов и address-set в IP"""
        addr_map = {}
        set_map = {}
        i = 0
        n = len(self.lines)

        while i < n:
            line = self.lines[i].strip()
            if "address-book" in line and "{" in line:
                # Входим внутрь address-book
                i += 1
                brace_count = 1
                curr_set_name = None

                while i < n and brace_count > 0:
                    sub = self.lines[i].strip()
                    if "{" in sub:
                        brace_count += sub.count("{")
                        parts = sub.split()
                        if len(parts) >= 2 and parts[0] == "address-set":
                            curr_set_name = parts[1].strip('"\'')
                            set_map[curr_set_name] = []
                    if "}" in sub:
                        brace_count -= sub.count("}")
                        if brace_count <= 0:
                            break
                        if curr_set_name and brace_count == 1:
                            curr_set_name = None

                    # Одиночные address имя ip
                    if sub.startswith("address ") and sub.endswith(";"):
                        tokens = sub.replace("address", "").strip("; ").split()
                        if len(tokens) >= 2:
                            a_name = tokens[0].strip('"\'')
                            a_val = tokens[1].strip('"\'')
                            addr_map[a_name] = [a_val]
                            if curr_set_name:
                                set_map[curr_set_name].append(a_name)

                    # Внутри address-set строка с address имя
                    if curr_set_name and sub.startswith("address ") and sub.endswith(";"):
                        a_name = sub.replace("address", "").strip("; ").strip('"\'')
                        if a_name not in set_map[curr_set_name]:
                            set_map[curr_set_name].append(a_name)

                    i += 1
            i += 1
        return addr_map, set_map

    def _resolve_name_or_ip(self, name_or_ip: str, visited=None) -> list:
        """Рекурсивно резолвит имя адреса или address-set в список IP-адресов"""
        if visited is None:
            visited = set()

        clean_name = name_or_ip.strip('"\'')
        if clean_name in visited:
            return []
        visited.add(clean_name)

        # С лету инициализируем словары словарей, если еще не кешировали
        if not hasattr(self, '_addr_map') or not hasattr(self, '_set_map'):
            self._addr_map, self._set_map = self._parse_address_books_and_sets()

        # 1. Если это прямой IP/подсеть
        if "/" in clean_name or (clean_name.count(".") == 3 and clean_name.replace(".", "").isdigit()):
            return [clean_name]

        # 2. Если это конкретный адрес из address-book
        if clean_name in self._addr_map:
            res = []
            for item in self._addr_map[clean_name]:
                res.extend(self._resolve_name_or_ip(item, visited))
            return res

        # 3. Если это address-set (группа адресов)
        if clean_name in self._set_map:
            res = []
            for item in self._set_map[clean_name]:
                res.extend(self._resolve_name_or_ip(item, visited))
            return res

        # Если вообще не нашли, возвращаем как есть (чтобы не терять имя)
        return [clean_name]

    def get_details(self, line_num: int):
        if not (1 <= line_num <= len(self.lines)):
            return {"forms": {"pre_snat": "—", "post_snat": "—", "pre_dnat": "—", "post_dnat": "—"}}

        rule_start_idx = -1
        for idx in range(line_num - 1, -1, -1):
            if self.lines[idx].strip().startswith("rule "):
                rule_start_idx = idx
                break

        if rule_start_idx == -1:
            return {"forms": {"pre_snat": "—", "post_snat": "—", "pre_dnat": "—", "post_dnat": "—"}}

        rule_lines = []
        brace_count = 0
        started = False
        for idx in range(rule_start_idx, len(self.lines)):
            l = self.lines[idx]
            rule_lines.append(l.strip())
            if "{" in l:
                brace_count += l.count("{")
                started = True
            if "}" in l:
                brace_count -= l.count("}")
                if started and brace_count <= 0:
                    break
            src_addrs = []
            dst_addrs = []
            protocols = []
            dst_ports = []

            source_nat_pool = ""
            dest_nat_pool = ""
            static_nat_prefixes = []

            block_text = "\n".join(rule_lines)
            block_lower = block_text.lower()
            is_interface_snat = "interface;" in block_lower and "source-nat" in block_lower

            # --- ОБЪЯВЛЯЕМ ФЛАГИ ДО ЦИКЛА ---
            is_match_block = False
            is_then_block = False
            is_snat_block = False
            is_dnat_block = False
            is_static_nat_block = False
            is_prefix_subblock = False
            is_pool_subblock = False
            is_port_subblock = False

            # --- АВТОМАТ СОСТОЯНИЙ ДЛЯ ИЗВЛЕЧЕНИЯ ПУЛОВ ---
            in_then = False
            in_source_nat = False
            in_destination_nat = False
            in_static_nat = False
            in_pool = False
            in_prefix = False

            for l in rule_lines:
                l_strip = l.strip()

                # Проверка инлайн-записей пулов в секции then
                if l_strip.startswith("then {"):
                    in_then = True
                    continue

                if in_then:
                    # Инлайн-пулы одной строкой
                    # Инлайн-пулы одной строкой с точным regex
                    if "source-nat" in l_strip and "pool" in l_strip:
                        m = re.search(r'source-nat\s+pool\s+([^\s;]+)', l_strip)
                        if m:
                            source_nat_pool = m.group(1).strip('"\'')
                    elif "destination-nat" in l_strip and "pool" in l_strip:
                        m = re.search(r'destination-nat\s+pool\s+([^\s;]+)', l_strip)
                        if m:
                            dest_nat_pool = m.group(1).strip('"\'')
                    # Классические вложенные блоки
                    elif l_strip.startswith("source-nat {"):
                        in_source_nat = True
                    elif l_strip.startswith("destination-nat {"):
                        in_destination_nat = True
                    elif l_strip.startswith("static-nat {"):
                        in_static_nat = True
                    elif l_strip.startswith("pool {"):
                        in_pool = True
                    elif l_strip.startswith("prefix {"):
                        in_prefix = True
                    elif l_strip.endswith(";"):
                        clean_val = l_strip.rstrip(";")
                        if in_pool:
                            if in_source_nat:
                                source_nat_pool = clean_val
                            elif in_destination_nat:
                                dest_nat_pool = clean_val
                        elif in_prefix:
                            if "routing-instance" not in clean_val:
                                if clean_val not in static_nat_prefixes:
                                    static_nat_prefixes.append(clean_val)
                    elif l_strip == "}":
                        if in_pool:
                            in_pool = False
                        elif in_prefix:
                            in_prefix = False
                        elif in_source_nat:
                            in_source_nat = False
                        elif in_destination_nat:
                            in_destination_nat = False
                        elif in_static_nat:
                            in_static_nat = False
                        elif in_then:
                            in_then = False

                # Стандартный обход для match и остальных секций
                if "match {" in l:
                    is_match_block = True
                    continue
                elif "then {" in l:
                    is_match_block = False
                    is_then_block = True
                    continue
                elif "destination-port {" in l:
                    is_port_subblock = True
                    continue
                elif l == "}":
                    if is_port_subblock:
                        is_port_subblock = False
                    elif is_match_block:
                        is_match_block = False
                    elif is_then_block:
                        is_then_block = False
                    continue

                # Разбор секции match
                if is_match_block:
                    if "source-address-name" in l:
                        raw_val = l.replace("source-address-name", "").strip(';[] ')
                        for token in raw_val.split():
                            src_addrs.extend(self._resolve_name_or_ip(token))
                    elif "destination-address-name" in l:
                        raw_val = l.replace("destination-address-name", "").strip(';[] ')
                        for token in raw_val.split():
                            dst_addrs.extend(self._resolve_name_or_ip(token))
                    elif "source-address" in l:
                        src_addrs.extend(self._parse_address_field(l))
                    elif "destination-address" in l:
                        dst_addrs.extend(self._parse_address_field(l))
                    elif "protocol" in l:
                        proto_val = l.replace("protocol", "").strip('; ')
                        if proto_val not in protocols:
                            protocols.append(proto_val)
                    elif is_port_subblock and l.endswith(";"):
                        p = l.rstrip(';')
                        if p not in dst_ports:
                            dst_ports.append(p)
                    elif not is_port_subblock and "port" in l:
                        parts = l.split()
                        for p in parts:
                            clean_p = p.rstrip(';')
                            if clean_p.isdigit() and clean_p not in dst_ports:
                                dst_ports.append(clean_p)

            # Разбор секции then (NAT)
            # Разбор секции then (NAT)
            if is_then_block:
                if "interface;" in l:
                    is_interface_snat = True

                if "source-nat" in l and "{" in l:
                    is_snat_block = True
                elif "destination-nat" in l and "{" in l:
                    is_dnat_block = True

                if is_pool_subblock and l.endswith(";"):
                    p_name = l.rstrip(';')
                    if is_snat_block:
                        source_nat_pool = p_name
                    elif is_dnat_block:
                        dest_nat_pool = p_name

                if is_prefix_subblock and l.endswith(";"):
                    pref_val = l.rstrip(";")
                    if "routing-instance" not in pref_val:
                        if pref_val not in static_nat_prefixes:
                            static_nat_prefixes.append(pref_val)

        # --- ФОРМИРОВАНИЕ СУФФИКСОВ С УЧЕТОМ ПРОТОКОЛА ---
        proto_str = protocols[0] if protocols else ""

        if dst_ports and proto_str:
            port_suffix = f":{proto_str}/{', '.join(dst_ports)}"
        elif dst_ports:
            port_suffix = f":{', '.join(dst_ports)}"
        elif proto_str:
            port_suffix = f":{proto_str}/any"
        else:
            port_suffix = ""

        # 1. Source NAT
        src_orig = "\n".join(src_addrs) if src_addrs else "any"

        if is_interface_snat:
            src_trans = "Interface IP (Dynamic PAT)"
        elif source_nat_pool:
            pool_lines = self._find_juniper_pool_content(source_nat_pool)
            src_trans = "\n".join(pool_lines)
        else:
            src_trans = src_orig

        # 2. Destination NAT / Static NAT — Original
        dst_base_list = dst_addrs if dst_addrs else ["any"]

        if dst_base_list != ["any"] and port_suffix:
            formatted_orig = [f"{addr}{port_suffix}" for addr in dst_base_list]
            dst_orig = "\n".join(formatted_orig)
        else:
            proto_info = f" (proto: {', '.join(protocols)})" if protocols else ""
            port_info = f" (port: {', '.join(dst_ports)})" if dst_ports else ""
            dst_orig = "\n".join([f"{addr}{proto_info}{port_info}" for addr in dst_base_list])

        # 3. Destination NAT / Static NAT — Translated
        if static_nat_prefixes:
            formatted_static = [f"{p}{port_suffix}" if port_suffix else p for p in static_nat_prefixes]
            dst_trans = "\n".join(formatted_static)
        elif dest_nat_pool:
            mapped_items = self._find_juniper_pool_content(dest_nat_pool)
            formatted_mapped = []
            for item in mapped_items:
                if " port " in item:
                    ip_part, p_part = item.split(" port ")
                    p_clean = p_part.strip()
                    item_with_proto = f"{ip_part.strip()}:{proto_str}/{p_clean}" if proto_str else f"{ip_part.strip()}:{p_clean}"
                    formatted_mapped.append(item_with_proto)
                else:
                    formatted_mapped.append(f"{item}{port_suffix}" if port_suffix else item)
            dst_trans = "\n".join(formatted_mapped)
        else:
            dst_trans = dst_orig if (source_nat_pool or is_interface_snat) else "—"

        if (source_nat_pool or is_interface_snat) and not dest_nat_pool and not static_nat_prefixes:
            dst_trans = dst_orig

        def format_block(val):
            if not val:
                return "—"
            clean_lines = [str(x).strip() for x in str(val).splitlines() if str(x).strip()]
            return "\n".join(clean_lines) if clean_lines else "—"

        return {
            "forms": {
                "pre_snat": format_block(src_orig),
                "post_snat": format_block(src_trans),
                "pre_dnat": format_block(dst_orig),
                "post_dnat": format_block(dst_trans)
            }
        }

class Detail_Eltex_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        # Можно будет сразу распарсить глобальные object-group, если они есть в конфиге Eltex
        self._net_groups, self._port_groups = self._parse_eltex_object_groups()

    def _get_group_values(self, group_dict, target_name):
        """Ищет группу в словаре без учета регистра, предотвращая конфликты"""
        target_lower = target_name.strip('"\'').lower()
        for k, v in group_dict.items():
            if k.lower() == target_lower:
                return v
        return None

    def _parse_eltex_object_groups(self):
        """Парсит object-group network и object-group service, сохраняя оригинальные ключи"""
        net_groups = {}
        port_groups = {}
        i = 0
        n = len(self.lines)

        while i < n:
            line = self.lines[i].strip()
            if line.startswith("object-group network"):
                parts = line.split()
                if len(parts) >= 3:
                    group_name = parts[2].strip('"\'')  # Сохраняем оригинал!
                    net_groups[group_name] = []
                    i += 1
                    while i < n and "exit" not in self.lines[i].strip():
                        sub = self.lines[i].strip()
                        if "prefix" in sub or "ip address" in sub:
                            addr = sub.replace("ip address", "").replace("ip prefix", "").replace("prefix", "").strip()
                            if addr and addr not in net_groups[group_name]:
                                net_groups[group_name].append(addr)
                        i += 1
            elif line.startswith("object-group service"):
                parts = line.split()
                if len(parts) >= 3:
                    group_name = parts[2].strip('"\'')  # Сохраняем оригинал!
                    port_groups[group_name] = []
                    i += 1
                    while i < n and "exit" not in self.lines[i].strip():
                        sub = self.lines[i].strip()
                        if sub:
                            nums = re.findall(r'\d+', sub)
                            for num in nums:
                                if num not in port_groups[group_name]:
                                    port_groups[group_name].append(num)
                        i += 1
            i += 1
        return net_groups, port_groups
    def get_details(self, line_num: int):
        if not (1 <= line_num <= len(self.lines)):
            return {"forms": {"pre_snat": "—", "post_snat": "—", "pre_dnat": "—", "post_dnat": "—"}}

        # 1. Ищем начало правила "rule <ID>" вверх от строки
        rule_start_idx = -1
        for idx in range(line_num - 1, -1, -1):
            l_str = self.lines[idx].strip()
            if l_str.startswith("rule "):
                rule_start_idx = idx
                break

        if rule_start_idx == -1:
            return {"forms": {"pre_snat": "—", "post_snat": "—", "pre_dnat": "—", "post_dnat": "—"}}

        # 2. Собираем тело правила до строки "exit"
        rule_lines = []
        for idx in range(rule_start_idx, len(self.lines)):
            l = self.lines[idx]
            rule_lines.append(l.strip())
            if l.strip() == "exit":
                break

        block_text = "\n".join(rule_lines)
        block_lower = block_text.lower()

        # 3. Проверка на выключенное правило (off или отсутствие enable)
        if "source-nat off" in block_lower:
            return {"forms": {"pre_snat": "—", "post_snat": "—", "pre_dnat": "—", "post_dnat": "—"}}

        src_addrs = []
        dst_addrs = []
        protocols = []
        dst_ports = []
        snat_action_target = ""
        is_interface_snat = False

        # 4. Разбор строк правила Eltex
        # 4. Разбор строк правила Eltex
        for l in rule_lines:
            # Source address
            # Source address (всегда в lower() для поиска)
            # Source address
            if "source-address prefix" in l:
                val = l.replace("match source-address prefix", "").strip()
                if val:
                    src_addrs.append(val)
            elif "source-address object-group network" in l:
                g_name = l.split("object-group network")[-1].strip()
                found_vals = self._get_group_values(self._net_groups, g_name)
                if found_vals is not None:
                    src_addrs.extend(found_vals)
                else:
                    src_addrs.append(f"group: {g_name}")

            # Destination address
            if "destination-address prefix" in l:
                val = l.replace("match destination-address prefix", "").strip()
                if val:
                    dst_addrs.append(val)
            elif "destination-address object-group network" in l:
                g_name = l.split("object-group network")[-1].strip()
                found_vals = self._get_group_values(self._net_groups, g_name)
                if found_vals is not None:
                    dst_addrs.extend(found_vals)
                else:
                    dst_addrs.append(f"group: {g_name}")

            # Protocol
            if "match protocol" in l:
                proto = l.replace("match protocol", "").strip()
                if proto and proto not in protocols:
                    protocols.append(proto)

            # Ports
                    # Ports
            if "destination-port" in l:
                if "object-group" in l:
                    # Извлекаем имя группы после ключевого слова object-group (и убираем возможные service/network если есть)
                    parts = l.split("object-group")
                    if len(parts) > 1:
                        pg_name = parts[1].replace("service", "").replace("network", "").strip().strip('"\'')
                        found_ports = self._get_group_values(self._port_groups, pg_name)
                        if found_ports is not None:
                            dst_ports.extend(found_ports)
                        else:
                            dst_ports.append(pg_name)
                else:
                    p_val = l.replace("match destination-port", "").strip()
                    if p_val:
                        dst_ports.append(p_val)

            # Actions (SNAT)
            if "action source-nat interface" in l:
                is_interface_snat = True
            elif "action source-nat netmap" in l:
                snat_action_target = l.replace("action source-nat netmap", "").strip()
        # Формирование карточек (по аналогии с Juniper)
        proto_str = protocols[0] if protocols else ""

        if dst_ports and proto_str:
            port_suffix = f":{proto_str}/{', '.join(dst_ports)}"
        elif dst_ports:
            port_suffix = f":{', '.join(dst_ports)}"
        elif proto_str:
            port_suffix = f":{proto_str}/any"
        else:
            port_suffix = ""

        # Формирование карточек источников (Source NA
        # Формирование карточек источников (Source NAT)
        src_orig = "\n".join(src_addrs) if src_addrs else "any"

        if is_interface_snat:
            src_trans = "Interface IP (Dynamic PAT)"
        elif snat_action_target:
            src_trans = snat_action_target
        else:
            src_trans = src_orig

        # Если оригинал и трансляция источника совпадают (нет SNAT), можно оставить оригинал или поставить "—"
        # Для SNAT правила pre_snat = исходный IP, post_snat = транслированный.

        # Формирование карточек назначения (Destination)
        dst_base_list = dst_addrs if dst_addrs else ["any"]
        if dst_base_list != ["any"] and port_suffix:
            formatted_orig = [f"{addr}{port_suffix}" for addr in dst_base_list]
            dst_orig = "\n".join(formatted_orig)
        else:
            dst_orig = "\n".join(dst_base_list)

        # Так как это чистое SN правило, дестинация не меняется.
        # Если префикс/оригинал совпадает с транзитом, делаем "—" для Translated Destination,
        # либо приравниваем к оригинальному, если логика интерфейса требует отображения.
        # По вашему запросу: убираем лишнее / приводим к "—", если нет DNAT.
        dst_trans = dst_orig

        def format_block(val):
            if not val or val == "—":
                return "—"
            clean_lines = [str(x).strip() for x in str(val).splitlines() if str(x).strip()]
            return "\n".join(clean_lines) if clean_lines else "—"

        # Если post_snat совпадает с pre_snat и это не интерфейс/нетмап, то трансляции по сути нет
        final_post_snat = format_block(src_trans)
        final_pre_snat = format_block(src_orig)

        final_pre_dnat = format_block(dst_orig)
        final_post_dnat = format_block(dst_trans)

        return {
            "forms": {
                "pre_snat": final_pre_snat,
                "post_snat": final_post_snat,
                "pre_dnat": final_pre_dnat,
                "post_dnat": final_post_dnat
            }
        }


class Detail_PIX_Parser:
    def __init__(self, config_text: str):
        self.config_text = config_text
        self.lines = config_text.splitlines()
        self.name_mappings = self._parse_pix_names()
        self.global_pools = self._parse_pix_globals()
        self.acl_entries = self._parse_pix_acls()

    def _parse_pix_names(self):
        """Парсит строки вида: name 10.78.2.2 dc description AD Controller"""
        names = {}
        for line in self.lines:
            l = line.strip()
            if l.startswith("name "):
                parts = l.split()
                if len(parts) >= 3:
                    ip_addr = parts[1]
                    obj_name = parts[2].lower()
                    names[obj_name] = ip_addr
        return names

    def _parse_pix_globals(self):
        """Парсит команды global для пулов динамического NAT"""
        globals_dict = {}
        for line in self.lines:
            l = line.strip()
            if l.startswith("global "):
                match_id = re.search(r'\([^\)]+\)\s+(\d+)', l)
                if match_id:
                    nat_id = match_id.group(1)
                    if nat_id not in globals_dict:
                        globals_dict[nat_id] = []
                    globals_dict[nat_id].append(l)
        return globals_dict

    def _resolve_name_or_ip(self, token: str) -> str:
        """Заменяет символьное имя (например, dc) на IP из словаря names, если оно там есть"""
        token_lower = token.strip().lower()
        if token_lower in self.name_mappings:
            return f"{self.name_mappings[token_lower]}/32"
        return token

    def _get_target_interface(self, line: str) -> str:
        """Извлекает исходящий/целевой интерфейс из скобок static (real_if, mapped_if)"""
        match = re.search(r'\(([^,]+),\s*([^\)]+)\)', line)
        if match:
            return match.group(2).strip()
        return "outside"

    def _parse_pix_acls(self):
        """Парсит строки access-list и извлекает часть начиная с 'permit ' (или 'deny ')"""
        # Пример: access-list inside_nat_outbound_2 extended permit ip object-group DM_INLINE_NETWORK_2 host 10.64.255.78
        # Результат для этого имени: ["permit ip object-group DM_INLINE_NETWORK_2 host 10.64.255.78"]
        acls = {}
        for line in self.lines:
            l = line.strip()
            if l.startswith("access-list "):
                parts = l.split()
                if len(parts) >= 3:
                    acl_name = parts[1].lower()
                    # Ищем позицию 'permit ' или 'deny ' в строке
                    match = re.search(r'\b(permit\b.*)', l, flags=re.IGNORECASE)
                    if not match:
                        match = re.search(r'\b(deny\b.*)', l, flags=re.IGNORECASE)
                    if match:
                        rule_body = match.group(1).strip()
                        acls.setdefault(acl_name, [])
                        if rule_body not in acls[acl_name]:
                            acls[acl_name].append(rule_body)
        return acls

    def _get_acl_entries(self, acl_name: str):
        """Возвращает список строк 'permit ...' для заданного имени ACL"""
        name_lower = acl_name.strip().lower()
        if name_lower in self.acl_entries and self.acl_entries[name_lower]:
            return self.acl_entries[name_lower]

        # Запасной вариант: если в конфиге есть ACL с таким префиксом (например, inside_nat_outbound_2)
        prefixed = []
        for k, v in self.acl_entries.items():
            if k.startswith(name_lower):
                for item in v:
                    if item not in prefixed:
                        prefixed.append(item)
        return prefixed

    def _apply_netmask_if_present(self, addr: str, netmask: str | None, target_if: str) -> str:
        """Раскрывает name/interface и при наличии netmask добавляет /префикс (или /маску)."""
        if not addr or addr in ("any", "—"):
            return addr

        if addr.lower() == "interface":
            base = f"interface {target_if}"
            return f"{base}/{self._mask_to_prefix(netmask)}" if netmask else base

        resolved = self._resolve_name_or_ip(addr)
        # _resolve_name_or_ip может вернуть "10.78.2.2/32" — берем чистый IP, если явно задан netmask
        base_ip = resolved.split("/")[0] if netmask else resolved

        if netmask:
            prefix = self._mask_to_prefix(netmask)
            return f"{base_ip}/{prefix}"
        return base_ip

    def _mask_to_prefix(self, mask: str) -> str:
        """Переводит 255.255.255.0 в '24'; при ошибке возвращает саму маску."""
        mask = mask.strip()
        if mask.isdigit():
            return mask
        try:
            return str(ipaddress.IPv4Network(f"0.0.0.0/{mask}", strict=False).prefixlen)
        except ValueError:
            return mask

    def get_details(self, line_num: int):
        if not (1 <= line_num <= len(self.lines)):
            return {"forms": {"pre_snat": "—", "post_snat": "—", "pre_dnat": "—", "post_dnat": "—"}}

        line_str = self.lines[line_num - 1].strip()
        block_lower = line_str.lower()

        # Сбрасываем по умолчанию в "—"
        src_orig, src_trans = "—", "—"
        dst_orig, dst_trans = "—", "—"

        # --- РАЗБОР СТАТИЧЕСКОГО NAT / PORT FORWARDING (static) ---
        # --- РАЗБОР СТАТИЧЕСКОГО NAT / PORT FORWARDING (static) ---
        if line_str.startswith("static"):
            parts = line_str.split()
            target_if = self._get_target_interface(line_str)

            # Очищаем строку от хвостовых лимитов соединений: "tcp 256 128" или "udp 256"
            cleaned_line = re.sub(r'\s+(?:tcp|udp)\s+\d+(?:\s+\d+)?\s*$', '', line_str, flags=re.IGNORECASE).strip()
            c_parts = cleaned_line.split()
            c_lower = cleaned_line.lower()

            # Протокол PAT в static идет сразу после (if1,if2): static (if1,if2) tcp <map_ip> <map_port> <real_ip> <real_port> ...
            is_pat = len(c_parts) >= 7 and c_parts[2].lower() in ("tcp", "udp")

            netmask = None
            if "netmask" in c_lower:
                try:
                    nm_idx = [p.lower() for p in c_parts].index("netmask")
                    if nm_idx + 1 < len(c_parts):
                        netmask = c_parts[nm_idx + 1]
                except ValueError:
                    pass
                if is_pat:
                    proto = c_parts[2].lower()
                    mapped_ip_raw = c_parts[3]
                    mapped_port = c_parts[4]
                    real_ip_raw = c_parts[5]
                    real_port = c_parts[6]

                    map_host = self._apply_netmask_if_present(mapped_ip_raw, netmask, target_if)
                    real_host = self._apply_netmask_if_present(real_ip_raw, netmask, target_if)

                    src_orig = "any"
                    src_trans = "—"

                    dst_orig = f"{map_host}:{proto}/{mapped_port}" if mapped_port != "any" else map_host
                    dst_trans = f"{real_host}:{proto}/{real_port}" if real_port != "any" else real_host
                else:
                    # Статический NAT без портов: static (if1,if2) <mapped_ip> <real_ip> [netmask <mask>]
                    ip_candidates = []
                    skip_next = False
                    for p in c_parts[2:]:
                        if skip_next:
                            skip_next = False
                            continue
                        p_low = p.lower()
                        if p_low == "netmask":
                            skip_next = True
                            continue
                        if p_low in ("interface", "any"):
                            ip_candidates.append(p)
                            continue
                        clean_p = p.strip("(),")
                        if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', clean_p) or clean_p.lower() in self.name_mappings:
                            ip_candidates.append(clean_p)

                    if len(ip_candidates) >= 2:
                        mapped_ip_raw = ip_candidates[0]
                        real_ip_raw = ip_candidates[1]

                        # src_orig = self._apply_netmask_if_present(real_ip_raw, netmask, target_if)
                        # src_trans = self._apply_netmask_if_present(mapped_ip_raw, netmask, target_if)
                        # dst_orig = "—"
                        # dst_trans = "—"

                    def _format_static_addr(token: str, mask_str: str) -> str:
                        if token.lower() == "interface":
                            return f"interface {target_if}"
                        resolved = self._resolve_name_or_ip(token)
                        if "/" in resolved:
                            base_ip = resolved.split("/")[0]
                            mask_to_use = mask_str if mask_str != "255.255.255.255" else "255.255.255.255"
                        else:
                            base_ip = resolved
                            mask_to_use = mask_str
                        try:
                            return str(ipaddress.ip_network(f"{base_ip}/{mask_to_use}", strict=False))
                        except ValueError:
                            return base_ip

                    src_orig = _format_static_addr(real_ip_raw, netmask)
                    src_trans = _format_static_addr(mapped_ip_raw, netmask)
                    dst_orig = "—"
                    dst_trans = "—"

        elif line_str.startswith("nat"):
            parts = line_str.split()
            match_id = re.search(r'\([^\)]+\)\s+(\d+)', line_str)
            nat_id = match_id.group(1) if match_id else None

            if "access-list" in block_lower:
                acl_name = parts[-1] if len(parts) > 0 else "unknown_acl"
                found_rules = self._get_acl_entries(acl_name)
                if found_rules:
                    src_orig = "\n".join(found_rules)
                else:
                    src_orig = f"ACL: {acl_name}"
            else:
                if len(parts) >= 5:
                    ip_addr = parts[3]
                    netmask = parts[4]
                    try:
                        net = ipaddress.ip_network(f"{ip_addr}/{netmask}", strict=False)
                        src_orig = str(net)
                    except ValueError:
                        src_orig = f"{ip_addr} {netmask}"

            if nat_id and nat_id in self.global_pools:
                src_trans = "\n".join(self.global_pools[nat_id])
            else:
                src_trans = f"Dynamic Pool (ID: {nat_id})" if nat_id else "Dynamic Pool"

            # Для динамического SNAT дестинация не меняется
            dst_orig = "—"
            dst_trans = "—"


        def format_block(val):
            if not val:
                return "—"
            clean_lines = [str(x).strip() for x in str(val).splitlines() if str(x).strip()]
            return "\n".join(clean_lines) if clean_lines else "—"

        final_pre_snat = format_block(src_orig)
        final_post_snat = format_block(src_trans)

        # Если одно из значений "any", а другое "—", или если они одинаковые — приводим к единому значению
        if {final_pre_snat, final_post_snat} == {"any", "—"}:
            final_pre_snat = "any"
            final_post_snat = "any"
        elif final_pre_snat == final_post_snat:
            final_post_snat = final_pre_snat

        final_pre_dnat = format_block(dst_orig)
        final_post_dnat = format_block(dst_trans)

        if {final_pre_dnat, final_post_dnat} == {"any", "—"}:
            final_pre_dnat = "any"
            final_post_dnat = "any"
        elif final_pre_dnat == final_post_dnat:
            final_post_dnat = final_pre_dnat

        return {
            "forms": {
                "pre_snat": final_pre_snat,
                "post_snat": final_post_snat,
                "pre_dnat": final_pre_dnat,
                "post_dnat": final_post_dnat
            }
        }
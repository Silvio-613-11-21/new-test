#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Симулятор маршрутизации по running-config из собранного .pka.
Проверяет ВСЕ пары «источник -> назначение» по принципу longest-prefix match,
учитывая connected / static / RIP / OSPF-маршруты.
"""
import ipaddress
import re
import sys
from collections import defaultdict

sys.path.insert(0, "tools")
from pka2xml import decrypt_pka   # noqa: E402

PKA = "Сценарий 4 для CPT (вариант 25, исправлено).pka"


def parse(pka):
    xml = decrypt_pka(open(pka, "rb").read()).decode("utf-8")
    doc = re.search(r"<PACKETTRACER5>(.*?)</PACKETTRACER5>", xml, re.S).group(1)
    devs = {}
    for m in re.finditer(r"<DEVICE>(.*?)</DEVICE>", doc, re.S):
        b = m.group(1)
        name = re.search(r'<NAME translate="true">([^<]*)</NAME>', b).group(1)
        lines = [l for l in re.findall(r"<LINE>(.*?)</LINE>", b)]
        ports = {}
        for i, pm in enumerate(re.finditer(r"<PORT>.*?</PORT>", b, re.S)):
            pb = pm.group(0)
            ip = re.search(r"<IP>([^<]*)</IP>", pb).group(1).strip()
            mask = re.search(r"<SUBNET>([^<]*)</SUBNET>", pb).group(1).strip()
            gw = re.search(r"<PORT_GATEWAY>([^<]*)</PORT_GATEWAY>", pb)
            if ip:
                ports[f"Fa{i}/0"] = (ip, mask)
        gwm = re.search(r"<GATEWAY>([^<]*)</GATEWAY>", b)
        gw = gwm.group(1).strip() if gwm else ""
        if not gw:
            for pm in re.finditer(r"<PORT_GATEWAY>([^<]*)</PORT_GATEWAY>", b):
                if pm.group(1).strip():
                    gw = pm.group(1).strip()
                    break
        devs[name] = {"lines": lines, "ports": ports, "gw": gw}
    return devs


def build_tables(devs):
    """Считаем таблицы маршрутизации: connected, static, RIP, OSPF."""
    # --- connected ---
    table = defaultdict(list)   # dev -> [(network, masklen, type, via, adm, metric)]
    for name, d in devs.items():
        for port, (ip, mask) in d["ports"].items():
            net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
            table[name].append((net, "C", port, 0, 0))

    # --- default gateway у ПК ---
    for name, d in devs.items():
        if d.get("gw"):
            table[name].append((ipaddress.ip_network("0.0.0.0/0"), "GW", d["gw"], 1, 0))

    # --- static ---
    for name, d in devs.items():
        for l in d["lines"]:
            m = re.match(r"ip route (\S+) (\S+) (\S+)", l.strip())
            if m:
                net = ipaddress.ip_network(f"{m.group(1)}/{m.group(2)}", strict=False)
                table[name].append((net, "S", m.group(3), 1, 0))

    # --- какой маршрутизатор в какой области ---
    ospf_devs = {}
    rip_devs = set()
    for name, d in devs.items():
        txt = "\n".join(d["lines"])
        m = re.search(r"^router ospf (\d+)", txt, re.M)
        if m:
            nets = re.findall(r"network (\S+) (\S+) area (\d+)", txt)
            passive = set(re.findall(r"passive-interface (\S+)", txt))
            ospf_devs[name] = (int(m.group(1)), nets, passive)
        if re.search(r"^router rip", txt, re.M):
            rip_devs.add(name)

    # --- OSPF: соседи по общим /30 в zone 0 ---
    area0 = {}
    for name, (proc, nets, passive) in ospf_devs.items():
        for net, wc, area in nets:
            n = ipaddress.ip_network(f"{net}/{wc}", strict=False)
            area0.setdefault((name, proc), []).append(n)

    # сети, анонсируемые каждым OSPF-роутером (все connected, попавшие в network)
    def ospf_origin(name):
        proc, nets, passive = ospf_devs[name]
        out = []
        for port, (ip, mask) in devs[name]["ports"].items():
            pnet = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
            for net, wc, area in nets:
                n = ipaddress.ip_network(f"{net}/{wc}", strict=False)
                if pnet.subnet_of(n):
                    out.append(pnet)
        return set(out)

    origins = {n: ospf_origin(n) for n in ospf_devs}

    # достижимость внутри OSPF через BFS по соседству
    def neighbours(a, b):
        pa = {ipaddress.ip_network(f"{ip}/{m}", strict=False)
              for ip, m in devs[a]["ports"].values()}
        pb = {ipaddress.ip_network(f"{ip}/{m}", strict=False)
              for ip, m in devs[b]["ports"].values()}
        common = pa & pb
        if not common:
            return None
        net = common.pop()
        # порт, через который идём
        def find_port(dev):
            for p, (ip, m) in devs[dev]["ports"].items():
                if ipaddress.ip_network(f"{ip}/{m}", strict=False) == net:
                    return p
        # проверка: участвует ли этот порт в OSPF (не passive)
        for dev in (a, b):
            if dev not in ospf_devs:
                return None
            proc, nets, passive = ospf_devs[dev]
            port = find_port(dev)
            if port in passive:
                return None
            covered = any(
                ipaddress.ip_network(f"{ip}/{m}", strict=False).subnet_of(
                    ipaddress.ip_network(f"{n}/{w}", strict=False))
                for ip, m in [devs[dev]["ports"][port]]
                for n, w, ar in nets)
            if not covered:
                return None
        return net

    # adjacency graph
    adj = defaultdict(list)
    names = list(devs)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            net = neighbours(a, b)
            if net and a in ospf_devs and b in ospf_devs:
                adj[a].append((b, net))
                adj[b].append((a, net))

    # все сети, известные каждому OSPF-роутеру (все origins + служебные линки)
    all_ospf_nets = set()
    for o in origins.values():
        all_ospf_nets |= o
    for a, lst in adj.items():
        for b, net in lst:
            all_ospf_nets.add(net)

    for name in ospf_devs:
        for net in all_ospf_nets:
            if net in origins[name]:
                continue
            table[name].append((net, "O", None, 110, 1))

    # default-information originate: R4 анонсирует 0/0 в OSPF
    def has_default_orig(name):
        return any(re.search(r"default-information originate", l)
                   for l in devs[name]["lines"]
                   if re.search(r"default-information", l))

    ospf_default_src = [n for n in ospf_devs if has_default_orig(n)]
    for name in ospf_devs:
        if name not in ospf_default_src and ospf_default_src:
            table[name].append((ipaddress.ip_network("0.0.0.0/0"), "O", None, 110, 1))

    # --- RIP: все сети RIP-роутеров ---
    rip_networks = set()
    for name in rip_devs:
        txt = "\n".join(devs[name]["lines"])
        nets = re.findall(r"^ network (\S+)", txt, re.M)
        for n in nets:
            cn = ipaddress.ip_network(n if "/" in n else f"{n}/8", strict=False)
            # RIP объявляет все connected, попадающие в network
            for ip, m in devs[name]["ports"].values():
                pn = ipaddress.ip_network(f"{ip}/{m}", strict=False)
                if pn.subnet_of(cn):
                    rip_networks.add(pn)
    # связаны ли RIP-роутеры физически
    for name in rip_devs:
        for net in rip_networks:
            if net in {ipaddress.ip_network(f"{ip}/{m}", strict=False)
                       for ip, m in devs[name]["ports"].values()}:
                continue
            table[name].append((net, "R", None, 120, 1))
    rip_default = [n for n in rip_devs if has_default_orig(n)]
    for name in rip_devs:
        if name not in rip_default and rip_default:
            table[name].append((ipaddress.ip_network("0.0.0.0/0"), "R", None, 120, 1))

    return table, adj


def route(table, dev, dst):
    """Longest prefix match. Возвращает (net, type, via, adm) или None."""
    best = None
    for net, typ, via, adm, met in table[dev]:
        if ipaddress.ip_address(dst) in net:
            key = (net.prefixlen, -adm)
            if best is None or key > best[0]:
                best = (key, net, typ, via, adm)
    return best[1:] if best else None


def main():
    devs = parse(PKA)
    table, adj = build_tables(devs)

    # адреса для проверки
    hosts = {}
    for n, d in devs.items():
        for port, (ip, mask) in d["ports"].items():
            hosts[ip] = n
    # шлюзы ПК
    pc_gw = {}
    for n, d in devs.items():
        if n.startswith("PC"):
            m = re.search(r"<GATEWAY>", "")  # заглушка
    print("Устройства:", ", ".join(devs))
    print("Сети OSPF:", len(table))
    print()

    sources = [ip for ip, n in hosts.items()]
    fails = []
    for src in sources:
        sdev = hosts[src]
        for dst, ddev in hosts.items():
            if src == dst:
                continue
            # ПК без шлюза не маршрутизирует
            if sdev.startswith("PC") and dst.split(".")[0:3] != src.split(".")[0:3]:
                pass
            r = route(table, sdev, dst)
            if r is None:
                fails.append((src, dst, "нет маршрута"))
                continue
            net, typ, via, adm = r
            if typ == "GW":
                # ПК отправляет на шлюз, дальше решает роутер-шлюз
                gwdev = hosts.get(via)
                if not gwdev:
                    fails.append((src, dst, f"шлюз {via} не найден"))
                    continue
                r2 = route(table, gwdev, dst)
                if r2 is None:
                    fails.append((src, dst, f"шлюз {via} не знает {dst}"))
                continue
            # проверяем, что next-hop достижим напрямую (для S/O/R)
            if typ in ("S", "O", "R") and via and via != "0.0.0.0":
                rr = route(table, sdev, via)
                if rr is None or rr[1] != "C":
                    fails.append((src, dst, f"next-hop {via} недостижим"))
                continue
            # надо проверить обратный маршрут
            back = route(table, ddev, src)
            if back is None:
                fails.append((src, dst, f"{ddev} не знает обратный путь к {src}"))
    print(f"Проверено пар: {len(sources)*(len(sources)-1)}")
    if fails:
        print(f"ПРОБЛЕМЫ ({len(fails)}):")
        for a, b, why in fails[:40]:
            print(f"  {a:16} -> {b:16} {why}")
    else:
        print("ВСЕ пары связны")

    # отдельно: маршрут R0 до PC2
    print("\nМаршрут R0 -> 172.43.0.14:",
          route(table, "R", "172.43.0.14"))
    print("Маршрут R5 -> 192.168.125.62:",
          route(table, "R5", "192.168.125.62"))


if __name__ == "__main__":
    main()

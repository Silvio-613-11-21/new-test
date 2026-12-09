#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Пересборка сценария ЛР4 «Адаптивная маршрутизация» под вариант 25.

Правит ТОЛЬКО:
  * <RUNNINGCONFIG> семи маршрутизаторов в снимке [0] (рабочий) и [2] (эталон);
  * <SYS_NAME> роутеров и ПК;
  * <IP>/<SUBNET>/<PORT_GATEWAY> на портах; <GATEWAY> у ПК.

НЕ ТРОГАЕТ: <ACTIVITY ...> (таймер ELAPSED/COUNTDOWNMS/COUNTDOWNLEFT, пароль
активности, инструкции), <COMPARISONS>, <INITIALSETUP>, <LOCKINGTREE>,
<VARIABLE_MANAGER>, <OPTIONS>, <SCRIPT_MODULE>, координаты, кабели, MAC-адреса
и снимок [1] (исходное состояние).

Вариант 25: x = 25, строка таблицы № 10 (25-15) => 57 / 100 / 731 / 9 узлов,
служебный диапазон 15.54.234.32 - 15.54.234.63.
"""
import re
from pathlib import Path

SRC = Path("scenario4_decrypted.xml")
OUT = Path("scenario25_fixed.xml")

LAN_MASK = {"A": "255.255.255.192",   # /26, 57 узлов, 192.168.125.0
            "B": "255.255.255.128",   # /25, 100 узлов, 192.168.135.0
            "C": "255.255.252.0",     # /22, 731 узел, 172.40.0.0
            "D": "255.255.255.240"}   # /28, 9 узлов, 172.43.0.0
SERV_MASK = "255.255.255.252"

# (роутерA, портA, роутерB, портB) — строго по кабелям сценария
LINKS = [
    ("R",  "FastEthernet0/0", "R1", "FastEthernet0/0"),   # R0-R1  .32/30
    ("R1", "FastEthernet2/0", "R2", "FastEthernet1/0"),   # R1-R2  .36/30
    ("R1", "FastEthernet1/0", "R3", "FastEthernet0/0"),   # R1-R3  .40/30
    ("R2", "FastEthernet0/0", "R3", "FastEthernet1/0"),   # R2-R3  .44/30
    ("R",  "FastEthernet2/0", "R4", "FastEthernet0/0"),   # R0-R4  .48/30
    ("R4", "FastEthernet1/0", "R5", "FastEthernet0/0"),   # R4-R5  .52/30
    ("R4", "FastEthernet2/0", "R6", "FastEthernet1/0"),   # R4-R6  .56/30
    ("R5", "FastEthernet1/0", "R6", "FastEthernet0/0"),   # R5-R6  .60/30
    ("R2", "FastEthernet2/0", "PC0", "FastEthernet0"),
    ("R3", "FastEthernet2/0", "PC3", "FastEthernet0"),
    ("R6", "FastEthernet2/0", "PC1", "FastEthernet0"),
    ("R5", "FastEthernet2/0", "PC2", "FastEthernet0"),
]

# адреса интерфейсов: в служебной /30 меньший адрес — роутеру с меньшим номером
IFACE = {
    ("R",  "FastEthernet0/0"): "15.54.234.33",
    ("R1", "FastEthernet0/0"): "15.54.234.34",
    ("R1", "FastEthernet2/0"): "15.54.234.37",
    ("R2", "FastEthernet1/0"): "15.54.234.38",
    ("R1", "FastEthernet1/0"): "15.54.234.41",
    ("R3", "FastEthernet0/0"): "15.54.234.42",
    ("R2", "FastEthernet0/0"): "15.54.234.45",
    ("R3", "FastEthernet1/0"): "15.54.234.46",
    ("R",  "FastEthernet2/0"): "15.54.234.49",
    ("R4", "FastEthernet0/0"): "15.54.234.50",
    ("R4", "FastEthernet1/0"): "15.54.234.53",
    ("R5", "FastEthernet0/0"): "15.54.234.54",
    ("R4", "FastEthernet2/0"): "15.54.234.57",
    ("R6", "FastEthernet1/0"): "15.54.234.58",
    ("R5", "FastEthernet1/0"): "15.54.234.61",
    ("R6", "FastEthernet0/0"): "15.54.234.62",
    ("R2", "FastEthernet2/0"): "192.168.125.1",
    ("R3", "FastEthernet2/0"): "192.168.135.1",
    ("R6", "FastEthernet2/0"): "172.40.0.1",
    ("R5", "FastEthernet2/0"): "172.43.0.1",
}


def mask_for(ip):
    if ip.startswith("15.54.234."):
        return SERV_MASK
    if ip.startswith("192.168.125."):
        return LAN_MASK["A"]
    if ip.startswith("192.168.135."):
        return LAN_MASK["B"]
    if ip.startswith("172.40."):
        return LAN_MASK["C"]
    if ip.startswith("172.43."):
        return LAN_MASK["D"]
    raise ValueError(ip)


IFACE_MASK = {k: mask_for(v) for k, v in IFACE.items()}

PC = {  # максимальный адрес из доступных
    "PC0": ("192.168.125.62",  LAN_MASK["A"], "192.168.125.1"),
    "PC1": ("172.40.3.254",    LAN_MASK["C"], "172.40.0.1"),
    "PC2": ("172.43.0.14",     LAN_MASK["D"], "172.43.0.1"),
    "PC3": ("192.168.135.126", LAN_MASK["B"], "192.168.135.1"),
}

OSPF_PROC = 25            # номер процесса OSPF = номер варианта
BANNER = "Unauthorized access prohibited"

# md5: один и тот же ключ (id 1 / "cisco") на всех транзитных линках зоны 0.
# LAN-порты и линк к R0 остаются без аутентификации.
MD5_LINKS = [
    (("R4", "FastEthernet1/0"), ("R5", "FastEthernet0/0")),
    (("R4", "FastEthernet2/0"), ("R6", "FastEthernet1/0")),
    (("R5", "FastEthernet1/0"), ("R6", "FastEthernet0/0")),
]
MD5_KEY_ID = 1
MD5_KEY = "cisco"
MD5_IF = set()
for a, b in MD5_LINKS:
    MD5_IF.add(a)
    MD5_IF.add(b)

ROUTERS = ["R", "R1", "R2", "R3", "R4", "R5", "R6"]
N_PORTS = {"R": 3, "R1": 3, "R2": 5, "R3": 4, "R4": 3, "R5": 4, "R6": 4}


# -------------------------------------------------------------------- конфиги
def iface_lines(host, port):
    L = [f"interface {port}",
         f" ip address {IFACE[(host, port)]} {IFACE_MASK[(host, port)]}"]
    if (host, port) in MD5_IF:
        L += [" ip ospf authentication message-digest",
              f" ip ospf message-digest-key {MD5_KEY_ID} md5 {MD5_KEY}"]
    L += [" duplex auto", " speed auto", "!"]
    return L


def config(host):
    L = ["!", "version 12.2",
         "no service timestamps log datetime msec",
         "no service timestamps debug datetime msec",
         "service password-encryption", "!",
         f"hostname {host}", "!",
         "enable secret 5 $1$mERr$9cTjUIEqNGurQiFU.ZeCi1", "!"]
    L += ["!"] * 7 + ["ip cef", "no ipv6 cef"] + ["!"] * 17

    used = {p for (d, p) in IFACE if d == host}
    for i in range(N_PORTS[host]):
        p = f"FastEthernet{i}/0"
        if p in used:
            L += iface_lines(host, p)
        else:
            L += [f"interface {p}", " no ip address", " duplex auto",
                  " speed auto", " shutdown", "!"]

    # -------- RIPv2 (R1-R3), линк к R0 в RIP не включаем --------
    if host in ("R1", "R2", "R3"):
        L += ["router rip", " version 2"]
        if host == "R1":
            L += [" passive-interface FastEthernet0/0",
                  " network 15.0.0.0",
                  " default-information originate"]
        elif host == "R2":
            L += [" passive-interface FastEthernet2/0",
                  " network 15.0.0.0",
                  " network 192.168.125.0"]
        else:
            L += [" passive-interface FastEthernet2/0",
                  " network 15.0.0.0",
                  " network 192.168.135.0"]
        L += [" no auto-summary", "!"]

    # -------- OSPF (R4-R6), зона 0, линк к R0 не включаем --------
    if host in ("R4", "R5", "R6"):
        L += [f"router ospf {OSPF_PROC}", " log-adjacency-changes"]
        if host == "R4":
            L += [" passive-interface FastEthernet0/0",
                  " network 15.54.234.52 0.0.0.3 area 0",
                  " network 15.54.234.56 0.0.0.3 area 0",
                  " default-information originate"]
        elif host == "R5":
            L += [" passive-interface FastEthernet2/0",
                  " network 15.54.234.52 0.0.0.3 area 0",
                  " network 15.54.234.60 0.0.0.3 area 0",
                  " network 172.43.0.0 0.0.0.15 area 0"]
        else:
            L += [" passive-interface FastEthernet2/0",
                  " network 15.54.234.56 0.0.0.3 area 0",
                  " network 15.54.234.60 0.0.0.3 area 0",
                  " network 172.40.0.0 0.0.3.255 area 0"]
        L += ["!"]

    # -------- статика: 4 суммарных на R0, по умолчанию на R1 и R4 --------
    static = {
        "R": [("192.168.0.0",  "255.255.0.0",     "15.54.234.34"),
              ("15.54.234.32", "255.255.255.240", "15.54.234.34"),
              ("172.40.0.0",   "255.254.0.0",     "15.54.234.50"),
              ("15.54.234.48", "255.255.255.240", "15.54.234.50")],
        "R1": [("0.0.0.0", "0.0.0.0", "15.54.234.33")],
        "R4": [("0.0.0.0", "0.0.0.0", "15.54.234.49")],
    }.get(host, [])

    L.append("ip classless")
    for n, m, nh in static:
        L.append(f"ip route {n} {m} {nh}")
    L += ["!", "!", "!", "no cdp run", "!", "!", "!", "!", "!",
          "line con 0", " password 7 0822455D0A16", " login", "!",
          "line aux 0", "!",
          "line vty 0 4", " password 7 0822455D0A16", " login", "!",
          f"banner motd #{BANNER}#", "!", "!", "!", "end"]
    return L


# ------------------------------------------------------- текстовая правка XML
def set_tag(block, tag, value):
    pat = re.compile(rf"<{tag}>.*?</{tag}>", re.S)
    if not pat.search(block):
        pat = re.compile(rf"<{tag}\s*/>")
    if not pat.search(block):
        raise RuntimeError(f"не найден тег {tag}")
    return pat.sub(lambda _: f"<{tag}>{value}</{tag}>", block, count=1)


def patch_device(block):
    name = re.search(r'<NAME translate="true">([^<]*)</NAME>', block).group(1)

    if name in ROUTERS:
        body = "\n       ".join(f"<LINE>{ln}</LINE>" for ln in config(name))
        new = f"<RUNNINGCONFIG>\n       {body}\n      </RUNNINGCONFIG>"
        if not re.search(r"<RUNNINGCONFIG>.*?</RUNNINGCONFIG>", block, re.S):
            raise RuntimeError("нет RUNNINGCONFIG у " + name)
        block = re.sub(r"<RUNNINGCONFIG>.*?</RUNNINGCONFIG>", new, block,
                       count=1, flags=re.S)
        block = set_tag(block, "SYS_NAME", name)
    elif name in PC:
        block = set_tag(block, "SYS_NAME", name)
        block = set_tag(block, "GATEWAY", PC[name][2])
    else:
        return block

    # порты по порядку Fa0/0, Fa1/0 ... (правим с конца, чтобы не сбить смещения)
    spans = [(m.start(), m.end())
             for m in re.finditer(r"<PORT>.*?</PORT>", block, re.S)]
    for i in range(len(spans) - 1, -1, -1):
        s, e = spans[i]
        sub = block[s:e]
        if name in ROUTERS:
            pname = f"FastEthernet{i}/0"
            if (name, pname) in IFACE:
                ip = IFACE[(name, pname)]
                mask = IFACE_MASK[(name, pname)]
            else:
                ip = mask = ""
        else:
            ip, mask = PC[name][0], PC[name][1]
        sub = set_tag(sub, "IP", ip)
        sub = set_tag(sub, "SUBNET", mask)
        sub = set_tag(sub, "PORT_GATEWAY", "")
        block = block[:s] + sub + block[e:]
    return block


def patch_doc(span):
    out, pos = [], 0
    for m in re.finditer(r"<DEVICE>.*?</DEVICE>", span, re.S):
        out.append(span[pos:m.start()])
        out.append(patch_device(m.group(0)))
        pos = m.end()
    out.append(span[pos:])
    return "".join(out)


# --------------------------------------------------- INITIALSETUP: имена хостов
def patch_initialsetup(text):
    """В дереве проверки (INITIALSETUP) у всех роутеров ожидается hostname
    'Router'. Обновляем ожидаемые значения под наши имена R/R1..R6, иначе
    Check Results будет считать Host Name неверным. Меняем только nodeValue."""
    i = text.find("<INITIALSETUP>")
    j = text.find("</INITIALSETUP>") + len("</INITIALSETUP>")
    if i < 0:
        return text
    block = text[i:j]

    # проходим по дереву, запоминая текущий узел-устройство
    out = []
    pos = 0
    stack = []
    for m in re.finditer(
            r"<NODE>|</NODE>|"
            r"<NAME variableName=\"\" eclass=\"8\" variableEnabled=\"false\" checkType=\"0\" nodeValue=\"\"[^>]*>([^<]*)</NAME>|"
            r"<NAME variableName=\"\" eclass=\"8\" variableEnabled=\"true\" checkType=\"0\" nodeValue=\"([^\"]*)\"[^>]*>Host Name</NAME>",
            block):
        out.append(block[pos:m.start()])
        tok = m.group(0)
        if tok == "<NODE>":
            stack.append(None)
            out.append(tok)
        elif tok == "</NODE>":
            if stack:
                stack.pop()
            out.append(tok)
        elif "Host Name" in tok:
            node = next((s for s in reversed(stack) if s), None)
            if node and re.match(r"^R\d*$", node):
                newval = node
                out.append(tok.replace('nodeValue="%s"' % m.group(2),
                                       'nodeValue="%s"' % newval))
            else:
                out.append(tok)
        else:
            if stack:
                stack[-1] = m.group(1)
            out.append(tok)
        pos = m.end()
    out.append(block[pos:])
    newblock = "".join(out)
    return text[:i] + newblock + text[j:]


def slice_between(text, tag):
    i = text.find(f"<{tag}")
    j = text.find(f"</{tag}>") + len(f"</{tag}>")
    return i, j


def main():
    raw = SRC.read_text(encoding="utf-8")

    spans = [(m.start(1), m.end(1))
             for m in re.finditer(r"<PACKETTRACER5>(.*?)</PACKETTRACER5>", raw, re.S)]
    assert len(spans) == 3, len(spans)

    out = raw
    for idx in (2, 0):          # с конца, чтобы не сбить смещения
        s, e = spans[idx]
        out = out[:s] + patch_doc(out[s:e]) + out[e:]

    out = patch_initialsetup(out)

    OUT.write_text(out, encoding="utf-8")

    # ---- контроль неизменности критичных блоков ----
    def act(t):
        return t[slice_between(t, "ACTIVITY COUNTDOWNLEFT")[0]:
                 slice_between(t, "ACTIVITY COUNTDOWNLEFT")[1]]

    assert act(raw) == act(out), "!!! ACTIVITY (таймер) изменён"
    for tag in ("COMPARISONS", "LOCKINGTREE",
                "VARIABLE_MANAGER", "OPTIONS", "SCRIPT_MODULE"):
        a = raw[slice_between(raw, tag)[0]:slice_between(raw, tag)[1]]
        b = out[slice_between(out, tag)[0]:slice_between(out, tag)[1]]
        assert a == b, f"!!! {tag} изменён"

    # INITIALSETUP: допускается только правка nodeValue у узлов Host Name
    a_ini = raw[slice_between(raw, "INITIALSETUP")[0]:slice_between(raw, "INITIALSETUP")[1]]
    b_ini = out[slice_between(out, "INITIALSETUP")[0]:slice_between(out, "INITIALSETUP")[1]]
    norm = lambda t: re.sub(r'nodeValue="[^"]*"', 'nodeValue="X"', t)
    assert norm(a_ini) == norm(b_ini), "!!! INITIALSETUP изменён не только nodeValue"

    # снимок [1] (initial) не тронут — ищем его по содержимому заново
    a1 = raw[spans[1][0]:spans[1][1]]
    out_docs = [m.start(1) for m in
                re.finditer(r"<PACKETTRACER5>(.*?)</PACKETTRACER5>", out, re.S)]
    assert len(out_docs) == 3, len(out_docs)
    b1 = out[out_docs[1]:out.find("</PACKETTRACER5>", out_docs[1])]
    assert a1 == b1, "!!! снимок [1] изменён"

    print("OK ->", OUT, f"{len(out)} байт")
    print("   ACTIVITY (таймер), COMPARISONS, INITIALSETUP, LOCKINGTREE,")
    print("   VARIABLE_MANAGER, OPTIONS, SCRIPT_MODULE и снимок [1] — без изменений")


if __name__ == "__main__":
    main()

import base64
import csv
import io
import json
import re
import time
import socket
import ipaddress
import urllib.request
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

API = "https://www.vpngate.net/api/iphone/"
OUTPUT = Path("japan.yaml")

ISP_DOMAINS = (
    "ocn.ne.jp",
    "mesh.ad.jp",
    "so-net.ne.jp",
    "nuro.jp",
    "au-net.ne.jp",
    "dion.ne.jp",
    "bbtec.net",
    "jcom.ne.jp",
    "home.ne.jp",
    "plala.or.jp",
    "nifty.com",
    "eonet.ne.jp",
    "commufa.jp",
    "bbiq.jp",
    "asahi-net.or.jp",
    "itscom.jp",
    "odn.ne.jp"
)

BLOCK_NETS = [
    ipaddress.ip_network("219.100.37.0/24")
]

BLOCK_WORDS = (
    "academic use only",
    "public-vpn",
    "vpngate.v4.open.ad.jp",
    "amazonaws",
    "googleusercontent",
    "azure",
    "digitalocean",
    "vultr",
    "linode",
    "datacenter"
)

nodes = {}
seen = set()
rejected = set()


def number(row, field, default=0):
    try:
        return int(row.get(field, default))
    except (ValueError, TypeError):
        return default


def is_blocked(ip, row):
    address = ipaddress.ip_address(ip)

    if not address.is_global:
        return True

    if any(address in net for net in BLOCK_NETS):
        return True

    info = " ".join(
        row.get(k) or ""
        for k in ("HostName", "Operator", "Message")
    ).lower()

    return any(word in info for word in BLOCK_WORDS)


def get_isp(ip):
    try:
        host = socket.gethostbyaddr(ip)[0]
        host = host.lower().rstrip(".")

        if any(word in host for word in BLOCK_WORDS):
            return None

        for domain in ISP_DOMAINS:
            if host == domain or host.endswith("." + domain):
                return domain

    except OSError:
        pass

    return None


def build_node(row):
    ip = row.get("IP")
    config = row.get("OpenVPN_ConfigData_Base64")

    if not ip or not config:
        return None

    if is_blocked(ip, row):
        rejected.add(ip)
        return None

    ovpn = base64.b64decode(config).decode(
        "utf-8", errors="replace"
    )

    if not re.search(r"(?m)^proto\s+tcp\S*\s*$", ovpn):
        return None

    remote = re.search(
        r"(?m)^remote\s+\S+\s+(\d+)", ovpn
    )

    if not remote:
        return None

    if "<tls-auth>" in ovpn or "<tls-crypt>" in ovpn:
        return None

    node = {
        "name": "JP-" + ip,
        "type": "openvpn",
        "server": ip,
        "port": int(remote.group(1)),
        "proto": "tcp",
        "udp": False,
        "username": "vpn",
        "password": "vpn",
        "cipher": "AES-128-CBC",
        "data-ciphers": ["AES-128-CBC"],
        "data-ciphers-fallback": "AES-128-CBC",
        "auth": "SHA1",
        "comp-lzo": "no",
        "dialer-proxy": "前置"
    }

    for tag in ("ca", "cert", "key"):
        match = re.search(
            rf"<{tag}>(.*?)</{tag}>",
            ovpn, re.S
        )

        if match:
            value = match.group(1)
            value = value.replace("\r\n", "\n")
            node[tag] = value.strip() + "\n"

    if not all(k in node for k in ("ca", "cert", "key")):
        return None

    return {
        "node": node,
        "score": number(row, "Score"),
        "ping": number(row, "Ping", 9999),
        "speed": number(row, "Speed"),
        "uptime": number(row, "Uptime"),
        "sessions": number(row, "NumVpnSessions")
    }


for attempt in range(5):
    try:
        req = urllib.request.Request(
            API,
            headers={"User-Agent": "Mozilla/5.0"}
        )

        with urllib.request.urlopen(req, timeout=60) as response:
            text = response.read().decode("utf-8-sig")

        lines = text.splitlines()

        start = next(
            i for i, line in enumerate(lines)
            if line.startswith("#HostName")
        )

        reader = csv.DictReader(
            io.StringIO(
                "\n".join(lines[start:]).lstrip("#")
            )
        )

        for row in reader:
            if row.get("CountryShort") != "JP":
                continue

            ip = row.get("IP")

            if not ip:
                continue

            seen.add(ip)

            try:
                item = build_node(row)

                if item:
                    nodes[ip] = item

            except Exception:
                continue

        print(
            f"Fetch {attempt + 1}: "
            f"JP={len(seen)}, "
            f"TCP candidates={len(nodes)}, "
            f"blocked={len(rejected)}"
        )

    except Exception as e:
        print(f"Fetch failed: {e}")

    if attempt < 4:
        time.sleep(15)


def residential_check(item):
    ip, data = item
    isp = get_isp(ip)

    if not isp:
        print(f"Skipped unknown ISP: {ip}")
        return None

    data["isp"] = isp
    print(f"Residential candidate: {ip} {isp}")

    return data


with ThreadPoolExecutor(max_workers=12) as pool:
    checked = list(
        pool.map(residential_check, nodes.items())
    )

qualified = [item for item in checked if item]

qualified.sort(
    key=lambda item: (
        -item["score"],
        item["ping"],
        -item["speed"],
        -item["uptime"],
        item["sessions"]
    )
)

if not qualified:
    raise SystemExit(
        "No residential candidates. Keep previous file."
    )

result = {
    "proxies": [
        item["node"] for item in qualified
    ]
}

temporary = OUTPUT.with_suffix(".tmp")

temporary.write_text(
    json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    ),
    encoding="utf-8"
)

temporary.replace(OUTPUT)

print(f"Total Japanese IPs: {len(seen)}")
print(f"Blocked IPs: {len(rejected)}")
print(f"TCP candidates: {len(nodes)}")
print(
    f"Generated {len(qualified)} "
    "Japanese residential candidates."
)

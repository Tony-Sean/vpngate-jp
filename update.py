import base64
import csv
import io
import json
import re
import time
import urllib.request
from pathlib import Path

API = "https://www.vpngate.net/api/iphone/"
nodes = {}

for attempt in range(5):
    try:
        req = urllib.request.Request(
            API, headers={"User-Agent": "Mozilla/5.0"}
        )
        with urllib.request.urlopen(req, timeout=60) as response:
            text = response.read().decode("utf-8-sig")

        lines = text.splitlines()
        start = next(i for i, line in enumerate(lines)
                     if line.startswith("#HostName"))

        reader = csv.DictReader(io.StringIO(
            "\n".join(lines[start:]).lstrip("#")
        ))

        for row in reader:
            if row.get("CountryShort") != "JP":
                continue

            ip = row.get("IP")
            config = row.get("OpenVPN_ConfigData_Base64")

            if not ip or not config:
                continue

            ovpn = base64.b64decode(config).decode(
                "utf-8", errors="replace"
            )

            if not re.search(
                r"(?m)^proto\s+tcp\S*\s*$", ovpn
            ):
                continue

            remote = re.search(
                r"(?m)^remote\s+\S+\s+(\d+)", ovpn
            )

            if not remote:
                continue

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
                    node[tag] = match.group(1).strip() + "\n"

            if not all(k in node for k in ("ca", "cert", "key")):
                continue

            if "<tls-auth>" in ovpn or "<tls-crypt>" in ovpn:
                continue

            nodes[ip] = node

        print(f"Fetch {attempt + 1}: {len(nodes)} JP nodes")

    except Exception as e:
        print(f"Fetch failed: {e}")

    if attempt < 4:
        time.sleep(15)

if not nodes:
    raise SystemExit("No JP nodes. Keep previous file.")

result = {"proxies": list(nodes.values())}

Path("japan.yaml").write_text(
    json.dumps(result, ensure_ascii=False, indent=2),
    encoding="utf-8"
)

print(f"Generated {len(nodes)} Japanese nodes.")

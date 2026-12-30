import argparse
import base64
import csv
import os
import sys
from datetime import datetime, timezone
import io
import json
import re
import time
import socket
import shutil
import subprocess
import tempfile
import ipaddress
import urllib.request
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

API = os.getenv("VPNGATE_API", "https://www.vpngate.net/api/iphone/")
COUNTRY = os.getenv("VPNGATE_COUNTRY", "JP").upper()
NODE_PREFIX = {"JP": "JP", "KR": "KR"}.get(COUNTRY)
if NODE_PREFIX is None:
    raise SystemExit(f"Unsupported country: {COUNTRY}")
OUTPUT = Path(os.getenv("VPNGATE_OUTPUT", f"{COUNTRY.lower()}.yaml"))

JP_ISP_DOMAINS = (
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

KR_ISP_DOMAINS = (
    "kornet.net", "kt.com", "kt.co.kr", "skbroadband.com",
    "sktelecom.com", "uplus.co.kr", "lgtelecom.com", "bora.net",
    "dreamx.com", "hanaro.com", "hinet.net", "korea.com"
)
ISP_DOMAINS = JP_ISP_DOMAINS if COUNTRY == "JP" else KR_ISP_DOMAINS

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

HISTORY = Path(os.getenv("VPNGATE_HISTORY", f"history-{COUNTRY.lower()}.json"))
POOL = Path(os.getenv("VPNGATE_POOL", f"pool-{COUNTRY.lower()}.json"))
DAY = 86400
CARRY = 6 * 3600  # Revalidate recently advertised exits only.
RETENTION = 7 * DAY
REPUTATION_TTL = 6 * 3600


def number(row, field, default=0):
    try:
        return int(row.get(field, default))
    except (ValueError, TypeError):
        return default


def is_blocked(ip, row):
    address = ipaddress.ip_address(ip)

    if address.version != 4 or not address.is_global or address.is_multicast:
        return True

    if any(address in net for net in BLOCK_NETS):
        return True

    info = " ".join(
        row.get(k) or ""
        for k in ("HostName", "Operator", "Message")
    ).lower()

    return any(word in info for word in BLOCK_WORDS)


def get_isp(ip):
    if COUNTRY == "KR":
        # Korean reverse DNS names are not uniform. Reputation and country checks remain mandatory.
        return "kr-vpngate"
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


def build_node(row, rejected):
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

    if not remote or not 1 <= int(remote.group(1)) <= 65535:
        return None

    if "<tls-auth>" in ovpn or "<tls-crypt>" in ovpn:
        return None

    node = {
        "name": NODE_PREFIX + "-" + ip,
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

    if not all(node.get(k, "").startswith("-----BEGIN ") for k in ("ca", "cert", "key")):
        return None

    return {
        "node": node,
        "score": number(row, "Score"),
        "ping": number(row, "Ping", 9999),
        "speed": number(row, "Speed"),
        "uptime": number(row, "Uptime"),
        "sessions": number(row, "NumVpnSessions")
    }


def collect():
    nodes, seen, rejected = {}, set(), set()
    for attempt in range(5):
        try:
            req = urllib.request.Request(
                API,
                headers={"User-Agent": "Mozilla/5.0"}
            )

            with urllib.request.urlopen(req, timeout=60) as response:
                text = response.read(8_000_000).decode("utf-8-sig")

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
                if row.get("CountryShort") != COUNTRY:
                    continue

                ip = row.get("IP")

                if not ip:
                    continue

                seen.add(ip)

                try:
                    item = build_node(row, rejected)

                    if item:
                        nodes[ip] = item

                except (ValueError, TypeError):
                    continue

            print(
                f"Fetch {attempt + 1}: "
                f"{COUNTRY}={len(seen)}, "
                f"TCP candidates={len(nodes)}, "
                f"blocked={len(rejected)}"
            )

        except (OSError, ValueError, StopIteration, csv.Error) as e:
            print(f"Fetch failed: {type(e).__name__}")

        if attempt < 4:
            time.sleep(15)


    for ip in rejected:
        nodes.pop(ip, None)
    if not nodes:
        raise SystemExit(f"No usable {COUNTRY} configurations. Keeping previous files.")
    return nodes, seen, rejected


def endpoint(node):
    return f"{node['server']}:{node['port']}"


def eligible(node):
    return (not is_blocked(node["server"], {}) and node["type"] == "openvpn"
            and node["proto"] == "tcp" and node["dialer-proxy"] == "前置"
            and node["name"] == NODE_PREFIX + "-" + node["server"]
            and isinstance(node["port"], int) and 1 <= node["port"] <= 65535
            and all(node.get(k) for k in ("ca", "cert", "key")))


def tcp_health(node, connect=socket.create_connection, sleep=time.sleep):
    # Only the relay's single advertised OpenVPN port. No user credentials.
    if not eligible(node):
        raise ValueError("Unexpected relay configuration")
    for attempt in range(1, 4):
        try:
            start = time.monotonic()
            with connect((node["server"], node["port"]), timeout=5):
                return round((time.monotonic() - start) * 1000), attempt
        except OSError:
            if attempt < 3:
                sleep(2 * attempt)
    return None, 3


def openvpn_health(node, binary=None):
    # Build a fixed client command from the validated node fields, never execute
    # arbitrary upstream config directives. A null device, no routes, no scripts:
    # this measures authenticated OpenVPN initialization, not tunneled HTTP.
    if not eligible(node):
        raise ValueError("Unexpected relay configuration")
    binary = binary or shutil.which("openvpn")
    if not binary:
        raise RuntimeError("OpenVPN executable unavailable; no subscription updated")
    with tempfile.TemporaryDirectory(prefix="vpngate-check-") as directory:
        root = Path(directory)
        for tag in ("ca", "cert", "key"):
            (root / tag).write_text(node[tag], encoding="utf-8")
        auth = root / "auth"
        auth.write_text("vpn\nvpn\n", encoding="utf-8")
        auth.chmod(0o600)
        command = [
            binary, "--client", "--dev", "null", "--proto", "tcp-client",
            "--remote", node["server"], str(node["port"]), "--nobind",
            "--ca", str(root / "ca"), "--cert", str(root / "cert"),
            "--key", str(root / "key"), "--auth-user-pass", str(auth),
            "--auth-nocache", "--cipher", "AES-128-CBC", "--data-ciphers", "AES-128-CBC",
            "--data-ciphers-fallback", "AES-128-CBC", "--auth", "SHA1",
            "--route-nopull", "--route-noexec", "--ifconfig-noexec",
            "--script-security", "0", "--connect-timeout", "5",
            "--connect-retry-max", "1", "--tls-exit", "--verb", "3",
        ]
        start = time.monotonic()
        log = root / "output.log"
        with log.open("wb") as output:
            proc = subprocess.Popen(command, cwd=directory, stdin=subprocess.DEVNULL,
                                    stdout=output, stderr=subprocess.STDOUT)
            try:
                while True:
                    with log.open("rb") as incoming:
                        data = incoming.read(256000)
                    if b"Initialization Sequence Completed" in data:
                        return round((time.monotonic() - start) * 1000)
                    if proc.poll() is not None or time.monotonic() - start >= 15:
                        return None
                    time.sleep(0.25)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def quality_record(old, now, ms):
    recent = (old.get("openvpn_recent_ms", []) + [ms])[-24:]
    good = [value for value in recent if value is not None]
    return dict(openvpn_last_ms=ms, openvpn_recent_ms=recent,
                openvpn_last_ok=now if ms is not None else old.get("openvpn_last_ok"),
                openvpn_failures=0 if ms is not None else old.get("openvpn_failures", 0)+1,
                openvpn_success_rate=round(len(good)/len(recent), 4),
                openvpn_avg_ms=round(sum(good)/len(good), 1) if good else None)


def quality_publishable(row, previous_published, now):
    # New endpoints must initialize successfully. One transient failure is
    # tolerated only for an already published, recently verified endpoint.
    if row["openvpn_last_ms"] is not None:
        return True
    last = row["openvpn_last_ok"]
    return (previous_published and row["openvpn_failures"] == 1
            and last is not None and 0 <= now-last < CARRY)


def record(old, node, isp, now, seen_at, result):
    ms, tries = result
    ok = ms is not None
    recent = (old.get("recent_ms", []) + [ms])[-24:]
    passed = [x for x in recent if x is not None]
    rate = len(passed) / len(recent)
    grade = ("new" if len(recent) < 5 else "S" if rate >= .90 else
             "A" if rate >= .75 else "B" if rate >= .50 else
             "C" if rate >= .25 else "D")
    fails = 0 if ok else old.get("failures", 0) + 1
    return dict(ip=node["server"], port=node["port"], isp=isp,
                first_seen=old.get("first_seen", seen_at), last_seen=seen_at,
                last_test=now, last_ok=now if ok else old.get("last_ok"),
                checks=old.get("checks", 0)+1, passes=old.get("passes", 0)+int(ok),
                failures=fails, attempts=tries, recent_ms=recent, grade=grade,
                success_rate=round(rate, 4), last_ms=ms,
                avg_ms=round(sum(passed)/len(passed), 1) if passed else None)


def state(r):
    n = r["failures"]
    return ("suspended" if n >= 6 else "watch" if n >= 3 else
            "deprioritized" if n >= 2 else "retry" if n else "ok")


def publishable(row, fresh):
    # Unproven endpoints stay in history until their first successful check.
    if row["last_ok"] is None or state(row) == "suspended":
        return False
    return fresh or row["failures"] <= 1


def widespread(results):
    count = sum(ms is not None for ms, _ in results)
    return count == 0 or (len(results) >= 5 and count * 5 < len(results))


def keep_recent(records, now):
    return {k: r for k, r in records.items() if 0 <= now-r["last_seen"] < RETENTION}


def classify(row):
    flags = ("proxy", "hosting", "mobile")
    if (row.get("status") != "success" or not row.get("countryCode")
            or not all(isinstance(row.get(k), bool) for k in flags)):
        return "unknown"
    if row["countryCode"] != COUNTRY:
        return "region_mismatch"
    if row["hosting"]:
        return "hosting"
    if row["mobile"]:
        return "mobile"
    return "proxy" if row["proxy"] else "unflagged"


def reputation(ips, old, now):
    # Only public VPN Gate IPv4s go to IP-API. Responses supply labels only.
    # Missing or ambiguous labels cannot enter the subscription.
    tags = {}
    pending = []
    for ip in sorted(ips):
        entry = old.get(ip, {})
        if (entry.get("reputation") not in (None, "unknown")
                and 0 <= now-entry.get("checked_at", 0) < REPUTATION_TTL):
            tags[ip] = (entry["reputation"], entry["checked_at"])
        else:
            tags[ip] = ("unknown", now)
            pending.append(ip)
    url = "http://ip-api.com/batch?fields=query,status,countryCode,proxy,hosting,mobile"
    deadline = time.monotonic() + 30
    for start in range(0, min(len(pending), 500), 100):
        if time.monotonic() >= deadline:
            break
        batch = pending[start:start+100]
        req = urllib.request.Request(url, data=json.dumps(batch).encode(),
                                     headers={"Content-Type": "application/json"})
        for attempt in range(2):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return tags
            try:
                with urllib.request.urlopen(req, timeout=min(8, remaining)) as response:
                    rows = json.loads(response.read(150000))
                if not isinstance(rows, list):
                    raise ValueError("Invalid reputation response")
                for row in rows:
                    if isinstance(row, dict) and row.get("query") in batch:
                        tags[row["query"]] = (classify(row), now)
                break
            except (OSError, ValueError, TypeError) as exc:
                if attempt == 0 and deadline - time.monotonic() > 2:
                    print(f"Reputation request failed ({type(exc).__name__}); retrying.")
                    time.sleep(2)
                    continue
                print(f"::warning::Reputation service unavailable ({type(exc).__name__}). "
                      "Excluding IPs without a valid cached label.")
                return tags
    return tags


def load(path, default):
    if not path.exists():
        return default
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Invalid state file {path}")
    return value


def save(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def previous_candidates(previous, pool, seen, now, bootstrap):
    # Disappearance from a sample is not evidence of a failed connection.
    # A short carry window limits exposure to dynamically reassigned addresses.
    carry = {}
    for node in previous:
        ip = node["server"]
        if ip in seen or not eligible(node):
            continue
        meta = pool.get(ip, {})
        last = meta.get("last_seen", bootstrap)
        if 0 <= now-last < CARRY and meta.get("port", node["port"]) == node["port"]:
            carry[ip] = {"node": node, "last_seen": last, "old_isp": meta.get("isp")}
    return carry


def allowed(label):
    return label == "unflagged"


def filter_existing():
    # On transition, trim the last tested snapshot without claiming new tests.
    data = load(POOL, {})
    nodes = data.get("nodes", {})
    previous = load(OUTPUT, {"proxies": []})["proxies"]
    if not any(n.get("published") and not allowed(n.get("reputation")) for n in nodes.values()):
        return False
    now = int(time.time())
    chosen = []
    for p in previous:
        n = nodes.get(p["server"], {})
        if (n.get("published") and n.get("port") == p["port"] and eligible(p)
                and allowed(n.get("reputation")) and n.get("state") == "ok"
                and 0 <= now - n.get("checked_at", 0) < REPUTATION_TTL
                and 0 <= now - n.get("last_seen", 0) < CARRY):
            chosen.append(p)
    if not chosen:
        return False
    ids = {p["server"] for p in chosen}
    if len(ids) != len(chosen):
        raise SystemExit("Duplicate IP in snapshot")
    for ip, n in nodes.items():
        n["published"] = ip in ids
    fresh = sum(nodes[ip]["last_seen"] == data["updated_at"] for ip in ids)
    data.update(source_run_id=data.get("run_id"), tested_at=data["updated_at"],
                updated_at=now, event=os.getenv("GITHUB_EVENT_NAME", "local"),
                run_id=os.getenv("GITHUB_RUN_ID"), published=len(ids),
                fresh=fresh, retained=len(ids)-fresh, mode="filter_existing")
    save(POOL, data)
    save(OUTPUT, {"proxies": chosen})
    print(f"Filtered previous snapshot: {len(previous)} -> {len(ids)} unflagged. No new TCP tests.")
    return True


def priority(pair):
    item, r = pair
    return (r.get("openvpn_failures", 0), -r.get("openvpn_success_rate", 0),
            r["failures"], -r["success_rate"],
            r["avg_ms"] if r["avg_ms"] is not None else 99999,
            -item.get("score", 0), item.get("ping", 9999), -item.get("speed", 0),
            -item.get("uptime", 0), item.get("sessions", 0), r["ip"])


def update():
    if filter_existing():
        return
    current, seen, rejected = collect()
    now = int(time.time())
    history = keep_recent(load(HISTORY, {}), now)
    old_pool = keep_recent(load(POOL, {}).get("nodes", {}), now)
    previous = load(OUTPUT, {"proxies": []})["proxies"]
    # First migration only: conservative publication time of main/f2c7bab (UTC).
    bootstrap = int(datetime(2026, 12, 12, 1, 13, tzinfo=timezone.utc).timestamp()) if not POOL.exists() else 0
    candidates = previous_candidates(previous, old_pool, seen, now, bootstrap)
    candidates.update(current)
    with ThreadPoolExecutor(max_workers=10) as workers:
        providers = dict(zip(candidates, workers.map(get_isp, candidates)))
    good = {ip: item for ip, item in candidates.items()
            if providers[ip] and item.get("old_isp") in (None, providers[ip])}
    if not any(ip in current for ip in good):
        raise SystemExit("No fresh ISP matches. Keeping previous files.")

    tags = reputation(good, old_pool, now)
    print("Network labels:", {tag: sum(val[0] == tag for val in tags.values())
                              for tag in sorted({val[0] for val in tags.values()})})
    tests = {ip: item for ip, item in good.items() if allowed(tags[ip][0])}
    with ThreadPoolExecutor(max_workers=8) as workers:
        results = dict(zip(tests, workers.map(tcp_health, [x["node"] for x in tests.values()])))
    fresh = [result for ip, result in results.items() if ip in current]
    carried = [result for ip, result in results.items() if ip not in current]
    passed = sum(ms is not None for ms, _ in results.values())
    print(f"TCP passed: {passed}/{len(results)}. Retried: {sum(n>1 for _, n in results.values())}")
    print(f"Fresh TCP passed: {sum(ms is not None for ms, _ in fresh)}/{len(fresh)}. "
          f"Carried TCP passed: {sum(ms is not None for ms, _ in carried)}/{len(carried)}.")
    if widespread(list(results.values())):
        raise SystemExit("Widespread TCP failure. Previous subscription and failure counters unchanged.")
    if not fresh or widespread(fresh):
        print("::warning::Fresh eligible relays are scarce or failing. "
              "Overall TCP tests passed the outage guard; only reputation-qualified candidates are considered.")

    tcp_ok = {ip: tests[ip] for ip, result in results.items() if result[0] is not None}
    with ThreadPoolExecutor(max_workers=6) as workers:
        ovpn = dict(zip(tcp_ok, workers.map(openvpn_health, [x["node"] for x in tcp_ok.values()])))
    ovpn_passed = sum(ms is not None for ms in ovpn.values())
    print(f"OpenVPN initialized: {ovpn_passed}/{len(ovpn)} (null device; no routed traffic)")
    if widespread([(ms, 1) for ms in ovpn.values()]):
        raise SystemExit("Widespread OpenVPN initialization failure. Previous subscription and failure counters unchanged.")

    pool = {ip: dict(entry, state="absent", published=False) for ip, entry in old_pool.items()}
    for ip in seen.intersection(pool):
        if ip not in good:
            pool[ip]["state"] = "blocked" if ip in rejected else "not_qualified"
    selected = []
    for ip, item in good.items():
        node = item["node"]
        label, ts = tags[ip]
        last = item.get("last_seen", now)
        pool[ip] = dict(port=node["port"], isp=providers[ip], last_seen=last,
                        reputation=label, checked_at=ts, published=False, state=label)
        if ip not in tests:
            continue
        key = endpoint(node)
        old = history.get(key, {})
        if old.get("isp") != providers[ip]:
            old = {}
        row = record(old, node, providers[ip], now, last, results[ip])
        row.update(quality_record(old, now, ovpn.get(ip)))
        history[key] = row
        status = state(row)
        prior = old_pool.get(ip, {})
        was_published = bool(prior.get("published") and prior.get("port") == node["port"])
        publish = publishable(row, ip in current) and quality_publishable(row, was_published, now)
        pool[ip].update(state=status, published=publish,
                        openvpn_last_ok=row["openvpn_last_ok"],
                        openvpn_last_ms=row["openvpn_last_ms"],
                        openvpn_failures=row["openvpn_failures"],
                        openvpn_success_rate=row["openvpn_success_rate"],
                        connection_status="verified" if ovpn.get(ip) is not None else
                        "tcp_failed" if ip not in ovpn else "openvpn_failed")
        if publish:
            selected.append((item, row))
    selected.sort(key=priority)
    proxies = [item["node"] for item, _ in selected]
    if (not proxies or len({p["server"] for p in proxies}) != len(proxies)
            or not all(eligible(p) and allowed(pool[p["server"]]["reputation"]) for p in proxies)):
        raise SystemExit("Invalid result. No files replaced.")
    retained = sum(p["server"] not in current for p in proxies)
    print(f"Total {COUNTRY} IPs: {len(seen)}. Blocked IPs: {len(rejected)}. TCP candidates: {len(current)}")
    print(f"Generated {len(proxies)} {COUNTRY} candidates. Fresh: {len(proxies)-retained}, carried: {retained}")
    print(f"History: {len(history)} endpoints. Suspended: {sum(r['state']=='suspended' for r in pool.values())}")
    save(HISTORY, dict(sorted(history.items())))
    save(POOL, dict(updated_at=now, event=os.getenv("GITHUB_EVENT_NAME", "local"),
                    run_id=os.getenv("GITHUB_RUN_ID"), fresh=len(proxies)-retained,
                    retained=retained, tcp_passed=passed, tcp_tested=len(results),
                    openvpn_passed=ovpn_passed, openvpn_tested=len(ovpn),
                    published=len(proxies), nodes=dict(sorted(pool.items()))))
    save(OUTPUT, {"proxies": proxies})


def self_test():
    from contextlib import nullcontext
    from unittest.mock import Mock
    sample = dict(server="1.1.1.1", port=443, name=NODE_PREFIX + "-1.1.1.1", type="openvpn",
                  proto="tcp", ca="test", cert="test", key="test", **{"dialer-proxy": "前置"})
    # Tests use a mock connector only. No packets or DNS queries are sent.
    connector = Mock(side_effect=[TimeoutError(), OSError(), nullcontext()])
    assert tcp_health(sample, connector, Mock())[1] == connector.call_count == 3
    assert tcp_health(sample, Mock(side_effect=TimeoutError()), Mock()) == (None, 3)
    assert not eligible(dict(sample, server="127.0.0.1", name="JP-127.0.0.1"))
    assert is_blocked("219.100.37.4", {})
    data = dict(status="success", countryCode=COUNTRY, hosting=False, proxy=False, mobile=False)
    assert classify(data) == "unflagged" and classify({}) == "unknown"
    assert allowed(classify(data))
    assert not any(allowed(t) for t in ("proxy", "mobile", "hosting", "region_mismatch", "unknown", None))
    for tag in ("mobile", "hosting", "proxy"):
        assert classify(dict(data, **{tag: True})) == tag
    assert classify(dict(data, countryCode=("KR" if COUNTRY == "JP" else "JP"))) == "region_mismatch"
    assert widespread([(None, 3)]*8+[(11, 1)]) and not widespread([(10, 1)]*5)
    row = {}
    for i in range(1, 7):
        row = record(row, sample, "test", i, i, (None, 3))
        assert (state(row) == "suspended") == (i >= 6)
        assert not publishable(row, True) and not publishable(row, False)
    for i in range(7, 32):
        row = record(row, sample, "test", i, i, (30, 1))
        assert state(row) == "ok"
    assert len(row["recent_ms"]) == 24 and row["grade"] == "S" and row["checks"] == 31
    assert publishable(row, True) and publishable(row, False)
    failing = row
    for i in range(1, 7):
        failing = record(failing, sample, "test", 31+i, 31+i, (None, 3))
        assert publishable(failing, True) == (i < 6)
        assert publishable(failing, False) == (i == 1)
    assert not keep_recent({"a": row}, 31+RETENTION)
    assert previous_candidates([sample], {}, set(), 120, 100)
    assert not previous_candidates([sample], {}, set(), CARRY+100, 100)
    assert not previous_candidates([sample], {}, {sample["server"]}, 120, 100)
    print(f"Self-test passed for {COUNTRY}: retries, network labels, outage protection, recovery, rolling stats, dedup and expiry")


if __name__ == "__main__":
    self_test()
    if "--self-test" not in sys.argv:
        update()

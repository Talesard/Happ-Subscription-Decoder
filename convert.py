#!/usr/bin/env python3
"""Happ subscription to share-link converter."""

from __future__ import annotations

import base64
import gzip
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

# Headers matching Happ mobile client
HEADERS = {
    "User-Agent": "Happ/3.13.0",
    "X-Device-Os": "Android",
    "X-Device-Locale": "en",
    "X-Device-Model": "ELP-NX1",
    "X-Ver-Os": "15",
    "Accept-Encoding": "gzip",
    "Connection": "close",
    "X-Hwid": "74jf74nf8f4jr5je",
    "X-Real-Ip": "101.202.303.404",
    "X-Forwarded-For": "101.202.303.404",
}

TIMEOUT = 30

URI_SCHEMES = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "socks://",
    "wireguard://",
)

SKIP_OUTBOUND_PROTOCOLS = {
    "freedom",
    "blackhole",
    "dns",
    "block",
    "direct",
    "noop",
}


def normalize_url(link: str) -> str:
    link = link.strip()
    prefix = "happ://add/"
    if link.lower().startswith(prefix):
        link = link[len(prefix) :]
    return link


def maybe_gunzip(data: bytes, content_encoding: str | None = None) -> bytes:
    """urllib does not auto-decompress when Accept-Encoding is set manually."""
    encoding = (content_encoding or "").lower()
    if "gzip" in encoding or data.startswith(b"\x1f\x8b"):
        try:
            return gzip.decompress(data)
        except OSError:
            pass
    return data


def try_b64decode(data: bytes) -> bytes:
    """Decode Base64 if possible; otherwise return original (gist behavior)."""
    text = data.strip()
    # Strip whitespace that often appears in multiline base64
    compact = re.sub(br"\s+", b"", text)
    pad = (-len(compact)) % 4
    if pad:
        compact = compact + b"=" * pad
    try:
        decoded = base64.b64decode(compact, validate=True)
        if decoded:
            return decoded
    except Exception:
        pass
    return data


def fetch_subscription(url: str) -> bytes:
    req = urllib.request.Request(url, headers=HEADERS, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            raw = resp.read()
            encoding = resp.headers.get("Content-Encoding")
            return maybe_gunzip(raw, encoding)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.reason}") from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"Request failed: {e.reason}") from e


def _q(value: object) -> str:
    return urllib.parse.quote(str(value), safe="")


def _first_proxy_outbound(conf: dict) -> dict | None:
    for out in conf.get("outbounds") or []:
        if not isinstance(out, dict):
            continue
        proto = (out.get("protocol") or out.get("type") or "").lower()
        if proto and proto not in SKIP_OUTBOUND_PROTOCOLS:
            return out
    return None


def xray_json_to_link(conf: dict) -> str | None:
    """Convert one Xray/sing-box JSON config (Happ subscription item) to a share link."""
    if not isinstance(conf, dict):
        return None

    # Already a share URL stored as string field
    for key in ("url", "link", "share", "uri"):
        val = conf.get(key)
        if isinstance(val, str) and any(val.startswith(s) for s in URI_SCHEMES):
            return val.strip()

    name = (
        conf.get("remarks")
        or conf.get("ps")
        or conf.get("tag")
        or conf.get("name")
        or "node"
    )

    # sing-box style outbound as root object
    root_type = (conf.get("type") or conf.get("protocol") or "").lower()
    if root_type in ("hysteria2", "hysteria", "hy2"):
        link = _hysteria_link(conf, str(name))
        if link:
            return link

    out = _first_proxy_outbound(conf)
    if not out:
        return None

    protocol = (out.get("protocol") or out.get("type") or "").lower()
    name = out.get("tag") or name

    if protocol == "vless":
        return _vless_link(out, str(name))
    if protocol == "vmess":
        return _vmess_link(out, str(name))
    if protocol == "trojan":
        return _trojan_link(out, str(name))
    if protocol == "shadowsocks":
        return _ss_link(out, str(name))
    if protocol in ("hysteria2", "hysteria", "hy2"):
        return _hysteria_link(out, str(name))
    return None


def _stream_query(stream: dict) -> dict[str, str]:
    params: dict[str, str] = {}
    network = (stream.get("network") or "tcp").lower()
    # xhttp is sometimes exposed as httpupgrade / splithttp
    if network in ("httpupgrade", "splithttp"):
        network = "xhttp"
    params["type"] = network

    security = (stream.get("security") or "none").lower()
    if security and security != "none":
        params["security"] = security

    if security == "reality":
        reality = stream.get("realitySettings") or {}
        # nested "settings" used by some exporters
        inner = reality.get("settings") if isinstance(reality.get("settings"), dict) else {}
        pbk = reality.get("publicKey") or inner.get("publicKey")
        sid = reality.get("shortId") or ""
        if isinstance(sid, list):
            sid = sid[0] if sid else ""
        sni = reality.get("serverName") or reality.get("serverNames") or ""
        if isinstance(sni, list):
            sni = sni[0] if sni else ""
        fp = reality.get("fingerprint") or inner.get("fingerprint") or "chrome"
        spx = reality.get("spiderX") or inner.get("spiderX") or ""
        if pbk:
            params["pbk"] = str(pbk)
        if sid:
            params["sid"] = str(sid)
        if sni:
            params["sni"] = str(sni)
        if fp:
            params["fp"] = str(fp)
        if spx:
            params["spx"] = str(spx)
    elif security == "tls":
        tls = stream.get("tlsSettings") or {}
        sni = tls.get("serverName") or ""
        fp = tls.get("fingerprint") or ""
        alpn = tls.get("alpn") or []
        if sni:
            params["sni"] = str(sni)
        if fp:
            params["fp"] = str(fp)
        if alpn:
            params["alpn"] = ",".join(alpn) if isinstance(alpn, list) else str(alpn)

    if network == "ws":
        ws = stream.get("wsSettings") or {}
        path = ws.get("path") or "/"
        host = (ws.get("headers") or {}).get("Host") or (ws.get("headers") or {}).get("host") or ""
        params["path"] = str(path)
        if host:
            params["host"] = str(host)
    elif network == "grpc":
        grpc = stream.get("grpcSettings") or {}
        service = grpc.get("serviceName") or ""
        if service:
            params["serviceName"] = str(service)
        if grpc.get("multiMode"):
            params["mode"] = "multi"
    elif network in ("xhttp", "http"):
        xs = stream.get("xhttpSettings") or stream.get("httpSettings") or {}
        path = xs.get("path") or "/"
        host = xs.get("host") or ""
        if isinstance(host, list):
            host = host[0] if host else ""
        params["path"] = str(path)
        if host:
            params["host"] = str(host)
        mode = xs.get("mode")
        if mode:
            params["mode"] = str(mode)
    elif network == "tcp":
        tcp = stream.get("tcpSettings") or {}
        header = tcp.get("header") or {}
        if (header.get("type") or "").lower() == "http":
            params["headerType"] = "http"
            req = header.get("request") or {}
            path = req.get("path") or ["/"]
            if isinstance(path, list):
                path = path[0] if path else "/"
            params["path"] = str(path)
            hosts = (req.get("headers") or {}).get("Host") or []
            if isinstance(hosts, list) and hosts:
                params["host"] = str(hosts[0])
            elif hosts:
                params["host"] = str(hosts)

    return params


def _vless_link(out: dict, name: str) -> str | None:
    vnext = (out.get("settings") or {}).get("vnext") or []
    if not vnext:
        return None
    node = vnext[0]
    users = node.get("users") or []
    if not users:
        return None
    user = users[0]
    uuid = user.get("id")
    server = node.get("address")
    port = node.get("port")
    if not all([uuid, server, port]):
        return None

    stream = out.get("streamSettings") or {}
    params = _stream_query(stream)
    flow = user.get("flow") or ""
    if flow:
        params["flow"] = str(flow)
    encryption = user.get("encryption") or "none"
    params["encryption"] = str(encryption)

    query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    return f"vless://{uuid}@{server}:{port}?{query}#{_q(name)}"


def _vmess_link(out: dict, name: str) -> str | None:
    vnext = (out.get("settings") or {}).get("vnext") or []
    if not vnext:
        return None
    node = vnext[0]
    users = node.get("users") or []
    if not users:
        return None
    user = users[0]
    stream = out.get("streamSettings") or {}
    network = (stream.get("network") or "tcp").lower()
    security = (stream.get("security") or "none").lower()
    tls = stream.get("tlsSettings") or {}
    ws = stream.get("wsSettings") or {}

    obj = {
        "v": "2",
        "ps": name,
        "add": node.get("address"),
        "port": node.get("port"),
        "id": user.get("id"),
        "aid": user.get("alterId", 0),
        "scy": user.get("security", "auto"),
        "net": network,
        "type": "none",
        "host": (ws.get("headers") or {}).get("Host") or tls.get("serverName") or "",
        "path": ws.get("path") or "",
        "tls": "tls" if security in ("tls", "reality") else "",
        "sni": tls.get("serverName") or "",
        "fp": tls.get("fingerprint") or "",
    }
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return "vmess://" + base64.b64encode(raw).decode("ascii")


def _trojan_link(out: dict, name: str) -> str | None:
    servers = (out.get("settings") or {}).get("servers") or []
    if not servers:
        return None
    node = servers[0]
    password = node.get("password")
    server = node.get("address")
    port = node.get("port")
    if not all([password, server, port]):
        return None
    stream = out.get("streamSettings") or {}
    params = _stream_query(stream)
    query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    return f"trojan://{_q(password)}@{server}:{port}?{query}#{_q(name)}"


def _ss_link(out: dict, name: str) -> str | None:
    servers = (out.get("settings") or {}).get("servers") or []
    if not servers:
        return None
    node = servers[0]
    method = node.get("method")
    password = node.get("password")
    server = node.get("address")
    port = node.get("port")
    if not all([method, password, server, port]):
        return None
    userinfo = base64.b64encode(f"{method}:{password}".encode()).decode("ascii")
    return f"ss://{userinfo}@{server}:{port}#{_q(name)}"


def _hysteria_link(out: dict, name: str) -> str | None:
    """Build hysteria2:// (hy2) share link from Xray or sing-box JSON."""
    settings = out.get("settings") if isinstance(out.get("settings"), dict) else {}
    stream = out.get("streamSettings") if isinstance(out.get("streamSettings"), dict) else {}
    hy = (
        stream.get("hysteriaSettings")
        or stream.get("hysteria2Settings")
        or out.get("hysteriaSettings")
        or {}
    )
    if not isinstance(hy, dict):
        hy = {}

    # Address / port: Xray settings, servers[], or sing-box fields
    server = (
        settings.get("address")
        or out.get("server")
        or out.get("address")
        or hy.get("address")
    )
    port = (
        settings.get("port")
        or out.get("server_port")
        or out.get("port")
        or hy.get("port")
    )
    servers = settings.get("servers") or out.get("servers") or []
    if (not server or not port) and servers:
        node = servers[0] if isinstance(servers[0], dict) else {}
        server = server or node.get("address") or node.get("server")
        port = port or node.get("port") or node.get("server_port")
        auth_from_server = node.get("password") or node.get("auth")
    else:
        auth_from_server = None

    # Port hopping (udphop)
    udphop = hy.get("udphop") or out.get("hop_ports") or out.get("ports")
    if isinstance(udphop, dict):
        hop_port = udphop.get("port")
        if hop_port:
            port = hop_port
    elif isinstance(udphop, str) and udphop:
        port = udphop

    auth = (
        hy.get("auth")
        or hy.get("password")
        or settings.get("auth")
        or settings.get("password")
        or out.get("password")
        or out.get("auth")
        or auth_from_server
    )
    # userpass: username + password
    username = out.get("username") or settings.get("username") or hy.get("username")
    if username and auth and ":" not in str(auth):
        auth = f"{username}:{auth}"

    if not server or not port or auth is None or auth == "":
        return None

    params: dict[str, str] = {}

    # TLS / SNI
    tls = stream.get("tlsSettings") or out.get("tls") or {}
    if not isinstance(tls, dict):
        tls = {}
    sni = (
        tls.get("serverName")
        or tls.get("server_name")
        or out.get("sni")
        or hy.get("sni")
        or ""
    )
    if sni:
        params["sni"] = str(sni)

    insecure = tls.get("allowInsecure")
    if insecure is None:
        insecure = tls.get("insecure")
    if insecure is None:
        insecure = out.get("insecure")
    if insecure in (True, 1, "1", "true", "True"):
        params["insecure"] = "1"

    pin = tls.get("pinSHA256") or out.get("pinSHA256") or ""
    if pin:
        params["pinSHA256"] = str(pin)

    alpn = tls.get("alpn") or out.get("alpn") or []
    if alpn:
        params["alpn"] = ",".join(alpn) if isinstance(alpn, list) else str(alpn)

    # Obfuscation
    obfs = hy.get("obfs") or out.get("obfs") or settings.get("obfs")
    obfs_password = (
        hy.get("obfsPassword")
        or hy.get("obfs-password")
        or out.get("obfs-password")
        or out.get("obfs_password")
    )
    if isinstance(obfs, dict):
        obfs_type = obfs.get("type") or ""
        nested = obfs.get(obfs_type) if obfs_type else None
        if isinstance(nested, dict):
            obfs_password = obfs_password or nested.get("password")
        else:
            obfs_password = obfs_password or obfs.get("password")
        if obfs_type:
            params["obfs"] = str(obfs_type)
    elif isinstance(obfs, str) and obfs:
        params["obfs"] = obfs
    if obfs_password:
        params["obfs-password"] = str(obfs_password)

    # Bandwidth hints (optional, kept for clients that honor them)
    up = hy.get("up") or out.get("up") or out.get("up_mbps")
    down = hy.get("down") or out.get("down") or out.get("down_mbps")
    if up is not None and up != "":
        params["upmbps"] = str(up).replace(" mbps", "").replace("mbps", "").strip()
    if down is not None and down != "":
        params["downmbps"] = str(down).replace(" mbps", "").replace("mbps", "").strip()

    query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    link = f"hysteria2://{_q(auth)}@{server}:{port}"
    if query:
        link += f"?{query}"
    link += f"#{_q(name)}"
    return link


def split_uri_blob(text: str) -> list[str]:
    """Split newline- or glue-joined share links into separate configs."""
    text = text.strip()
    if not text:
        return []

    lines = [ln.strip() for ln in re.split(r"[\r\n]+", text) if ln.strip()]
    # If already one URI per line — done
    if len(lines) > 1 and all(
        any(ln.lower().startswith(s) for s in URI_SCHEMES) for ln in lines
    ):
        return lines

    # Single / few lines with several URIs stuck together
    pattern = "(" + "|".join(re.escape(s) for s in URI_SCHEMES) + ")"
    parts = re.split(pattern, text, flags=re.IGNORECASE)
    links: list[str] = []
    i = 0
    while i < len(parts):
        part = parts[i]
        if part.lower() in {s.lower() for s in URI_SCHEMES} and i + 1 < len(parts):
            links.append((part + parts[i + 1]).strip())
            i += 2
        else:
            i += 1
    return [ln for ln in links if ln]


def configs_from_payload(text: str) -> list[str]:
    text = text.strip()
    if not text:
        return []

    # Happ often returns a JSON array of full Xray configs
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None

    if isinstance(data, list):
        links: list[str] = []
        for item in data:
            if isinstance(item, str):
                links.extend(split_uri_blob(item) or [item])
            elif isinstance(item, dict):
                link = xray_json_to_link(item)
                if link:
                    links.append(link)
                else:
                    # fallback: keep compact JSON of this one config
                    links.append(json.dumps(item, ensure_ascii=False, separators=(",", ":")))
        return links

    if isinstance(data, dict):
        link = xray_json_to_link(data)
        if link:
            return [link]

    return split_uri_blob(text) or [text]


def convert_configs(link: str) -> list[str]:
    """Fetch Happ subscription and return a list of share-link configs."""
    url = normalize_url(link)
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"Invalid subscription URL: {url}")

    raw = fetch_subscription(url)
    decoded = try_b64decode(raw)
    # Sometimes payload is double-wrapped in base64
    again = try_b64decode(decoded)
    if again != decoded:
        decoded = again

    text = decoded.decode("utf-8", errors="replace").strip()
    configs = configs_from_payload(text)
    if not configs:
        raise RuntimeError("No configurations found in subscription response")
    return configs


def convert(link: str) -> str:
    return "\n\n".join(convert_configs(link))


def emit(text: str) -> None:
    """Write UTF-8 to stdout (Windows consoles often use cp1251/charmap)."""
    out = sys.stdout.buffer
    out.write(text.encode("utf-8", errors="replace"))
    if not text.endswith("\n"):
        out.write(b"\n")
    out.flush()


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] in ("-h", "--help"):
        print(f"Usage: python {sys.argv[0]} <subscription-link>", file=sys.stderr)
        return 1 if len(sys.argv) != 2 else 0

    try:
        emit(convert(sys.argv[1]))
        return 0
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

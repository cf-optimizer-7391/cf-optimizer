#!/usr/bin/env python3
"""Scan Li's 3 Unicom-recommended Cloudflare /24 segments on a GitHub ubuntu runner.

Segments (public recommendations for China Unicom):
  104.20.157.0/24 - Unicom, via Japan (NRT)
  108.162.236.0/24 - Unicom, via US
  104.23.240.0/24 - Unicom / Mobile recommended
Total 762 IPs (3 x 254).

Method: TCP 443 + TLS (SNI speed.cloudflare.com) + GET /cdn-cgi/trace;
only counts as usable when reply carries "Server: cloudflare" and a colo= value.
Latency is TLS handshake time from the runner (US), NOT from Li's Unicom line.
Runner result only filters dead IPs; final fast/slow check must be on Li's phone
in v2.0 with his node domain + port.

Outputs (in cwd):
  scan_unicom.json - every result
  cf-ips-unicom-alive.txt - usable IPs only, one per line, sorted by tls_ms fastest first
  cf-ips-unicom-alive-annotated.txt - usable IPs with colo + tls_ms
"""
import concurrent.futures
import json
import socket
import ssl
import time

ALL = []
for seg in ["104.20.157", "108.162.236", "104.23.240"]:
    for i in range(1, 255):
        ALL.append(f"{seg}.{i}")

TIMEOUT = 8

def test_one(ip):
    last = ""
    for _attempt in range(2):
        t0 = time.time()
        try:
            s = socket.create_connection((ip, 443), timeout=TIMEOUT)
            s.settimeout(TIMEOUT)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ss = ctx.wrap_socket(s, server_hostname="speed.cloudflare.com")
            tls_ms = round((time.time() - t0) * 1000)
            ss.settimeout(TIMEOUT)
            ss.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n")
            data = b""
            try:
                while True:
                    c = ss.recv(4096)
                    if not c:
                        break
                    data += c
                    if len(data) > 1400:
                        break
            except Exception:
                pass
            ss.close()
            text = data.decode(errors="ignore")
            colo = ""
            for line in text.splitlines():
                if line.startswith("colo="):
                    colo = line[5:].strip()
            if colo and "Server: cloudflare" in text:
                return {"ip": ip, "ok": True, "tls_ms": tls_ms, "colo": colo}
            return {"ip": ip, "ok": False, "err": "no colo/trace"}
        except Exception as e:
            last = str(e)[:90]
            time.sleep(0.5)
    return {"ip": ip, "ok": False, "err": last}

def main():
    print(f"total={len(ALL)} first={ALL[0]} last={ALL[-1]}", flush=True)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for r in ex.map(test_one, ALL):
            results.append(r)
            if r["ok"]:
                print(f"OK {r['ip']} {r['colo']} {r['tls_ms']}ms", flush=True)
            if len(results) % 50 == 0:
                json.dump(results, open("scan_unicom.json", "w"), indent=1)
    json.dump(results, open("scan_unicom.json", "w"), indent=1)
    ok = sorted([r for r in results if r["ok"]], key=lambda r: r["tls_ms"])
    print(f"DONE ok {len(ok)}/{len(results)}", flush=True)
    with open("cf-ips-unicom-alive.txt", "w") as f:
        f.write("\n".join(r["ip"] for r in ok) + ("\n" if ok else ""))
    with open("cf-ips-unicom-alive-annotated.txt", "w") as f:
        f.write("\n".join(f"{r['ip']}  # {r['colo']} {r['tls_ms']}ms (runner)" for r in ok) + ("\n" if ok else ""))
    print(f"WROTE cf-ips-unicom-alive.txt usable={len(ok)}", flush=True)
    return 0

if __name__ == "__main__":
    import sys
    sys.exit(main())

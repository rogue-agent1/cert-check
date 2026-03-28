#!/usr/bin/env python3
"""SSL certificate checker — expiry, issuer, SAN."""
import sys, ssl, socket, json
from datetime import datetime
def check(host, port=443):
    ctx = ssl.create_default_context()
    with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
        s.settimeout(5); s.connect((host, port)); cert = s.getpeercert()
    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
    days_left = (not_after - datetime.utcnow()).days
    issuer = dict(x[0] for x in cert["issuer"])
    san = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
    return {"host": host, "issuer": issuer.get("organizationName", "?"), "cn": issuer.get("commonName", "?"),
            "not_before": str(not_before), "not_after": str(not_after), "days_left": days_left,
            "san": san, "serial": cert.get("serialNumber", "?")}
def cli():
    if len(sys.argv) < 2: print("Usage: cert_check <host> [port]"); sys.exit(1)
    host = sys.argv[1]; port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    info = check(host, port)
    status = "✓" if info["days_left"] > 30 else "⚠" if info["days_left"] > 0 else "✗ EXPIRED"
    for k, v in info.items(): print(f"  {k:>12}: {v}")
    print(f"  {'status':>12}: {status}")
if __name__ == "__main__": cli()

import argparse, socket, ssl, sys, http.client, urllib.parse, datetime, re
from http.cookies import SimpleCookie

IMPORTANT_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
]

def fmt_ok(b): return "✅" if b else "❌"
def now_utc(): return datetime.datetime.utcnow()

def fetch(url, timeout=10):
    u = urllib.parse.urlparse(url if "://" in url else "https://" + url)
    scheme = u.scheme or "https"
    host = u.hostname
    port = u.port or (443 if scheme == "https" else 80)
    path = u.path or "/"
    if u.query: path += "?" + u.query
    conn = http.client.HTTPSConnection(host, port, timeout=timeout) if scheme == "https" else http.client.HTTPConnection(host, port, timeout=timeout)
    conn.request("GET", path, headers={"User-Agent":"SecAudit/1.0"})
    resp = conn.getresponse()
    headers = {k.lower(): v for k, v in resp.getheaders()}
    body = resp.read(512)  # not used; keep small
    conn.close()
    return scheme, host, port, resp.status, headers, body

def follow_redirects(url, max_redirects=5):
    chain = []
    current = url
    for _ in range(max_redirects):
        scheme, host, port, status, headers, _ = fetch(current)
        chain.append((current, status))
        if status in (301, 302, 303, 307, 308) and "location" in headers:
            loc = headers["location"]
            current = urllib.parse.urljoin(current, loc)
        else:
            break
    return chain, fetch(current)

def tls_cert_info(host, port=443, timeout=7):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        issuer = " ".join("=".join(x) for x in cert.get("issuer")[0]) if cert.get("issuer") else "Unknown"
        if not_after:
            exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (exp - now_utc()).days
        else:
            exp, days_left = None, None
        return {"ok": True, "issuer": issuer, "not_after": exp, "days_left": days_left}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def analyze_headers(headers, scheme):
    results = {}
    for h in IMPORTANT_HEADERS:
        results[h] = headers.get(h)
    # Special validations
    hsts = headers.get("strict-transport-security")
    hsts_ok = bool(hsts and re.search(r"max-age=\d+", hsts))
    xcto_ok = headers.get("x-content-type-options","").lower() == "nosniff"
    xfo = headers.get("x-frame-options","")
    xfo_ok = xfo.lower() in ("deny","sameorigin")
    csp_ok = bool(headers.get("content-security-policy"))
    rp_ok = bool(headers.get("referrer-policy"))
    pp_ok = bool(headers.get("permissions-policy"))
    coop_ok = headers.get("cross-origin-opener-policy","").lower() in ("same-origin","same-origin-allow-popups")
    https_ok = scheme == "https"
    return {
        "https_ok": https_ok, "hsts_ok": hsts_ok, "xcto_ok": xcto_ok, "xfo_ok": xfo_ok,
        "csp_ok": csp_ok, "rp_ok": rp_ok, "pp_ok": pp_ok, "coop_ok": coop_ok,
        "headers": headers
    }

def analyze_cookies(headers):
    set_cookies = [v for k,v in headers.items() if k.lower() == "set-cookie"]
    if not set_cookies: return {"count":0,"issues":[]}
    issues = []
    total = 0
    for raw in set_cookies:
        # Some servers send multiple Set-Cookie headers merged; split cautiously
        parts = raw.split(",") if "expires=" not in raw.lower() else [raw]
        for p in parts:
            c = SimpleCookie()
            try:
                c.load(p)
            except: 
                continue
            for morsel in c.values():
                total += 1
                attrs = p.lower()
                if "secure" not in attrs: issues.append(f"Cookie `{morsel.key}` tanpa Secure")
                if "httponly" not in attrs: issues.append(f"Cookie `{morsel.key}` tanpa HttpOnly")
                if "samesite" not in attrs: issues.append(f"Cookie `{morsel.key}` tanpa SameSite")
    return {"count": total, "issues": issues}

def score(sech, cert, cookies, redirected_https):
    s = 0
    checks = [
        sech["https_ok"], sech["hsts_ok"], sech["xcto_ok"], sech["xfo_ok"],
        sech["csp_ok"], sech["rp_ok"], sech["pp_ok"], sech["coop_ok"],
        redirected_https, cert.get("ok",False)
    ]
    s += sum(8 for b in checks if b)  # up to 80
    if cert.get("ok") and cert.get("days_left") is not None:
        if cert["days_left"] >= 30: s += 10
        elif cert["days_left"] >= 7: s += 5
    if cookies["count"] and not cookies["issues"]:
        s += 10
    return min(s,100)

def main():
    ap = argparse.ArgumentParser(description="SecAudit — HTTP Security Header & TLS Auditor")
    ap.add_argument("url", help="Target URL atau domain (contoh: https://example.com)")
    args = ap.parse_args()
    url = args.url if "://" in args.url else "https://" + args.url

    chain, (scheme, host, port, status, headers, _) = follow_redirects(url)
    redirected_https = any(urllib.parse.urlparse(u).scheme=="http" and urllib.parse.urlparse(nu).scheme=="https"
                           for (u,_),(nu,__) in zip(chain, chain[1:])) if len(chain)>1 else False

    print(f"\n🔎 Target: {url}")
    if len(chain) > 1:
        print("↪ Redirect chain:")
        for u, st in chain:
            print(f"  - [{st}] {u}")
    print(f"\n🌐 Final: {scheme.upper()} {host}:{port}  [HTTP {status}]")

    sech = analyze_headers(headers, scheme)
    cert = tls_cert_info(host) if sech["https_ok"] else {"ok": False, "error": "non-HTTPS"}
    cookies = analyze_cookies(headers)

    print("\n🔐 TLS")
    if cert.get("ok"):
        exp = cert.get("not_after").strftime("%Y-%m-%d %H:%M:%SZ") if cert.get("not_after") else "Unknown"
        print(f"  {fmt_ok(True)} Sertifikat OK  | Issuer: {cert.get('issuer')} | Expires: {exp} | Days left: {cert.get('days_left')}")
    else:
        print(f"  {fmt_ok(False)} TLS info gagal: {cert.get('error')}")

    print("\n🧰 Security Headers")
    print(f"  HSTS: {fmt_ok(sech['hsts_ok'])}   X-Content-Type-Options: {fmt_ok(sech['xcto_ok'])}   X-Frame-Options: {fmt_ok(sech['xfo_ok'])}")
    print(f"  CSP: {fmt_ok(sech['csp_ok'])}     Referrer-Policy: {fmt_ok(sech['rp_ok'])}            Permissions-Policy: {fmt_ok(sech['pp_ok'])}")
    print(f"  COOP: {fmt_ok(sech['coop_ok'])}   HTTPS: {fmt_ok(sech['https_ok'])}   HTTP→HTTPS Redirect: {fmt_ok(redirected_https)}")

    print("\n🍪 Cookies")
    print(f"  Ditemukan: {cookies['count']}")
    if cookies["issues"]:
        for i in cookies["issues"][:10]:
            print(f"  - ⚠ {i}")
        if len(cookies["issues"])>10:
            print(f"  - … {len(cookies['issues'])-10} isu lagi")

    overall = score(sech, cert, cookies, redirected_https)
    print(f"\n📈 Overall Security Score: {overall}/100")

    print("\n📝 Rekomendasi Prioritas:")
    recs = []
    if not sech["https_ok"]: recs.append("Aktifkan HTTPS bawaan; redirect semua HTTP → HTTPS.")
    if sech["https_ok"] and not sech["hsts_ok"]: recs.append("Tambahkan HSTS: Strict-Transport-Security: max-age=15552000; includeSubDomains; preload")
    if not sech["xcto_ok"]: recs.append("Tambahkan X-Content-Type-Options: nosniff")
    if not sech["xfo_ok"]: recs.append("Tambahkan X-Frame-Options: DENY atau SAMEORIGIN (atau gunakan CSP frame-ancestors).")
    if not sech["csp_ok"]: recs.append("Tambahkan Content-Security-Policy minimal default-src 'self'; object-src 'none'; base-uri 'self'.")
    if not sech["rp_ok"]: recs.append("Tambahkan Referrer-Policy: no-referrer atau strict-origin-when-cross-origin.")
    if not sech["pp_ok"]: recs.append("Definisikan Permissions-Policy untuk membatasi API (camera=(), geolocation=(), dsb).")
    if not sech["coop_ok"]: recs.append("Tambahkan Cross-Origin-Opener-Policy: same-origin untuk mencegah XS-Leaks.")
    if cookies["count"] and cookies["issues"]: recs.append("Pastikan semua cookie sensitif memakai Secure, HttpOnly, dan SameSite=Strict/Lax.")
    if cert.get("ok") and isinstance(cert.get("days_left"), int) and cert["days_left"] < 30: recs.append("Perpanjang sertifikat TLS (<30 hari).")
    if not recs: recs.append("Konfigurasi inti sudah baik. Lanjutkan hardening berbasis konteks aplikasi.")
    for r in recs:
        print(f"  - {r}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)

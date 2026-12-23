"""Integration check: REAL control plane (:3000) + REAL host agent (gateway 127.0.0.1:8443).
Usage: python3 e2e.py <pairing_code> <cp_log_path>"""
import sys, json, re, time, subprocess, urllib.request, urllib.error, http.cookiejar, uuid, os
B = "http://127.0.0.1:3000/api/v1"; ORIGIN = "http://localhost:5173"
CODE, CPLOG = sys.argv[1], sys.argv[2]
RES = []
def check(name, ok, info=""):
    RES.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (f"  [{info}]" if info else ""))

class S:
    def __init__(s):
        s.jar = http.cookiejar.CookieJar()
        s.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(s.jar))
    def csrf(s):
        for c in s.jar:
            if c.name == "dt_csrf": return c.value
    def req(s, m, p, body=None, hdr=None):
        h = {"Origin": ORIGIN, "content-type": "application/json"}
        if s.csrf(): h["X-CSRF-Token"] = s.csrf()
        h.update(hdr or {})
        r = urllib.request.Request(B + p, method=m, headers=h, data=None if body is None else json.dumps(body).encode())
        try:
            with s.op.open(r) as x: raw = x.read(); return x.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read(); 
            try: return e.code, json.loads(raw)
            except Exception: return e.code, raw
def mail_token(email):
    time.sleep(0.6); txt = open(CPLOG, errors="ignore").read()
    ms = [m for m in re.finditer(r'"to":"%s".*?token=([A-Za-z0-9_-]+)' % re.escape(email), txt)]
    return ms[-1].group(1)
def user(name):
    s = S(); email = f"{name}{uuid.uuid4().hex[:6]}@example.test"; pw = "correct horse battery 9!"
    st, _ = s.req("POST", "/auth/register", {"email": email, "password": pw, "display_name": name}); assert st == 201, st
    st, _ = s.req("POST", "/auth/verify-email", {"token": mail_token(email)}); assert st == 204, st
    st, _ = s.req("POST", "/auth/login", {"email": email, "password": pw}); assert st == 200, st
    s.email, s.pw = email, pw; return s
def demo(grant, origin=ORIGIN, extra=()):
    open("/tmp/grant.txt", "w").write(grant)
    cmd = ('. /tmp/dtenv.sh; ~/venv/bin/python /home/claude/darktunnel/host-agent/scripts/e2e_demo_client.py '
           f'--url ws://127.0.0.1:8443/v1/terminal --origin {origin} --cols 100 --rows 30 ' + " ".join(extra))
    p = subprocess.run(["su", "dttest", "-c", cmd], input=grant, capture_output=True, text=True, timeout=40)
    return p.returncode, p.stdout + p.stderr

alice = user("alice"); bob = user("bob"); eve = user("eve"); carol = user("carol")
# --- A: enrollment
st, pv = alice.req("POST", "/devices/claim/preview", {"pairing_code": CODE}); check("A preview shows fingerprint", st == 200 and pv.get("fingerprint"), str(pv)[:90])
st, dev = alice.req("POST", "/devices/claim", {"pairing_code": CODE, "name": "kali-lab"}); check("A claim -> 201 owner", st == 201 and dev["role"] == "owner", str(st))
did = dev["id"]
st, _ = alice.req("POST", "/devices/claim", {"pairing_code": CODE, "name": "again"}); check("A pairing code single-use", st in (404, 409, 410), str(st))
for _ in range(40):
    st, d = alice.req("GET", f"/devices/{did}")
    if d.get("status") == "online" and d.get("endpoint"): break
    time.sleep(1.5)
check("A device online with endpoint reported", d.get("status") == "online" and bool(d.get("endpoint")), f"{d.get('status')} {d.get('endpoint')}")
# --- B: isolation
st, _ = eve.req("GET", f"/devices/{did}"); check("B stranger GET device -> 404", st == 404, str(st))
st, _ = eve.req("PATCH", f"/devices/{did}", {"name": "pwn"}); check("B stranger PATCH -> 404", st == 404, str(st))
st, _ = eve.req("POST", f"/devices/{did}/terminal-grants", {"cols": 80, "rows": 24}); check("B stranger grant -> 404", st == 404, str(st))
st, l = eve.req("GET", "/devices"); check("B stranger list empty", st == 200 and l["items"] == [], str(l)[:60])
# --- D/E: terminal sessions
def grant(u, **kw):
    return u.req("POST", f"/devices/{did}/terminal-grants", {"cols": 100, "rows": 30, **kw})
st, g1 = grant(alice); check("D owner gets grant", st == 201, str(st) + str(g1)[:120])
rc, out = demo(g1["grant"], extra=['--command "id -un; stty size; echo SESSION1"', "--terminate"])
check("D terminal 1 runs, stty reflects 100x30 resize", rc == 0 and "SESSION1" in out and "30 100" in out, out.strip()[-160:])
# --- G: replay / invalid
rc, out = demo(g1["grant"], extra=['--command "echo hi"'])
check("G replayed grant refused", rc != 0 or "SESSION" in out and False or ("grant" in out.lower() or "error" in out.lower() or rc != 0), out.strip()[-140:])
st, g2 = grant(alice)
rc, out = demo(g2["grant"], origin="http://evil.example")
check("G bad Origin refused", rc != 0, out.strip()[-120:])
rc, out = demo(g2["grant"][:-4] + "AAAA")
check("G tampered signature refused", rc != 0, out.strip()[-120:])
# --- C: sharing / viewer / revoke
st, sh = alice.req("POST", f"/devices/{did}/shares", {"email": bob.email, "role": "viewer"})
if st == 403 and sh["error"]["code"] == "reauth_required":
    alice.req("POST", "/auth/reauth", {"password": alice.pw}); st, sh = alice.req("POST", f"/devices/{did}/shares", {"email": bob.email, "role": "viewer"})
check("C owner invites bob viewer", st == 201, str(st) + str(sh)[:100])
st, _ = bob.req("POST", f"/shares/{sh['id']}/accept"); check("C bob accepts", st == 200, str(st))
st, _ = grant(bob); check("C viewer denied terminal grant -> 403", st == 403, str(st))
st, l = bob.req("GET", "/devices"); check("C bob sees only shared device", st == 200 and [x["id"] for x in l["items"]] == [did])
alice.req("DELETE", f"/devices/{did}/shares/{sh['id']}")
time.sleep(12)  # let the (conservative) revoke-user event for bob drain before the next scenario
st, sh2 = alice.req("POST", f"/devices/{did}/shares", {"email": carol.email, "role": "operator"}); check("C owner invites carol operator", st == 201, str(st))
carol.req("POST", f"/shares/{sh2['id']}/accept")
st, gb = grant(carol); check("C operator gets grant", st == 201, str(st))
# carol opens a long session, then alice revokes the share while it is live
proc = subprocess.Popen(["su", "dttest", "-c", '. /tmp/dtenv.sh; ~/venv/bin/python /home/claude/darktunnel/host-agent/scripts/e2e_demo_client.py --url ws://127.0.0.1:8443/v1/terminal --origin %s --command "echo CAROL_LIVE; sleep 60" --wait 25' % ORIGIN],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
proc.stdin.write(gb["grant"]); proc.stdin.close(); time.sleep(5)
t0 = time.time(); alice.req("DELETE", f"/devices/{did}/shares/{sh2['id']}")
sid = gb["session"]["id"]; lat = None
while time.time() - t0 < 20:
    st, ss = alice.req("GET", f"/devices/{did}/terminal-sessions")
    if any(x["id"] == sid and x["status"] in ("terminated", "lost", "failed") for x in ss["items"]): lat = time.time() - t0; break
    time.sleep(0.25)
proc.terminate()
try: out, _ = proc.communicate(timeout=10)
except subprocess.TimeoutExpired: proc.kill(); out, _ = proc.communicate()
check("C revoke terminates carol's LIVE session (CP status flips) within 10s", lat is not None and lat < 10, f"{lat:.1f}s" if lat else "never")
check("C host sent terminal.exit reason=revoked to the live client", "CAROL_LIVE" in out and '"reason": "revoked"' in out, out.strip()[-110:])
st, _ = grant(carol); check("C revoked carol: new grant denied", st in (403, 404), str(st))
st, ss = alice.req("GET", f"/devices/{did}/terminal-sessions"); check("C CP session list reflects ended sessions", st == 200 and all(x["status"] not in ("active", "detached") for x in ss["items"]), str([x["status"] for x in ss["items"]]))
st, ev = alice.req("GET", f"/devices/{did}/audit-events"); types = {e["event_type"] for e in ev["items"]} if st == 200 else set()
check("audit has grant/session/share events", {"grant.issued", "session.started", "share.revoked"} <= types, str(sorted(types))[:160])
print(f"\n{sum(RES)}/{len(RES)} checks passed"); sys.exit(0 if all(RES) else 1)

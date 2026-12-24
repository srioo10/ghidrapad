#!/usr/bin/env python3
"""python3 tests/test.py     compiles a small program, opens it with Ghidra, changes things the way the iPad does, starts again and looks if they're still there.
Needs gcc and Ghidra. With LOOK=file.png it also draws on the page in a real browser (needs playwright-core in ~/.venvs/pw)."""
import json, os, re, subprocess, sys, tempfile, time, urllib.error, urllib.request
from pathlib import Path

HERE, PORT = Path(__file__).resolve().parent.parent, "8399"
C = r'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int check(const char *s, int n) { int sum = 0; for (int i = 0; i < n; i++) { if (s[i] == 'x') sum += 7; else if (s[i] > 'm') sum += s[i] - 'a'; else sum ^= i; } return sum; }
static void greet(const char *who) { switch (strlen(who)) { case 0: puts("nobody"); break; case 1: puts("short"); break; case 2: puts("two"); break; case 3: puts("three"); break; case 4: puts("four"); break; default: printf("hello %s\n", who); } }
int main(int argc, char **argv) { if (argc < 2) { greet(""); return 1; } int v = check(argv[1], (int)strlen(argv[1])); while (v > 100) v -= atoi(argv[1]) + 3; if (v == 42) puts("right"); else greet(argv[1]); return 0; }'''


class Pad:
    def __init__(self, program, projects):
        self.log = []; self.p = subprocess.Popen([HERE / "pad.sh", program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env={**os.environ, "GHIDRAPAD_PORT": PORT, "GHIDRAPAD_PROJECTS": str(projects)})
        for line in self.p.stdout:
            self.log.append(line)
            if m := re.search(r"type (\d{6})", line): self.code = m[1]; break
        else: raise SystemExit("it didn't start:\n" + "".join(self.log))
        self.cookie = ""

    def ask(self, path, body=None, headers=None, raw=None):
        r = urllib.request.Request(f"http://localhost:{PORT}{path}", raw or (json.dumps(body).encode() if body is not None else None), {"Cookie": self.cookie, "X-Pad": "1", **(headers or {})})
        try:
            with urllib.request.build_opener(Stay).open(r, timeout=60) as a: return a.status, a.read().decode(), a.headers
        except urllib.error.HTTPError as e: return e.code, e.read().decode(), e.headers

    def get(self, path, body=None):
        s, t, _ = self.ask(path, body); assert s == 200, (path, s, t); return json.loads(t)

    def enter(self): s, _, h = self.ask("/in", raw=b"code=" + self.code.encode()); assert s == 303; self.cookie = h["Set-Cookie"].split(";")[0]
    def stop(self): self.p.stdin.write("q\n"); self.p.stdin.flush(); self.p.wait(60)


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None


with tempfile.TemporaryDirectory() as d:
    d = Path(d); (d / "t.c").write_text(C); subprocess.run(["gcc", "-O1", "-fno-inline", "-s", "-o", d / "crackme", d / "t.c"], check=True); t = time.time(); pad = Pad(d / "crackme", d / "p"); print(f"open after {time.time() - t:.0f} s")
    try:
        for path in ("/", "/functions", "/function/00101000"): assert pad.ask(path)[0] == 401, "a stranger gets nothing"
        assert pad.ask("/", headers={"Host": "evil.com"})[0] == 403; assert pad.ask("/in", raw=b"code=nope")[0] == 401; pad.enter()
        assert pad.ask("/name", {"kind": "function"}, {"X-Pad": "0"})[0] == 403, "another website can't send changes"
        fs = pad.get("/functions")["functions"]; full = [pad.get("/function/" + f["at"]) for f in fs]; loop = next(f for f in full if any(e["to"] <= b["at"] for b in f["blocks"] for e in b["out"]) and len(f["blocks"]) > 5 and not f["calls"]); at = loop["at"]
        starts = {b["at"] for b in loop["blocks"]}; assert all(e["to"] in starts for b in loop["blocks"] for e in b["out"]); assert {e["kind"] for b in loop["blocks"] for e in b["out"]} >= {"if", "fall"}
        var = next(p[0] for l in pad.get("/c/" + at) for p in l["parts"] if p[1] == "var"); block = loop["blocks"][3]["at"]
        pad.get("/name", {"kind": "function", "at": at, "name": "check_key"}); pad.get("/name", {"kind": "var", "at": at, "old": var, "name": "typed_text"}); pad.get("/name", {"kind": "block", "at": block, "name": "is_it_x"}); pad.get("/comment", {"at": block, "text": "x counts as 7"})
        ink = [{"b": block, "p": [[1, 2, .5], [30, 40, .7]]}]; pad.get("/ink", {"at": at, "ink": ink})
        for bad in ({"kind": "function", "at": at, "name": "a b"}, {"kind": "var", "at": at, "old": "not_there", "name": "x"}, {"kind": "function", "at": "zzz", "name": "x"}, {"kind": "nonsense", "at": at, "name": "x"}): assert pad.ask("/name", bad)[0] == 400, bad
        if os.environ.get("LOOK"): subprocess.run(["node", HERE / "tests/page.mjs", PORT, pad.cookie, at, os.environ["LOOK"]], check=True, timeout=60)
    finally: pad.stop()
    pad = Pad(d / "crackme", d / "p"); pad.enter()
    try:
        f = pad.get("/function/" + at); c = "\n".join("".join(p[0] for p in l["parts"]) for l in pad.get("/c/" + at)); b = next(b for b in f["blocks"] if b["at"] == block)
        assert f["name"] == "check_key" and "check_key" in c and "typed_text" in c and b["name"] == "is_it_x" and b["note"] == "x counts as 7" and "x counts as 7" in c and f["ink"][:1] == ink, (f["name"], c, b, f["ink"])
        for _ in range(9): pad.ask("/in", raw=b"code=nope", headers={"Cookie": ""})
        assert pad.ask("/in", raw=b"code=" + pad.code.encode(), headers={"Cookie": ""})[0] == 401, "locked after too many guesses"
    finally: pad.stop()
print("all good")

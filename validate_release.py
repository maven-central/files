import hashlib
import json

SCHEMA = 1
TARGET_ASN = 8075
CONTROL_PATH = "/maven2/junit/junit/4.13.2/junit-4.13.2.pom"
MVN_GAV_LIMIT = 2
RATE_CAPPED_PREFIXES = ("/maven2/org/robolectric/android-all-instrumented/",
                        "/maven2/org/robolectric/nativeruntime-dist-compat/")
USER_AGENT = "MavenCentral-GHA/1.0"


def build_request(url: str, method: str = "GET"):
    import urllib.request
    return urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})


def mvn_detail(out: str) -> str:
    keep = [ln for ln in (out or "").splitlines()
            if "ERROR" in ln and ln.strip() != "[ERROR]"
            and "-e switch" not in ln and "-X switch" not in ln and "For more information" not in ln]
    return "\n".join(keep)[:600]


def cymru_name(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"


def parse_cymru(txt: str):
    s = (txt or "").strip().strip('"')
    head = s.split("|")[0].split()
    return int(head[0]) if head and head[0].isdigit() else None


def parse_trace_ip(body: str) -> str:
    for line in (body or "").splitlines():
        if line.startswith("ip="):
            return line[3:].strip()
    return ""


def saved_filename(headers: dict, url: str) -> str:
    for k, v in (headers or {}).items():
        if k.lower() == "content-disposition" and "filename=" in v:
            return v.split("filename=", 1)[1].split(";")[0].strip().strip('"')
    return url.split("?")[0].rstrip("/").rsplit("/", 1)[-1]


def _is_redirect(p: dict) -> bool:
    return 300 <= int(p.get("status") or 0) < 400 or bool(p.get("location"))


def run_redirect(manifest, probe, download, text, runner_ip, asn, expect=None, mvn_get=None) -> dict:
    checks: list = []
    active = asn == TARGET_ASN and expect != "none"
    for host in manifest["hosts"]:
        _check(checks, "control", not _is_redirect(probe(f"https://{host}{CONTROL_PATH}")),
               CONTROL_PATH, host, "control file must not redirect")
        for f in manifest["files"]:
            _redirect_file(checks, manifest, f, host, active, probe, download, text)
    if active and mvn_get:
        uncapped = [f for f in manifest["files"] if not f["path"].startswith(RATE_CAPPED_PREFIXES)]
        for f in uncapped[:MVN_GAV_LIMIT]:
            ok, detail = mvn_get(f)
            _check(checks, "mvn", ok, f["filename"], detail=str(detail))
    return _result("redirect", manifest, runner_ip, asn, checks, expect=expect)


def _redirect_file(checks, manifest, f, host, active, probe, download, text) -> None:
    fn, base = f["filename"], f"https://{host}{f['path']}"
    first = probe(base)
    if not active:
        _check(checks, "no_redirect", not _is_redirect(first), fn, host, f"status={first.get('status')}")
        return
    want = f.get("shadow_target") if f.get("shadowed_by") else release_url(manifest, f)
    if not _check(checks, "first_hop", first.get("status") == 302, fn, host, f"status={first.get('status')}"):
        return
    loc = first.get("location")
    if want:
        _check(checks, "location", loc == want, fn, host, f"{loc} vs {want}")
    else:
        _check(checks, "location", bool(loc) and loc != release_url(manifest, f), fn, host, str(loc))
    d = download(base)
    _check(checks, "final_status", d.get("status") == 200, fn, host, f"status={d.get('status')}")
    _check(checks, "filename", d.get("filename") == fn, fn, host, f"saved={d.get('filename')}")
    sh = text(base + ".sha1")
    fresh = (sh.get("body") or "").split()[:1]
    _check(checks, "sha1", bool(fresh) and str(d.get("sha1", "")).lower() == fresh[0].lower(), fn, host,
           "download sha1 vs fresh .sha1 from same host")
    pom = f"https://{host}{f['path'].rsplit('.', 1)[0]}.pom"
    _check(checks, "pom_no_redirect", not _is_redirect(probe(pom)), fn, host)
    _check(checks, "sha1_no_redirect", not _is_redirect(probe(base + ".sha1")), fn, host)


def release_url(manifest: dict, f: dict) -> str:
    return f"https://github.com/{manifest['repo']}/releases/download/{f['release']}/{f['filename']}"


def _check(checks: list, cid: str, ok: bool, file=None, host=None, detail: str = "") -> bool:
    checks.append({"id": cid, "file": file, "host": host, "ok": bool(ok), "detail": detail})
    return bool(ok)


def _result(mode: str, manifest: dict, runner_ip: str, asn, checks: list, **extra) -> dict:
    out = {"schema": SCHEMA, "mode": mode, "token": manifest["token"], "runner_ip": runner_ip,
           "asn": asn, "checks": checks, "passed": bool(checks) and all(c["ok"] for c in checks)}
    out.update(extra)
    return out


def run_direct(manifest, download, asset_count, runner_ip, asn) -> dict:
    checks: list = []
    for f in manifest["files"]:
        fn = f["filename"]
        d = download(release_url(manifest, f))
        _check(checks, "status", d.get("status") == 200, fn, detail=f"status={d.get('status')}")
        _check(checks, "size", d.get("size") == f["size"], fn, detail=f"{d.get('size')} vs {f['size']}")
        _check(checks, "sha1", str(d.get("sha1", "")).lower() == f["sha1"].lower(), fn)
        _check(checks, "sha256", str(d.get("sha256", "")).lower() == f["sha256"].lower(), fn)
        _check(checks, "filename", d.get("filename") == fn, fn, detail=f"saved={d.get('filename')}")
    by_rel: dict = {}
    for f in manifest["files"]:
        by_rel[f["release"]] = by_rel.get(f["release"], 0) + 1
    for rel, n in sorted(by_rel.items()):
        got = asset_count(rel)
        _check(checks, "asset_count", got == n, detail=f"release {rel}: {got} assets vs {n} in manifest")
    return _result("direct", manifest, runner_ip, asn, checks)


def _real_io(manifest: dict) -> dict:
    import subprocess
    import urllib.error
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    def probe(url):
        op = urllib.request.build_opener(NoRedirect)
        try:
            r = op.open(build_request(url, "HEAD"), timeout=60)
            return {"status": r.status, "location": r.headers.get("Location")}
        except urllib.error.HTTPError as e:
            return {"status": e.code, "location": e.headers.get("Location")}

    def download(url):
        h1, h256, size = hashlib.sha1(), hashlib.sha256(), 0
        try:
            r = urllib.request.urlopen(build_request(url), timeout=300)
        except urllib.error.HTTPError as e:
            return {"status": e.code, "size": 0, "sha1": "", "sha256": "", "filename": ""}
        while chunk := r.read(1 << 20):
            h1.update(chunk), h256.update(chunk)
            size += len(chunk)
        return {"status": r.status, "size": size, "sha1": h1.hexdigest(), "sha256": h256.hexdigest(),
                "filename": saved_filename(dict(r.headers), r.geturl())}

    def text(url):
        try:
            r = urllib.request.urlopen(build_request(url), timeout=60)
            return {"status": r.status, "body": r.read().decode("utf-8", "replace")}
        except urllib.error.HTTPError as e:
            return {"status": e.code, "body": ""}

    def sh(*cmd):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=600)

    def runner_ip():
        return parse_trace_ip(text("https://repo1.maven.org/cdn-cgi/trace")["body"])

    def asn_of(ip):
        lines = sh("dig", "+short", "TXT", cymru_name(ip)).stdout.splitlines()
        return parse_cymru(lines[0] if lines else "")

    def asset_count(rel):
        out = sh("gh", "api", f"repos/{manifest['repo']}/releases/tags/{rel}", "--jq",
                 '[.assets[].name | select(. != "manifest.json")] | length',
                 ).stdout.strip()
        return int(out) if out.isdigit() else -1

    def mvn_get(f):
        gav = f"{f['namespace']}:{f['name']}:{f['version']}"
        r = sh("mvn", "-B", "-q", "-C", "org.apache.maven.plugins:maven-dependency-plugin:get",
               f"-Dartifact={gav}", "-Dtransitive=false")
        return r.returncode == 0, mvn_detail(r.stdout + r.stderr)

    return dict(probe=probe, download=download, text=text, mvn_get=mvn_get, runner_ip=runner_ip,
                asn_of=asn_of, asset_count=asset_count)


def main(argv=None, io=None) -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--mode", required=True, choices=["direct", "redirect"])
    ap.add_argument("--expect", default=None, choices=[None, "none"])
    ap.add_argument("--out", default="result.json")
    a = ap.parse_args(argv)
    with open(a.manifest) as fh:
        manifest = json.load(fh)
    io = io or _real_io(manifest)
    ip = io["runner_ip"]()
    asn = io["asn_of"](ip)
    if a.mode == "direct":
        res = run_direct(manifest, io["download"], io["asset_count"], ip, asn)
    else:
        res = run_redirect(manifest, io["probe"], io["download"], io["text"], ip, asn,
                           expect=a.expect, mvn_get=io.get("mvn_get"))
    with open(a.out, "w") as fh:
        json.dump(res, fh, indent=1)
    print(f"{a.mode} asn={asn} passed={res['passed']} "
          f"failed={[c['id'] for c in res['checks'] if not c['ok']]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

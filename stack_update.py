"""stack_update.py -- keep XAMPP's PHP and Apache current.

XAMPP has no update channel: Apache Friends stopped at 8.2.12 (Nov 2023). PHP
is patched by swapping C:\\xampp\\php with the official Windows build from
php.net, which is a drop-in for XAMPP's folder (php.ini is not in the zip,
so XAMPP's own php.ini with its timezone / extension list stays). Apache is
patched by laying Apache Lounge's current build (the same source XAMPP used)
over XAMPP's program folders -- bin, modules, lib, include -- while conf,
logs and everything XAMPP added stay.

    py stack_update.py                 check: installed vs latest; exit 1 if behind
    py stack_update.py --apply         download, verify, stage, loader check,
                                       stop Apache, swap, start, smoke test
                                       (needs an ELEVATED window for the swap)
    py stack_update.py --apply --dry-run   everything except stop/swap/start
    py stack_update.py --apply --branch 8.4   move to another branch (vs17 build)
    py stack_update.py --apply --reinstall    re-run the pipeline on the installed version
    py stack_update.py --smoke                the post-swap smoke test alone, on the current install
    py stack_update.py --apply --apache [--dry-run]   the same pipeline for Apache (Apache Lounge build)
    py stack_update.py --inidiff [stage]      live php.ini vs the staged build's php.ini-production

Why the loader check: Apache resolves an extension's helper DLLs from its own
bin folder, not from C:\\xampp\\php, and its copies are from 2023. PHP 8.2.35's
curl extension needed four `LoadFile "C:/xampp/php/<dll>"` lines in
apache\\conf\\extra\\httpd-xampp.conf before it would load (2026-10-21). The
check loads every enabled extension from the STAGED build the way Apache
will -- apache\\bin on the search path, the LoadFile DLLs pre-loaded -- and
refuses to swap while any fails, naming the DLL it could not find.

Why the Apache test: PHP runs as a module inside Apache, so a new httpd must
load the installed PHP build, XAMPP's configuration and every module it names.
Before anything is touched, a throwaway copy of XAMPP's Apache gets the new
build laid over it (exactly the post-swap state) and a copy of conf pointed at
itself; the new httpd must parse that config (-t), list php_module (-M), and
a helper process must load every LoadFile DLL and every PHP extension on top
of Apache's own DLLs, in Apache's order. Apache Lounge builds also need Microsoft's
Visual C++ runtime at the version the download page names; that is checked
first (the runtime installer may ask for a reboot).

Rollback: C:\\xampp\\php-<old version>.bak / C:\\xampp\\apache-<old version>.bak,
made before the swap (robocopy /MIR back over the live folder(s), then start
Apache2.4).
"""
import argparse
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
import ctypes
import hashlib
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime
import io
import json
from multiprocessing import get_context
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.request
import zipfile

try:
    from pytools.keepopen import run
except ImportError:
    print("This script needs the pytools submodule. In the project folder run:\n"
          "    git submodule update --init\n"
          "then start it again.", file=sys.stderr)
    try:
        input("\nPress Enter to close this window.")
    except (EOFError, KeyboardInterrupt):   # no keyboard (run by another tool) -- just exit
        pass
    sys.exit(1)

XAMPP = r"C:\xampp"
PHP_DIR = os.path.join(XAMPP, "php")
APACHE_DIR = os.path.join(XAMPP, "apache")
APACHE_BIN = os.path.join(APACHE_DIR, "bin")
# What an Apache swap replaces (new files laid over, XAMPP-only files kept --
# e.g. bin/curl-ca-bundle.crt, which php.ini points at). conf, logs, htdocs,
# cgi-bin and the rest are not touched.
APACHE_PROGRAM = ("bin", "modules", "lib", "include")
VC_RUNTIME_KEY = r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64"
VC_REDIST = "https://aka.ms/vc14/vc_redist.x64.exe"
XAMPP_CONF = os.path.join(XAMPP, "apache", "conf", "extra", "httpd-xampp.conf")
ERROR_LOG = os.path.join(XAMPP, "apache", "logs", "error.log")
UPDATES = os.path.join(XAMPP, "updates")           # downloads + staging live here
SERVICE = "Apache2.4"
# The WINDOWS feed, not the source-release feed: Windows binaries get rebuilt
# with the same PHP version when a bundled library is fixed (2026-10-26:
# 8.2.35 -> 8.2.35-1 for Brotli CVE-2026-111497). The source feed never
# changes for those, so a check keyed on it stays green while the server
# runs the bad build. This feed names the build ("8.2.35-1"), the zip and
# its SHA-256.
WIN_FEED = "https://www.php.net/backend/win-releases.json"
WIN_RELEASES = "https://windows.php.net/downloads/releases/"
WIN_ARCHIVES = "https://windows.php.net/downloads/releases/archives/"
APACHE_LOUNGE = "https://www.apachelounge.com/download/"   # page, zips and .zip.txt checksums
SMOKE_URL = "https://localhost/"
MARKER = os.path.join(PHP_DIR, "stack_update.json")   # which BUILD is installed (written at swap)
# Where this script was made and is looked after -- so a window that pops up
# months from now can be traced back (Ron, 2026-12-21). The Claude Code
# conversation lives in the Random project's transcripts.
ORIGIN = ('Claude Code conversation "Server status page for plug states" (VS Code workspace '
          'Random-Pygamma, project Random; transcript C:\\Users\\Ron\\.claude\\projects\\'
          'c--Users-Ron-Projects-Random\\26add2c1-6fb0-4351-9272-9274ac6a5ea7.jsonl)')
SNAPSHOT = os.path.join(PHP_DIR, "snapshot.txt")      # php.net build stamp (fallback for hand installs)

INSECURE = ssl.create_default_context()
INSECURE.check_hostname = False
INSECURE.verify_mode = ssl.CERT_NONE


# --- small helpers -----------------------------------------------------------

def say(msg):
    print(msg, flush=True)


def fetch(url, binary=False, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "stack_update.py"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
    return data if binary else data.decode("utf-8", "replace")


def run_out(cmd, cwd=None):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=cwd).stdout


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def vtuple(v):
    # "8.4.27-1" -> (8, 4, 27, 1); "8.4.27" -> (8, 4, 27, 0)
    core, _, rebuild = v.partition("-")
    return tuple(int(x) for x in core.split(".")) + (int(rebuild or 0),)


def plain(build):
    # "8.2.35-1" -> "8.2.35" (what php -v and the Server header show)
    return build.partition("-")[0]


def v3(v):
    # "14.52.37029.00" / "v14.50.35719.00" -> (14, 52, 37029): the runtime version, three parts
    return tuple(int(x) for x in v.lstrip("v").split(".")[:3])


def verify_sha256(path, expected, source):
    got = hashlib.sha256(open(path, "rb").read()).hexdigest()
    if got != expected.lower():
        os.remove(path)
        raise SystemExit("SHA-256 mismatch for %s -- deleted; run again" % os.path.basename(path))
    say("verified  %s  (SHA-256 matches %s)" % (os.path.basename(path), source))


# --- what is installed / what is current -------------------------------------

def installed_php():
    out = run_out([os.path.join(PHP_DIR, "php.exe"), "-v"])
    m = re.search(r"PHP (\d+\.\d+\.\d+)", out)
    info = run_out([os.path.join(PHP_DIR, "php.exe"), "-i"])
    vs = "vs17" if "Visual C++ 2022" in info else "vs16" if "Visual C++ 2019" in info else "?"
    return (m.group(1) if m else "?"), vs


def installed_build():
    # The exact build in C:\xampp\php: the marker this script writes at swap
    # time, else (a hand install) the version plus the php.net build stamp
    # from snapshot.txt, so a rebuild can still be told from its date.
    version, vs = installed_php()
    built = None
    try:
        with open(MARKER, encoding="utf-8") as f:
            return json.load(f)["build"], vs, None
    except (OSError, KeyError, ValueError):
        pass
    try:
        with open(SNAPSHOT, encoding="utf-8", errors="replace") as f:
            m = re.search(r"generated on\s+(.+)", f.read())
        if m:
            built = parsedate_to_datetime(m.group(1).strip())
    except OSError:
        pass
    return version, vs, built


def latest_build(branch, vs):
    # The current Windows build for a branch from the Windows feed:
    # {"build": "8.2.35-1", "zip": "php-8.2.35-1-Win32-vs16-x64.zip",
    #  "sha256": ..., "mtime": datetime}. Thread-safe x64 only.
    d = json.loads(fetch(WIN_FEED))
    if branch not in d:
        raise SystemExit("branch %s is not in the Windows feed (%s)" % (branch, ", ".join(sorted(d))))
    e = d[branch]
    keys = [k for k in e if k.startswith("ts-") and k.endswith("-x64")]
    if not keys:
        raise SystemExit("no thread-safe x64 build listed for %s" % branch)
    key = "ts-%s-x64" % vs if "ts-%s-x64" % vs in keys else keys[0]
    z = e[key]["zip"]
    return {"build": e["version"], "zip": z["path"], "sha256": z["sha256"].lower(),
            "mtime": datetime.fromisoformat(e[key]["mtime"]), "vs": key.split("-")[1]}


def is_behind(installed, built, latest):
    # installed: "8.2.35" or "8.2.35-1"; built: snapshot datetime or None.
    # A later version is behind; so is the same version when the feed shows a
    # rebuild ("-1") and our build predates it (the stamp is minutes before
    # the upload, so a day of slack is safe).
    if vtuple(plain(installed)) < vtuple(plain(latest["build"])):
        return True
    if "-" in installed or "-" not in latest["build"]:
        return vtuple(installed) < vtuple(latest["build"])
    return built is not None and built < latest["mtime"] - timedelta(days=1)


def installed_apache():
    out = run_out([os.path.join(APACHE_BIN, "httpd.exe"), "-v"])
    m = re.search(r"Apache/(\d+\.\d+\.\d+)", out)
    return m.group(1) if m else "?"


def latest_apache():
    # Apache Lounge's current Win64 build, read off the download page:
    # {"version": "2.4.71", "zip": "httpd-2.4.71-261112-Win64-VS18.zip", "url": ...,
    #  "vs": "VS18", "vcredist": "14.52.37029"} -- or None when the page can't be read.
    try:
        page = fetch(APACHE_LOUNGE)
    except Exception as e:
        say("Apache Lounge page not readable: %s" % e)
        return None
    hits = re.findall(r'href="(/download/(VS\d+)/binaries/(httpd-(2\.4\.\d+)-\d+-Win64-VS\d+\.zip))"', page)
    if not hits:
        return None
    path, vs, name, ver = max(hits, key=lambda h: vtuple(h[3]))
    m = re.search(r"installed latest\s+(\d+\.\d+\.\d+)\s+Visual C\+\+ Redistributable", page)
    return {"version": ver, "zip": name, "url": "https://www.apachelounge.com" + path,
            "vs": vs, "vcredist": m.group(1) if m else None}


def vc_runtime():
    # The installed x64 Visual C++ 2015-2026 runtime ("14.52.37029"), or None.
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, VC_RUNTIME_KEY) as k:
            return winreg.QueryValueEx(k, "Version")[0].lstrip("v")
    except OSError:
        return None


def check():
    v, vs, built = installed_build()
    branch = ".".join(plain(v).split(".")[:2])
    behind = False
    say("PHP installed : %s (%s, thread safe%s)"
        % (v, vs, ", built %s" % built.strftime("%d %b %Y") if built else ""))
    for b in sorted({branch, "8.4"}, key=vtuple):
        lb = latest_build(b, vs if b == branch else "vs17")
        mark = ""
        if b == branch:
            behind = is_behind(v, built, lb)
            mark = "  <- current branch, " + ("BEHIND" if behind else "UP TO DATE")
        say("PHP %s latest: %s (%s)%s" % (b, lb["build"], lb["mtime"].strftime("%d %b %Y"), mark))
    if branch == "8.2":
        say("NOTE: PHP 8.2 security support ends 2026-12-31 -- move to 8.4 before then")
    a = installed_apache()
    la = latest_apache()
    apache_behind = la is not None and vtuple(la["version"]) > vtuple(a)
    say("Apache installed: %s   Apache Lounge latest: %s%s"
        % (a, "%s (%s)" % (la["version"], la["vs"]) if la else "?",
           "   BEHIND" if apache_behind else "   UP TO DATE" if la else ""))
    return [x for x, b in (("PHP", behind), ("Apache", apache_behind)) if b]


# --- download, verify, stage -------------------------------------------------

def download(latest):
    # The zip the Windows feed names, with the SHA-256 it publishes. Current
    # builds sit in releases/; one that has just been superseded, in archives/.
    os.makedirs(UPDATES, exist_ok=True)
    name = latest["zip"]
    path = os.path.join(UPDATES, name)
    if not os.path.exists(path):
        for base in (WIN_RELEASES, WIN_ARCHIVES):
            try:
                say("downloading %s" % (base + name))
                data = fetch(base + name, binary=True, timeout=600)
                break
            except Exception as e:
                say("  not there (%s)" % e)
        else:
            raise SystemExit("could not download " + name)
        with open(path, "wb") as f:
            f.write(data)
    verify_sha256(path, latest["sha256"], "php.net")
    return path


def stage(zip_path, build):
    folder = os.path.join(UPDATES, "php-%s-stage" % build)
    if os.path.isdir(folder):
        shutil.rmtree(folder)
    zipfile.ZipFile(zip_path).extractall(folder)
    for must in ("php.exe", "php8ts.dll", "php8apache2_4.dll"):
        if not os.path.isfile(os.path.join(folder, must)):
            raise SystemExit("staged build lacks " + must)
    if os.path.isfile(os.path.join(folder, "php.ini")):
        raise SystemExit("the zip carries a php.ini -- it would replace XAMPP's; stopping")
    say("staged    %s" % folder)
    return folder


# --- the loader check: will Apache be able to load every extension? ----------

def enabled_extensions():
    exts = []
    for line in io.open(os.path.join(PHP_DIR, "php.ini"), encoding="utf-8", errors="replace"):
        m = re.match(r"\s*extension\s*=\s*\"?([A-Za-z0-9_.]+)\"?", line)
        if m:
            name = m.group(1)
            if not name.endswith(".dll"):
                name = "php_%s.dll" % name
            exts.append(name)
    return exts


def loadfile_lines():
    names = []
    for line in io.open(XAMPP_CONF, encoding="utf-8", errors="replace"):
        m = re.match(r'\s*LoadFile\s+"C:/xampp/php/([^"]+)"', line)
        if m:
            names.append(m.group(1))
    return names


def dll_imports(path):
    blob = open(path, "rb").read()
    return sorted(set(m.decode() for m in re.findall(rb"[A-Za-z0-9_\-]+\.dll", blob)))


def loader_check(staged):
    say("loader check: every enabled extension, loaded the way Apache loads it")
    os.add_dll_directory(APACHE_BIN)
    for name in loadfile_lines():
        p = os.path.join(staged, name)
        if not os.path.isfile(p):
            say("  WARNING: httpd-xampp.conf pre-loads %s but the new build has no such file" % name)
            continue
        ctypes.WinDLL(p)
    ctypes.WinDLL(os.path.join(staged, "php8ts.dll"))
    failures = []
    for ext in enabled_extensions():
        p = os.path.join(staged, "ext", ext)
        if not os.path.isfile(p):
            failures.append((ext, "not in the new build"))
            continue
        try:
            ctypes.WinDLL(p)
            say("  ok       %s" % ext)
        except OSError as e:
            # Which import can't be found from Apache's point of view?
            missing = []
            for dep in dll_imports(p):
                if dep.lower().startswith(("api-ms", "ext-ms", "php8")) or dep.lower() == ext.lower():
                    continue
                try:
                    ctypes.WinDLL(dep)
                except OSError:
                    missing.append(dep)
            failures.append((ext, "%s%s" % (e, "; cannot resolve: " + ", ".join(missing) if missing else "")))
            say("  FAILED   %s -- %s" % (ext, failures[-1][1]))
    if failures:
        say("Fix: add LoadFile \"C:/xampp/php/<dll>\" lines for the DLLs named above to\n"
            "     %s (before the php_module line), then run again." % XAMPP_CONF)
    return failures


# --- the swap ----------------------------------------------------------------

def sc(*args):
    return run_out(["sc", *args])


def wait_state(word, tries=60):
    for _ in range(tries):
        if word in sc("query", SERVICE):
            return True
        time.sleep(1)
    return False


def backup(old_build):
    dest = os.path.join(XAMPP, "php-%s.bak" % old_build)
    if os.path.isdir(dest):
        say("backup    %s already exists -- kept" % dest)
        return dest
    subprocess.run(["robocopy", PHP_DIR, dest, "/MIR", "/NFL", "/NDL", "/NJH", "/NJS", "/R:1", "/W:1"],
                   capture_output=True)
    if not os.path.isfile(os.path.join(dest, "php.ini")):
        raise SystemExit("backup failed: " + dest)
    say("backup    %s" % dest)
    return dest


def copy_tree(src, dst):
    n = 0
    for root, _dirs, files in os.walk(src):
        rel = os.path.relpath(root, src)
        out = dst if rel == "." else os.path.join(dst, rel)
        os.makedirs(out, exist_ok=True)
        for f in files:
            shutil.copy2(os.path.join(root, f), os.path.join(out, f))
            n += 1
    return n


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def smoke(expected, expected_apache=None):
    # php -v, then the FIRST response from the site root. XAMPP's root is a
    # PHP page that 302s to the static /dashboard/, so redirects must not be
    # followed (2026-11-02: following them read a header-less static page and
    # rolled a good swap back). Apache stamps PHP's version in both the
    # Server and X-Powered-By headers (either one counts) and its own in Server.
    v, _vs = installed_php()
    say("php -v    %s" % v)
    ok = v == expected
    if expected_apache:
        a = installed_apache()
        say("httpd -v  %s" % a)
        ok = ok and a == expected_apache
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=INSECURE))
    req = urllib.request.Request(SMOKE_URL, headers={"User-Agent": "stack_update.py"})
    try:
        try:
            r = opener.open(req, timeout=20)
        except urllib.error.HTTPError as e:
            r = e                                  # a 3xx/4xx still carries the headers
        server = r.headers.get("Server", "")
        hdr = server + " " + r.headers.get("X-Powered-By", "")
        say("site      HTTP %s  %s" % (r.status, hdr.strip()))
        ok = ok and ("PHP/" + expected) in hdr
        if expected_apache:
            ok = ok and ("Apache/" + expected_apache) in server
    except Exception as e:
        say("site      FAILED: %s" % e)
        ok = False
    return ok


def startup_warnings(since_size):
    try:
        with open(ERROR_LOG, "rb") as f:
            f.seek(since_size)
            tail = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    return [line.strip()[:160] for line in tail.splitlines()
            if "PHP Startup" in line or ":emerg]" in line or ":crit]" in line or "Syntax error" in line]


def write_marker(build, zip_name):
    with open(MARKER, "w", encoding="utf-8") as f:
        json.dump({"build": build, "zip": zip_name,
                   "installed": datetime.now().isoformat(timespec="seconds"),
                   "by": os.path.basename(__file__)}, f, indent=1)


def apply(branch, dry_run, reinstall):
    old, old_vs, built = installed_build()
    old_branch = ".".join(plain(old).split(".")[:2])
    branch = branch or old_branch
    latest = latest_build(branch, old_vs if branch == old_branch else "vs17")
    new = latest["build"]
    if branch == old_branch and not is_behind(old, built, latest) and not reinstall:
        say("PHP %s is current for branch %s -- nothing to do (use --reinstall to re-run the pipeline)"
            % (old, branch))
        return
    if branch != old_branch:
        say("branch move %s -> %s: php.ini is carried over unchanged; compare it with the new\n"
            "php.ini-production afterwards for settings that changed or went away" % (old, new))
    say("update    PHP %s%s -> %s" % (old, " (built %s)" % built.strftime("%d %b %Y") if built else "", new))
    zip_path = download(latest)
    staged = stage(zip_path, new)
    failures = loader_check(staged)
    if failures:
        raise SystemExit("%d extension(s) would not load under Apache -- not swapping" % len(failures))
    if dry_run:
        say("dry run: would back up, stop %s, copy %s over %s, start, smoke test" % (SERVICE, staged, PHP_DIR))
        return
    if not is_admin():
        raise SystemExit("the swap stops and starts the Apache service -- run this from an elevated window")

    bak = backup(old)
    log_size = os.path.getsize(ERROR_LOG) if os.path.isfile(ERROR_LOG) else 0
    say("stopping  %s" % SERVICE)
    sc("stop", SERVICE)
    if not wait_state("STOPPED"):
        raise SystemExit("Apache did not stop")
    say("copying   %d files" % copy_tree(staged, PHP_DIR))
    write_marker(new, latest["zip"])
    say("starting  %s" % SERVICE)
    sc("start", SERVICE)
    started = wait_state("RUNNING")
    time.sleep(3)
    warnings = startup_warnings(log_size)
    for w in warnings:
        say("  log: " + w)
    if started and smoke(plain(new)) and not warnings:
        say("DONE: PHP %s is live. Rollback copy: %s (delete after a week of normal running)" % (new, bak))
        return
    say("PROBLEM after the swap -- rolling back to %s" % old)
    sc("stop", SERVICE)
    wait_state("STOPPED")
    subprocess.run(["robocopy", bak, PHP_DIR, "/MIR", "/NFL", "/NDL", "/NJH", "/NJS", "/R:1", "/W:1"],
                   capture_output=True)          # /MIR also removes the new marker
    sc("start", SERVICE)
    raise SystemExit("rolled back to PHP %s; Apache %s" % (old, "running" if wait_state("RUNNING") else "NOT RUNNING"))


# --- php.ini vs the new build's template -----------------------------------------

def ini_settings(path):
    # Active (uncommented) directives of a php.ini-style file: {name: value}.
    d = {}
    for line in io.open(path, encoding="utf-8", errors="replace"):
        t = line.strip()
        if not t or t[0] in ";[" or "=" not in t:
            continue
        k, v = t.split("=", 1)
        d[k.strip()] = v.strip()
    return d


def inidiff(stage=None):
    # XAMPP's php.ini is carried over at every swap, so settings PHP has dropped
    # linger and new defaults go unseen. Three lists against the staged build's
    # php.ini-production: live-only (dead, or XAMPP's own paths -- judge each),
    # both-but-different, template-only. Reads only. (2026-11-30: 36 PHP-4/5-era
    # lines found this way and removed.)
    if stage is None:
        stages = sorted((f for f in os.listdir(UPDATES) if f.startswith("php-") and f.endswith("-stage")),
                        key=lambda f: vtuple(f[4:-6])) if os.path.isdir(UPDATES) else []
        if not stages:
            raise SystemExit("no staged PHP build in %s -- run --apply --dry-run first, or name a folder" % UPDATES)
        stage = os.path.join(UPDATES, stages[-1])
    template = os.path.join(stage, "php.ini-production")
    if not os.path.isfile(template):
        raise SystemExit("no php.ini-production in " + stage)
    live = ini_settings(os.path.join(PHP_DIR, "php.ini"))
    tmpl = ini_settings(template)
    say("live     %s" % os.path.join(PHP_DIR, "php.ini"))
    say("template %s" % template)
    only_live = sorted(k for k in live if k not in tmpl)
    say("\nACTIVE IN LIVE, NOT IN THE TEMPLATE (%d) -- dead settings, or XAMPP's own paths; judge each:" % len(only_live))
    for k in only_live:
        say("  %-40s = %s" % (k, live[k]))
    diff = sorted(k for k in live if k in tmpl and live[k] != tmpl[k])
    say("\nACTIVE IN BOTH, DIFFERENT VALUE (%d):" % len(diff))
    for k in diff:
        say("  %-40s live=%s   template=%s" % (k, live[k], tmpl[k]))
    only_tmpl = sorted(k for k in tmpl if k not in live)
    say("\nACTIVE IN THE TEMPLATE, NOT SET LIVE (%d):" % len(only_tmpl))
    for k in only_tmpl:
        say("  %-40s = %s" % (k, tmpl[k]))


# --- Apache: download, stage, test, swap -----------------------------------------

def download_apache(latest):
    # Apache Lounge publishes the checksums in <zip>.txt next to the zip.
    os.makedirs(UPDATES, exist_ok=True)
    path = os.path.join(UPDATES, latest["zip"])
    if not os.path.exists(path):
        say("downloading %s" % latest["url"])
        with open(path, "wb") as f:
            f.write(fetch(latest["url"], binary=True, timeout=600))
    sums = fetch(latest["url"] + ".txt")
    m = re.search(r"SHA256-Checksum for: %s:\s*([0-9A-Fa-f]{64})" % re.escape(latest["zip"]), sums)
    if not m:
        raise SystemExit("Apache Lounge's checksum file names no SHA-256 for " + latest["zip"])
    verify_sha256(path, m.group(1), "Apache Lounge")
    return path


def stage_apache(zip_path, version):
    folder = os.path.join(UPDATES, "apache-%s-stage" % version)
    if os.path.isdir(folder):
        shutil.rmtree(folder)
    zipfile.ZipFile(zip_path).extractall(folder)
    root = os.path.join(folder, "Apache24")
    for must in (("bin", "httpd.exe"), ("bin", "libhttpd.dll"), ("modules", "mod_ssl.so"), ("conf", "httpd.conf")):
        if not os.path.isfile(os.path.join(root, *must)):
            raise SystemExit("staged build lacks " + "/".join(must))
    say("staged    %s" % root)
    return root


def included_confs(root, conf):
    # httpd.conf and, recursively, every file its Include / IncludeOptional lines
    # name (relative to the server root; wildcards allowed) -- the files Apache
    # reads, not everything under conf/ (XAMPP keeps stock reference copies in
    # conf/original/, whose LoadModule lines Apache never sees).
    import glob
    seen, todo = [], [conf]
    while todo:
        p = os.path.normpath(todo.pop(0))
        if p in seen or not os.path.isfile(p):
            continue
        seen.append(p)
        for m in re.finditer(r'(?im)^\s*Include(?:Optional)?\s+"?([^"\s]+)"?', io.open(p, encoding="utf-8", errors="replace").read()):
            target = m.group(1)
            if not os.path.isabs(target) and ":" not in target:
                target = os.path.join(root, target)
            todo.extend(sorted(glob.glob(target)))
    return seen


def load_as_apache(root):
    # Runs in its own process (see apache_test); returns [(what, error), ...].
    # The real httpd above has loaded every module and PHP's plug-in, in its
    # own order -- that is the module test. What it cannot show is PHP's
    # extensions, which load at PHP startup (not under -t). Emulate THAT
    # moment. Windows keeps one DLL per name per process, so what matters is
    # who loaded a name first: the modules' own dependencies come from
    # httpd's folder (mod_ssl brings Apache's libssl/libcrypto at line ~177),
    # the LoadFile lines come later (httpd-xampp.conf, included near the end).
    # 2026-12-21: loading the LoadFile lines first let PHP's older libssl in,
    # and 2.4.72's mod_ssl then "could not find" a routine Apache's copy has
    # -- a false refusal. Order fixed; the modules themselves are no longer
    # re-loaded here (the real binary already did, with the real order).
    say("loader check: PHP's extensions, in the process Apache will have at PHP startup")
    SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX = 0x0001, 0x8000
    ctypes.windll.kernel32.SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX)  # no dialogs: an unattended run must not hang
    conf_all = "\n".join(io.open(p, encoding="utf-8", errors="replace").read()
                         for p in included_confs(root, os.path.join(root, "conf", "httpd.conf")))
    bin_dir = os.path.join(root, "bin")
    os.add_dll_directory(bin_dir)
    os.add_dll_directory(PHP_DIR)
    failures = []

    def load(path, label):
        try:
            ctypes.WinDLL(path)
            say("  ok       %s" % label)
        except OSError as e:
            failures.append((label, str(e)))
            say("  FAILED   %s -- %s" % (label, e))

    load(os.path.join(bin_dir, "libhttpd.dll"), "libhttpd.dll (the new core)")
    # What the modules pull in from httpd's folder, in LoadModule order -- the
    # DLLs that are already in the process when the LoadFile lines run.
    preloaded = {"libhttpd.dll"}
    for m in re.findall(r'(?m)^\s*LoadModule\s+\S+\s+"?([^"\s]+)"?', conf_all):
        mp = m if os.path.isabs(m) or ":" in m else os.path.join(root, m)
        for dep in dll_imports(mp) if os.path.isfile(mp) else []:
            dp = os.path.join(bin_dir, dep)
            if dep.lower() not in preloaded and os.path.isfile(dp):
                preloaded.add(dep.lower())
                load(dp, "%s (Apache's own, via %s)" % (dep, os.path.basename(m)))
    for f in re.findall(r'(?m)^\s*LoadFile\s+"?([^"\s]+)"?', conf_all):
        load(f, "LoadFile " + os.path.basename(f))
    for ext in enabled_extensions():
        load(os.path.join(PHP_DIR, "ext", ext), "PHP extension " + ext)
    return failures


def apache_test(staged, version):
    # A throwaway root in the post-swap state: XAMPP's program folders with the
    # new build over them, conf copied (minus the private key folder and the
    # password files, which are reached by absolute path) and pointed at
    # itself. Then: the new httpd parses the config, lists php_module, and one
    # process loads everything Apache will load. Nothing under C:\xampp changes.
    root = os.path.join(UPDATES, "apache-%s-test" % version)
    if os.path.isdir(root):
        shutil.rmtree(root)
    for d in APACHE_PROGRAM:
        copy_tree(os.path.join(APACHE_DIR, d), os.path.join(root, d))
        copy_tree(os.path.join(staged, d), os.path.join(root, d))
    os.makedirs(os.path.join(root, "logs"))
    shutil.copytree(os.path.join(APACHE_DIR, "conf"), os.path.join(root, "conf"),
                    ignore=lambda _d, names: [n for n in names if n == "ssl-letsencrypt" or n.endswith(".htpasswd")])
    live = APACHE_DIR.replace("\\", "/")
    root_fwd = root.replace("\\", "/")
    for base, _dirs, files in os.walk(os.path.join(root, "conf")):
        for f in files:
            if not f.endswith(".conf"):
                continue
            p = os.path.join(base, f)
            text = io.open(p, encoding="utf-8", errors="replace").read()
            original = text
            new = re.sub(r'(?m)^(\s*(?:Define\s+SRVROOT|ServerRoot)\s+)"%s"' % re.escape(live),
                         lambda m: m.group(1) + '"%s"' % root_fwd, text)
            # conf/ paths the copy lacks (the certificate, the key, the password file) -> the live files
            new = re.sub(r'"conf/([^"]+)"',
                         lambda m: m.group(0) if os.path.exists(os.path.join(root, "conf", m.group(1)))
                         else '"%s/conf/%s"' % (live, m.group(1)), new)
            if new != original:
                io.open(p, "w", encoding="utf-8").write(new)
    httpd = os.path.join(root, "bin", "httpd.exe")
    conf = os.path.join(root, "conf", "httpd.conf")

    def httpd_run(*args):
        r = subprocess.run([httpd, *args, "-d", root, "-f", conf], capture_output=True, text=True, errors="replace")
        return r.returncode, (r.stdout + r.stderr).strip()

    rc, out = httpd_run("-v")
    if rc != 0:
        raise SystemExit("the new httpd.exe does not start (rc %d):\n%s\nIs the Visual C++ runtime current? %s"
                         % (rc, out, VC_REDIST))
    say("new httpd %s" % out.splitlines()[0].replace("Server version: ", ""))
    ossl = os.path.join(root, "bin", "openssl.exe")
    if os.path.isfile(ossl):
        say("          %s" % run_out([ossl, "version"]).strip())
    rc, out = httpd_run("-t")
    if "Syntax OK" not in out:
        raise SystemExit("the new httpd rejects XAMPP's configuration:\n" + out[-2000:])
    rc, mods = httpd_run("-M")
    n = len(re.findall(r"_module \(", mods))
    if "php_module" not in mods:
        raise SystemExit("php_module missing from the new httpd's module list:\n" + mods[-2000:])
    say("config    Syntax OK; %d modules listed, php_module among them" % n)

    # In a helper process: Windows won't delete a DLL that is still loaded, so
    # checking in THIS process left the test folder's DLLs behind after every
    # pass (found 2026-12-28). The helper's exit releases them.
    try:
        with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn")) as pool:
            failures = pool.submit(load_as_apache, root).result()
    except BrokenProcessPool:
        failures = [("loader check", "the helper process died while loading")]
        say("  FAILED   the helper process died while loading (the last 'ok' line is how far it got)")
    if not failures:                                 # after a failure the folder stays, to look at
        shutil.rmtree(root, ignore_errors=True)
        if os.path.isdir(root):
            say("note      could not fully delete %s -- safe to delete by hand" % root)
    return failures


def backup_apache(old):
    dest = os.path.join(XAMPP, "apache-%s.bak" % old)
    if os.path.isdir(dest):
        say("backup    %s already exists -- kept" % dest)
        return dest
    for d in APACHE_PROGRAM:
        subprocess.run(["robocopy", os.path.join(APACHE_DIR, d), os.path.join(dest, d),
                        "/MIR", "/NFL", "/NDL", "/NJH", "/NJS", "/R:1", "/W:1"], capture_output=True)
    if not os.path.isfile(os.path.join(dest, "bin", "httpd.exe")):
        raise SystemExit("backup failed: " + dest)
    say("backup    %s (%s)" % (dest, ", ".join(APACHE_PROGRAM)))
    return dest


def apply_apache(dry_run, reinstall):
    old = installed_apache()
    latest = latest_apache()
    if latest is None:
        raise SystemExit("could not read Apache Lounge's download page")
    new = latest["version"]
    if vtuple(new) <= vtuple(old) and not reinstall:
        say("Apache %s is current -- nothing to do (use --reinstall to re-run the pipeline)" % old)
        return
    say("update    Apache %s -> %s (%s build)" % (old, new, latest["vs"]))
    have = vc_runtime()
    if latest["vcredist"] and (have is None or v3(have) < v3(latest["vcredist"])):
        raise SystemExit("Apache Lounge's %s builds need the Visual C++ runtime %s or newer; this PC has %s.\n"
                         "Install %s (admin; it may ask for a reboot), then run again."
                         % (latest["vs"], latest["vcredist"], have or "none", VC_REDIST))
    say("runtime   Visual C++ %s installed (Apache Lounge asks for %s)" % (have, latest["vcredist"] or "?"))
    zip_path = download_apache(latest)
    staged = stage_apache(zip_path, new)
    failures = apache_test(staged, new)
    if failures:
        raise SystemExit("%d file(s) would not load under the new Apache -- not swapping" % len(failures))
    if dry_run:
        say("dry run: would back up %s, stop %s, lay %s over %s, start, smoke test"
            % (", ".join(APACHE_PROGRAM), SERVICE, staged, APACHE_DIR))
        return
    if not is_admin():
        raise SystemExit("the swap stops and starts the Apache service -- run this from an elevated window")

    php_v, _vs = installed_php()
    bak = backup_apache(old)
    log_size = os.path.getsize(ERROR_LOG) if os.path.isfile(ERROR_LOG) else 0
    say("stopping  %s" % SERVICE)
    sc("stop", SERVICE)
    if not wait_state("STOPPED"):
        raise SystemExit("Apache did not stop")
    say("copying   %d files" % sum(copy_tree(os.path.join(staged, d), os.path.join(APACHE_DIR, d))
                                   for d in APACHE_PROGRAM))
    say("starting  %s" % SERVICE)
    sc("start", SERVICE)
    started = wait_state("RUNNING")
    time.sleep(3)
    warnings = startup_warnings(log_size)
    for w in warnings:
        say("  log: " + w)
    if started and smoke(php_v, new) and not warnings:
        say("DONE: Apache %s is live. Rollback copy: %s (delete after a week of normal running)" % (new, bak))
        return
    say("PROBLEM after the swap -- rolling back to Apache %s" % old)
    sc("stop", SERVICE)
    wait_state("STOPPED")
    for d in APACHE_PROGRAM:
        subprocess.run(["robocopy", os.path.join(bak, d), os.path.join(APACHE_DIR, d),
                        "/MIR", "/NFL", "/NDL", "/NJH", "/NJS", "/R:1", "/W:1"], capture_output=True)
    sc("start", SERVICE)
    raise SystemExit("rolled back to Apache %s; Apache %s" % (old, "running" if wait_state("RUNNING") else "NOT RUNNING"))


def main():
    # Say who is talking first: the window may have popped up on its own (the
    # weekly task) long after anyone remembers setting it up (Ron, 2026-12-21).
    say("XamppStack stack_update.py  --  %s  --  %s"
        % (os.path.abspath(__file__), datetime.now().strftime("%Y-%m-%d %H:%M")))
    say("made in: %s" % ORIGIN)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="download, verify, check, swap (else: check only)")
    ap.add_argument("--dry-run", action="store_true", help="with --apply: everything except the swap")
    ap.add_argument("--branch", help="PHP branch to install, e.g. 8.4 (default: the installed branch)")
    ap.add_argument("--reinstall", action="store_true", help="with --apply: run even when already current")
    ap.add_argument("--smoke", action="store_true",
                    help="run the post-swap smoke test against the CURRENT install and stop")
    ap.add_argument("--apache", action="store_true",
                    help="with --apply: update Apache (Apache Lounge's current build) instead of PHP")
    ap.add_argument("--inidiff", nargs="?", const=True, metavar="STAGE",
                    help="compare the live php.ini with a staged build's php.ini-production (default: the newest stage) and stop")
    a = ap.parse_args()
    if a.inidiff:
        inidiff(None if a.inidiff is True else a.inidiff)
        return
    if a.apache and a.branch:
        ap.error("--branch is a PHP option; it has no meaning with --apache")
    if a.smoke:
        # The one step a dry run never reaches; prove it before it matters
        # (2026-11-02: a wrong smoke test rolled back a good swap).
        v, _vs, _built = installed_build()
        sys.exit(0 if smoke(plain(v), installed_apache()) else "smoke test FAILED against the current install")
    if a.apply and a.apache:
        apply_apache(a.dry_run, a.reinstall)
    elif a.apply:
        apply(a.branch, a.dry_run, a.reinstall)
    else:
        behind = check()
        if behind:
            # The full command, pasteable from any folder (2026-12-21: "py stack_update.py"
            # sent Ron to the wrong folder); the scheduled task's own python.exe runs it.
            cmd = '"%s" "%s" --apply' % (sys.executable, os.path.abspath(__file__))
            sys.exit("\n".join("%s is behind -- run from an ELEVATED window:\n  %s%s"
                               % (x, cmd, " --apache" if x == "Apache" else "") for x in behind))


if __name__ == "__main__":
    run(main, pause="always")

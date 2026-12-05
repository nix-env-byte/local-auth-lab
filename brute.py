#!/usr/bin/env python3
"""
brute.py — interactive, self-calibrating login auditor. Debian/Linux, kitty.

Requires: pip install requests beautifulsoup4
Only use against systems you are authorized to test.
"""

from __future__ import annotations

import argparse
import base64
import curses
import gzip
import ipaddress
import json
import os
import queue
import random
import re
import shlex
import signal
import string
import subprocess
import sys
import tarfile
import threading
import time
from collections import Counter, deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator
from urllib.parse import urljoin, urlparse

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    sys.exit("missing deps:  pip install requests beautifulsoup4")


# ===========================================================================
# constants
# ===========================================================================
DEFAULT_URL = "http://127.0.0.1:8000/login"
MAX_PASSWORD_ATTEMPTS = 100

UA_POOL = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/127.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like "
    "Gecko) Version/17.5 Safari/605.1.15",
]

FAIL_HINTS = [
    "incorrect", "invalid", "wrong", "does not match", "try again", "failed",
    "mismatch", "bad credentials", "unauthorized", "unknown user", "no account",
    "falsch", "fehler", "ungueltig", "mot de passe", "credenciales",
]
SUCCESS_HINTS = [
    "logout", "log out", "sign out", "dashboard", "my account", "welcome back",
    "abmelden", "profile", "settings", "control panel", "signed in",
]
AUTH_COOKIE_HINTS = (
    "session", "sess", "sid", "auth", "token", "jwt", "remember", "login", "user",
)
THROTTLE_HINTS = [
    "too many", "rate limit", "ratelimit", "locked", "try again later",
    "temporarily blocked", "slow down", "captcha", "just a moment",
    "checking your browser", "zu viele", "warten sie", "gesperrt", "bitte warten",
]
USER_KEYS = ("email", "e-mail", "username", "user", "login", "identifier", "account", "name")

BUILTIN_PASSWORDS = """
password 123456 12345678 qwerty abc123 password1 111111 123456789 admin
letmein welcome monkey dragon sunshine princess football iloveyou admin123
Password1 Password123 qwerty123 1z2w3e4r trustno1 master shadow michael
""".split()

ROCKYOU_PATHS = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz",
    str(Path.home() / "rockyou.txt"),
    str(Path.home() / "rockyou.txt.gz"),
    str(Path.home() / "wordlists" / "rockyou.txt"),
    str(Path.home() / "wordlists" / "rockyou.txt.gz"),
    "rockyou.txt",
    "rockyou.txt.gz",
]

MODES = ("single", "spray", "pair", "combo")
SHINGLE = 6
MAX_WORKERS = 32
BODY_CAP = 40_000
LOOKAHEAD = 2000
REDIRECTS = (301, 302, 303, 307, 308)


# ===========================================================================
# text normalisation / similarity
# ===========================================================================
_RE_SCRIPT = re.compile(r"(?is)<(script|style|noscript)\b.*?</\1>")
_RE_COMMENT = re.compile(r"(?s)<!--.*?-->")
_RE_HEX = re.compile(r"\b[0-9a-f]{16,}\b", re.I)
_RE_B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_RE_NUM = re.compile(r"\b\d{4,}\b")
_RE_WS = re.compile(r"\s+")
_RE_TAG = re.compile(r"(?s)<[^>]{1,400}>")
_RE_INPUT = re.compile(r"(?is)<input[^>]*type\s*=\s*['\"]?password")
_RE_LOCKOUT = re.compile(r'data-seconds="([1-9]\d*)"')


def normalize(body: str) -> str:
    """Strip volatile junk so token churn does not look like a content change."""
    t = body[:BODY_CAP]
    t = _RE_SCRIPT.sub(" ", t)
    t = _RE_COMMENT.sub(" ", t)
    t = _RE_B64.sub(" <B64> ", t)
    t = _RE_HEX.sub(" <HEX> ", t)
    t = _RE_NUM.sub(" <NUM> ", t)
    t = _RE_TAG.sub(" ", t)
    t = _RE_WS.sub(" ", t)
    return t.lower().strip()


def shingles(text: str, n: int = SHINGLE) -> set[str]:
    w = text.split()
    if len(w) < n:
        return {" ".join(w)} if w else set()
    return {" ".join(w[i:i + n]) for i in range(len(w) - n + 1)}


def overlap(a: set[str], b: set[str]) -> float:
    if not a:
        return 1.0
    return len(a & b) / len(a)


# ===========================================================================
# config
# ===========================================================================
@dataclass
class Config:
    url: str = DEFAULT_URL
    users_raw: str = ""
    passwords_raw: str = "builtin"
    mode: str = "single"
    threads: int = 2
    delay: float = 0.6
    jitter: float = 0.5
    threshold: int = 50
    timeout: float = 15.0
    retries: int = 2
    user_field: str = ""
    pass_field: str = ""
    success_url: str = ""
    success_text: str = ""
    failure_text: str = ""
    max_attempts: int = MAX_PASSWORD_ATTEMPTS
    stop_after: int = 0
    out: str = "results"
    proxy: str = ""
    basic: str = ""
    cookie: str = ""
    headers: list[str] = field(default_factory=list)
    csrf_refresh: int = 25
    verify_hits: bool = True
    insecure: bool = False
    json_body: bool = False
    resume: bool = False
    no_calibrate: bool = False
    notify: bool = True
    follow: bool = True
    rockyou: bool = False
    rockyou_path: str = ""
    rockyou_top: int = 5000


def apply_fast(cfg: Config) -> None:
    cfg.threads = max(cfg.threads, 8)
    cfg.delay = 0.0
    cfg.jitter = 0.0
    cfg.retries = 0
    cfg.no_calibrate = True
    cfg.verify_hits = False
    cfg.follow = False


def make_session(cfg: Config) -> requests.Session:
    s = requests.Session()
    # Do not let environment proxies redirect loopback test traffic elsewhere.
    s.trust_env = False
    s.headers["User-Agent"] = random.choice(UA_POOL)
    s.headers["Accept-Language"] = "en-US,en;q=0.9"
    s.headers["Accept-Encoding"] = "gzip, deflate"
    for h in cfg.headers:
        if ":" in h:
            k, v = h.split(":", 1)
            s.headers[k.strip()] = v.strip()
    if cfg.cookie:
        s.headers["Cookie"] = cfg.cookie
    if cfg.basic:
        s.headers["Authorization"] = (
            "Basic " + base64.b64encode(cfg.basic.encode()).decode())
    # Configured proxies are ignored in local-only mode.
    s.verify = not cfg.insecure
    ad = requests.adapters.HTTPAdapter(
        pool_connections=4, pool_maxsize=MAX_WORKERS, max_retries=0)
    s.mount("https://", ad)
    s.mount("http://", ad)
    return s


def require_local_target(url: str) -> None:
    """Only permit loopback targets; public services are never valid targets."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Target must be a complete http(s) URL on localhost.")
    host = parsed.hostname.lower().rstrip(".")
    is_loopback = host == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if not is_loopback:
        raise ValueError(
            "Blocked target: only localhost or a loopback IP is allowed. "
            "School, hospital, government, and all other public sites are blocked.")


# ===========================================================================
# form discovery
# ===========================================================================
@dataclass
class FormSpec:
    action: str
    method: str
    user_field: str
    pass_field: str
    hidden: dict[str, str]
    notes: list[str] = field(default_factory=list)


def discover_form(session: requests.Session, url: str, cfg: Config) -> FormSpec:
    require_local_target(url)
    r = session.get(url, timeout=cfg.timeout, verify=not cfg.insecure,
                    allow_redirects=False)
    r.raise_for_status()

    if r.status_code == 401 and "www-authenticate" in r.headers:
        raise RuntimeError("HTTP Basic challenge detected — use --basic user:pass")

    soup = BeautifulSoup(r.text, "html.parser")
    forms = [f for f in soup.find_all("form") if f.find("input", {"type": "password"})]
    if not forms:
        if "password" in r.text.lower():
            raise RuntimeError(
                "Password field exists but no <form> wraps it — the login is JS-driven. "
                "Supply --user-field/--pass-field and check the action URL by hand.")
        raise RuntimeError("No password field found on that page.")

    forms.sort(key=lambda f: ((f.get("method") or "GET").upper() == "POST",
                              len(f.find_all("input"))), reverse=True)
    form = forms[0]

    notes = []
    if len(forms) > 1:
        notes.append(f"{len(forms)} candidate forms, chose the first POST form")

    hidden: dict[str, str] = {}
    found: dict[str, str] = {}
    for inp in form.find_all(["input", "textarea", "select"]):
        name = inp.get("name")
        if not name:
            continue
        typ = (inp.get("type") or "text").lower()
        found[name] = typ
        if typ in ("hidden", "submit", "button", "checkbox", "radio", "image"):
            hidden[name] = inp.get("value") or "on"

    if "password" not in found.values():
        raise RuntimeError("Chosen form has no password input.")

    pass_field = next(n for n, t in found.items() if t == "password")

    scored: list[tuple[int, str]] = []
    for name, typ in found.items():
        if typ in ("password", "hidden", "submit", "button", "checkbox", "radio"):
            continue
        low = name.lower()
        s = 50 if typ == "email" else 0
        for i, key in enumerate(USER_KEYS):
            if key in low:
                s += 30 - i
        if typ in ("text", "email", ""):
            s += 5
        scored.append((s, name))
    if not scored:
        raise RuntimeError("No username field identified — set --user-field.")
    user_field = max(scored)[1]

    if any("csrf" in h.lower() or "token" in h.lower() for h in hidden):
        notes.append("CSRF token present — will re-harvest periodically")

    action = urljoin(url, form.get("action") or url)
    require_local_target(action)
    method = (form.get("method") or "POST").upper()
    return FormSpec(action, method, user_field, pass_field, hidden, notes)


# ===========================================================================
# response probe + classifier
# ===========================================================================
@dataclass
class Probe:
    status: int
    url: str
    hops: int
    length: int
    text: str
    norm: str
    has_pw: bool
    cookies: dict[str, str]
    throttle: bool
    headers: dict[str, str]
    location: str = ""

    @property
    def shingles(self) -> set[str]:
        return shingles(self.norm)


def build_probe(resp: requests.Response, jar_before: dict[str, str]) -> Probe:
    body = resp.text or ""
    low = body.lower()
    return Probe(
        status=resp.status_code,
        url=resp.url,
        hops=len(resp.history),
        length=len(body),
        text=body,
        norm=normalize(body),
        has_pw=bool(_RE_INPUT.search(body)),
        cookies={k: v for k, v in resp.cookies.items()},
        throttle=(any(h in low for h in THROTTLE_HINTS)
                  or resp.status_code == 429
                  or bool(_RE_LOCKOUT.search(body))),
        headers=dict(resp.headers),
        location=resp.headers.get("Location", ""),
    )


class Calibrator:
    """Establishes what a *failed* login looks like for this target."""

    def __init__(self) -> None:
        self.probes: list[Probe] = []
        self.stable: set[str] = set()
        self.base_url = ""
        self.base_len = 0
        self.len_sigma = 0.0
        self.base_cookies: set[str] = set()

    def add(self, p: Probe) -> None:
        self.probes.append(p)

    def finish(self) -> None:
        if not self.probes:
            raise RuntimeError("calibration produced no responses")
        sets = [p.shingles for p in self.probes]
        if len(sets) == 1:
            self.stable = set(sets[0])
        else:
            need = max(1, int(len(sets) * 0.75))
            self.stable = {s for s in sets[0] if sum(s in x for x in sets) >= need}
        self.base_url = Counter(p.url for p in self.probes).most_common(1)[0][0]
        lens = [p.length for p in self.probes]
        self.base_len = int(sum(lens) / len(lens))
        if len(lens) > 1:
            mean = self.base_len
            self.len_sigma = (sum((x - mean) ** 2 for x in lens) / len(lens)) ** 0.5
        self.base_cookies = set().union(*[set(p.cookies) for p in self.probes])


@dataclass
class Verdict:
    hit: bool
    score: int
    signals: list[str]
    probe: Probe


def classify(p: Probe, cal: Calibrator, cfg: Config,
             auth_cookies: set[str]) -> Verdict:
    low = p.text.lower()
    signals: list[str] = []
    score = 0

    if cfg.failure_text and cfg.failure_text.lower() in low:
        return Verdict(False, -100, ["failure-text"], p)
    if cfg.success_text and cfg.success_text.lower() in low:
        return Verdict(True, 100, ["success-text"], p)

    # fast path: redirects not followed, judge the Location header alone
    if not cfg.follow:
        loc = p.location
        if p.status in REDIRECTS:
            if cfg.success_url:
                ok = cfg.success_url in loc
                return Verdict(ok, 100 if ok else 0, ["location"], p)
            if "login" not in loc.lower():
                return Verdict(True, 90, ["location"], p)
            return Verdict(False, 0, ["location-login"], p)
        if p.status == 200:
            return Verdict(False, 0, ["no-redirect"], p)

    if cfg.success_url and cfg.success_url in p.url:
        score += 90
        signals.append("success-url")
    elif cal.base_url and p.url.rstrip("/") != cal.base_url.rstrip("/"):
        score += 40
        signals.append("url-changed")

    if cal.probes and cal.probes[0].has_pw and not p.has_pw:
        score += 35
        signals.append("pw-field-gone")

    new_auth = {c for c in p.cookies if any(h in c.lower() for h in AUTH_COOKIE_HINTS)}
    if new_auth - cal.base_cookies:
        score += 30
        signals.append("auth-cookie:" + ",".join(sorted(new_auth - cal.base_cookies))[:40])
    if auth_cookies and auth_cookies & set(p.cookies):
        score += 10
        signals.append("session-cookie-kept")

    sim = overlap(cal.stable, p.shingles)
    if sim < 0.75:
        score += int((0.75 - sim) * 80)
        signals.append(f"similarity-{sim:.2f}")

    if cal.len_sigma > 0:
        z = abs(p.length - cal.base_len) / cal.len_sigma
        if z > 2:
            score += min(20, int(z * 4))
            signals.append(f"len-z{z:.1f}")

    new_success = [h for h in SUCCESS_HINTS if h in low]
    base_success = [h for h in SUCCESS_HINTS
                    if cal.probes and h in cal.probes[0].text.lower()]
    if new_success and not base_success:
        score += 15
        signals.append("success-kw")
    base_fail = any(f in cal.probes[0].text.lower() for f in FAIL_HINTS) if cal.probes else False
    if any(f in low for f in FAIL_HINTS) and not base_fail:
        score -= 20
        signals.append("failure-kw")

    return Verdict(score >= cfg.threshold, score, signals, p)


# ===========================================================================
# credential sources
# ===========================================================================
def load_users(raw: str) -> list[str]:
    raw = raw.strip()
    if raw.startswith("file:"):
        return [l.strip() for l in
                Path(raw[5:]).read_text(encoding="utf-8", errors="replace").splitlines()
                if l.strip()]
    return [u.strip() for u in re.split(r"[,\n]", raw) if u.strip()]


def load_passwords(raw: str) -> list[str]:
    raw = raw.strip()
    if not raw or raw == "builtin":
        return list(BUILTIN_PASSWORDS)
    if raw.startswith("file:"):
        path = Path(raw[5:])
        if not path.exists():
            print(f"! {path} missing — falling back to builtin list", file=sys.stderr)
            return list(BUILTIN_PASSWORDS)
        return [l.rstrip("\n") for l in
                path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
    if raw.startswith("inline:"):
        return [p.strip() for p in re.split(r"[,\n]", raw[7:]) if p.strip()]
    return [p.strip() for p in re.split(r"[,\n]", raw) if p.strip()]


def find_rockyou(explicit: str) -> Path:
    if explicit:
        p = Path(explicit).expanduser()
        if not p.exists():
            sys.exit(f"rockyou not found at {p}")
        return p
    for cand in ROCKYOU_PATHS:
        p = Path(cand).expanduser()
        if p.exists():
            return p
    sys.exit(
        "rockyou.txt not found.\n"
        "  curl -L -o rockyou.txt \\\n"
        "    https://github.com/brannondorsey/naive-hashcat/releases/"
        "download/data/rockyou.txt\n"
        "  (or: sudo apt install seclists, then --rockyou "
        "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz)\n"
        "  or pass --rockyou /path/to/rockyou.txt")


@contextmanager
def _rockyou_handle(path: Path):
    if path.name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(path, "r:gz") as tf:
            member = next((m for m in tf.getmembers() if m.isfile()), None)
            if member is None:
                raise RuntimeError(f"no file inside {path}")
            with tf.extractfile(member) as fh:
                yield fh
    elif path.suffix == ".gz":
        with gzip.open(path, "rb") as fh:
            yield fh
    else:
        with open(path, "rb") as fh:
            yield fh


def iter_rockyou(path: Path, limit: int = 0, skip: int = 0) -> Iterator[str]:
    """rockyou is latin-1, not UTF-8, and ships gzipped or tarred."""
    seen = 0
    with _rockyou_handle(path) as fh:
        for raw in fh:
            if seen < skip:
                seen += 1
                continue
            if limit and seen >= skip + limit:
                return
            seen += 1
            line = raw.rstrip(b"\r\n").decode("latin-1", "replace").strip()
            if line:
                yield line


def make_password_stream(cfg: Config) -> Iterator[str]:
    """Handpicked head, then the useful top of rockyou, then the long tail."""
    base = load_passwords(cfg.passwords_raw)
    if not cfg.rockyou:
        yield from base
        return

    path = find_rockyou(cfg.rockyou_path)
    head, rest = base[:40], base[40:]
    seen: set[str] = set()

    def dedup(items):
        for x in items:
            if x not in seen:
                seen.add(x)
                yield x

    yield from dedup(head)
    yield from dedup(iter_rockyou(path, cfg.rockyou_top))
    yield from dedup(rest)
    yield from iter_rockyou(path, 0, skip=cfg.rockyou_top)


def queue_source(cfg: Config, users: list[str]) -> Iterator[tuple[str, str]]:
    if cfg.mode == "combo":
        for line in make_password_stream(cfg):
            if ":" in line:
                u, p = line.split(":", 1)
                yield (u, p)
        return
    if cfg.mode == "spray":
        for p in make_password_stream(cfg):
            for u in users:
                yield (u, p)
        return
    if cfg.mode == "pair":
        if not users:
            return
        for i, p in enumerate(make_password_stream(cfg)):
            yield (users[i % len(users)], p)
        return
    for u in users:
        for p in make_password_stream(cfg):
            yield (u, p)


# ===========================================================================
# runner
# ===========================================================================
@dataclass
class Record:
    user: str
    password: str
    status: int
    url: str
    length: int
    score: int
    hit: bool
    confirmed: bool
    signals: list[str]
    ts: float
    html_path: str = ""


class Runner:
    def __init__(self, cfg: Config, spec: FormSpec, cal: Calibrator,
                 users: list[str], events: queue.Queue):
        self.cfg = cfg
        self.spec = spec
        self.cal = cal
        self.users = users
        self.events = events

        self.host = urlparse(cfg.url).netloc.replace(":", "_") or "target"
        self.outdir = Path(cfg.out) / self.host
        self.outdir.mkdir(parents=True, exist_ok=True)
        self.attempt_file = self.outdir / "attempts.jsonl"
        self.hits_file = self.outdir / "hits.txt"

        self.source = queue_source(cfg, users)
        self.queue: deque[tuple[str, str]] = deque()
        self.exhausted = False
        self.seen: set[tuple[str, str]] = set()

        self.done = 0
        self.claimed = 0
        self.hits = 0
        self.confirmed = 0
        self.errors = 0
        self.throttles = 0
        self.started = time.time()
        self.finished = 0.0

        self.stopped = threading.Event()
        self.paused = threading.Event()
        self.lock = threading.Lock()
        self.slot = threading.Condition()
        self.active = 0
        self.limit = max(1, cfg.threads)

        self.local = threading.local()
        self.spec_lock = threading.Lock()
        self.attempts_since_refresh = 0
        self.auth_cookies: set[str] = set()

        self._load_resume()

    # ---- lazy queue ----------------------------------------------------
    def _fill(self) -> None:
        with self.lock:
            while len(self.queue) < LOOKAHEAD and not self.exhausted:
                try:
                    item = next(self.source)
                except StopIteration:
                    self.exhausted = True
                    break
                if item in self.seen:
                    continue
                self.queue.append(item)
            if not self.queue and self.exhausted:
                self.slot.notify_all()

    def _load_resume(self) -> None:
        if not self.cfg.resume or not self.attempt_file.exists():
            return
        for line in self.attempt_file.read_text(encoding="utf-8",
                                                errors="replace").splitlines():
            try:
                r = json.loads(line)
                self.seen.add((r["user"], r["password"]))
            except Exception:
                pass
        self.emit("log", f"resume: {len(self.seen)} attempts already logged")

    def emit(self, kind: str, payload) -> None:
        self.events.put((kind, payload))

    # ---- sessions ------------------------------------------------------
    def session(self) -> requests.Session:
        s = getattr(self.local, "sess", None)
        if s is None:
            s = make_session(self.cfg)
            self.local.sess = s
        return s

    def refresh_tokens(self) -> None:
        with self.spec_lock:
            try:
                fresh = discover_form(self.session(), self.cfg.url, self.cfg)
                if not self.cfg.user_field:
                    self.spec.user_field = fresh.user_field
                if not self.cfg.pass_field:
                    self.spec.pass_field = fresh.pass_field
                self.spec.hidden = fresh.hidden
                self.emit("log", "  ~ refreshed hidden fields")
            except Exception as exc:
                self.emit("log", f"  ! refresh failed: {exc}")

    # ---- one attempt ---------------------------------------------------
    def send(self, user: str, password: str, sess: requests.Session):
        data = dict(self.spec.hidden)
        data[self.spec.user_field] = user
        data[self.spec.pass_field] = password
        hdrs = {"Referer": self.cfg.url}
        if self.spec.method == "GET":
            return sess.get(self.spec.action, params=data, headers=hdrs,
                            timeout=self.cfg.timeout,
                            allow_redirects=False)
        if self.cfg.json_body:
            payload = {self.spec.user_field: user, self.spec.pass_field: password}
            return sess.post(self.spec.action, json=payload, headers=hdrs,
                             timeout=self.cfg.timeout,
                             allow_redirects=False)
        return sess.post(self.spec.action, data=data, headers=hdrs,
                         timeout=self.cfg.timeout,
                         allow_redirects=False)

    def attempt(self, user: str, password: str) -> None:
        sess = self.session()
        jar_before = {c.name: c.value for c in sess.cookies}

        if self.cfg.csrf_refresh and self.spec.hidden:
            with self.lock:
                self.attempts_since_refresh += 1
                need = self.attempts_since_refresh >= self.cfg.csrf_refresh
                if need:
                    self.attempts_since_refresh = 0
            if need:
                self.refresh_tokens()

        probe = None
        for n in range(self.cfg.retries + 1):
            try:
                probe = build_probe(self.send(user, password, sess), jar_before)
                break
            except requests.RequestException as exc:
                if n == self.cfg.retries:
                    with self.lock:
                        self.errors += 1
                    self.emit("log", f"  ! net: {password[:18]} — {type(exc).__name__}")
                    self._tick()
                    return
                time.sleep(1.4 ** n)

        if probe.status == 429:
            self._handle_throttle(probe)
            with self.lock:
                self.queue.append((user, password))   # requeue, not consumed
            return
        if probe.throttle:
            self._handle_throttle(probe)

        verdict = classify(probe, self.cal, self.cfg, self.auth_cookies)
        if verdict.hit and self.cfg.verify_hits and not self.cfg.success_text:
            verdict = self._verify(user, password, verdict)

        if verdict.hit:
            self._record_hit(user, password, verdict, probe)
        else:
            self._record_miss(user, password, verdict, probe)

        self._tick()

        wait = self.cfg.delay + random.uniform(0, self.cfg.jitter)
        if wait:
            time.sleep(wait)

    def _verify(self, user: str, password: str, first: Verdict) -> Verdict:
        try:
            resp = self.send(user, password, make_session(self.cfg))
            again = classify(build_probe(resp, {}), self.cal, self.cfg,
                             self.auth_cookies)
            if again.hit:
                again.signals.append("confirmed")
                return again
            first.signals.append("unconfirmed")
            return first
        except requests.RequestException:
            first.signals.append("verify-failed")
            return first

    def _record_hit(self, user: str, password: str, v: Verdict, p: Probe) -> None:
        with self.lock:
            self.hits += 1
            idx = self.hits
            if "confirmed" in v.signals:
                self.confirmed += 1
            with self.hits_file.open("a", encoding="utf-8") as fh:
                fh.write(f"{user}:{password}\n")
            path = self.outdir / f"hit_{idx:03d}.html"
            path.write_text(p.text, encoding="utf-8", errors="replace")
            rec = Record(user, password, p.status, p.url, p.length, v.score,
                         True, "confirmed" in v.signals, v.signals, time.time(),
                         str(path))
            with self.attempt_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec.__dict__) + "\n")
        self.emit("hit", rec)
        self.auth_cookies |= {c for c in p.cookies
                              if any(h in c.lower() for h in AUTH_COOKIE_HINTS)}
        if self.cfg.notify:
            self.emit("notify", f"HIT {user}:{password}")

    def _record_miss(self, user: str, password: str, v: Verdict, p: Probe) -> None:
        rec = Record(user, password, p.status, p.url, p.length, v.score,
                     False, False, v.signals, time.time())
        with self.lock, self.attempt_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec.__dict__) + "\n")
        self.emit("miss", rec)

    def _handle_throttle(self, p: Probe) -> None:
        with self.lock:
            self.throttles += 1
            ra = p.headers.get("Retry-After", "")
            base = float(ra) if ra.replace(".", "").isdigit() else 0.0
            delay = min(300.0, max(base, 5.0) * (2 ** min(4, self.throttles // 3)))
        self.emit("log", f"  ~ throttled ({p.status}) — backing off {delay:.0f}s")
        time.sleep(delay)

    def _tick(self) -> None:
        with self.lock:
            self.done += 1
            if self.cfg.max_attempts and self.done >= self.cfg.max_attempts:
                self.stopped.set()
            if self.cfg.stop_after and self.hits >= self.cfg.stop_after:
                self.stopped.set()
        self.emit("progress", None)

    # ---- workers -------------------------------------------------------
    def _worker(self) -> None:
        while not self.stopped.is_set():
            with self.slot:
                while not self.stopped.is_set() and (
                        self.active >= self.limit or not self.queue):
                    if self.exhausted and not self.queue:
                        return
                    self.slot.wait(0.5)
                if self.stopped.is_set():
                    return
                if not self.queue:
                    self._fill()
                    if not self.queue:
                        return
                user, password = self.queue.popleft()
                self.active += 1
            try:
                while self.paused.is_set() and not self.stopped.is_set():
                    time.sleep(0.15)
                if self.stopped.is_set():
                    return
                with self.lock:
                    if self.claimed >= self.cfg.max_attempts:
                        self.stopped.set()
                        return
                    self.claimed += 1
                self.attempt(user, password)
            except Exception as exc:
                self.emit("log", f"  ! worker: {type(exc).__name__}: {exc}")
            finally:
                with self.slot:
                    self.active -= 1
                    self.slot.notify_all()
                if len(self.queue) < LOOKAHEAD // 2:
                    self._fill()

    def start(self) -> None:
        self._fill()
        for i in range(MAX_WORKERS):
            threading.Thread(target=self._worker, daemon=True,
                             name=f"kw{i}").start()

    def set_limit(self, n: int) -> None:
        with self.slot:
            self.limit = max(1, min(MAX_WORKERS, n))
            self.slot.notify_all()

    def toggle_pause(self) -> bool:
        if self.paused.is_set():
            self.paused.clear()
            return False
        self.paused.set()
        return True

    def stop(self) -> None:
        self.stopped.set()
        self.finished = time.time()
        with self.slot:
            self.slot.notify_all()

    def report(self) -> Path:
        p = self.outdir / "report.md"
        dur = (self.finished or time.time()) - self.started
        lines = [
            f"# login audit — {self.cfg.url}",
            "",
            f"- mode: `{self.cfg.mode}`",
            f"- attempts: {self.done}",
            f"- hits: {self.hits} (confirmed: {self.confirmed})",
            f"- errors: {self.errors}   throttles: {self.throttles}",
            f"- elapsed: {dur / 60:.1f} min",
            f"- threshold: {self.cfg.threshold}",
            "",
            "## hits",
            "",
        ]
        if self.hits_file.exists():
            lines += [f"- `{l}`" for l in
                      self.hits_file.read_text(encoding="utf-8",
                                               errors="replace").splitlines()]
        else:
            lines.append("_none_")
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return p


# ===========================================================================
# terminal helpers
# ===========================================================================
def open_path(path: str) -> None:
    cmd = os.environ.get("BROWSER") or "xdg-open"
    subprocess.run(shlex.split(cmd) + [path], check=False)


def osc(payload: str) -> None:
    try:
        curses.putp(f"\x1b]{payload}\x07")
    except Exception:
        pass


def notify(title: str, body: str = "") -> None:
    osc(f"99;;{title}")
    if body:
        osc(f"99;body={body}")
    osc(f"9;{title} {body}")


def set_title(text: str) -> None:
    osc(f"2;{text}")


def progress(pct: int) -> None:
    osc(f"9;4;1;{max(0, min(100, pct))}")


# ===========================================================================
# TUI
# ===========================================================================
PAIRS: dict[str, int] = {}


def init_colors() -> None:
    if not curses.has_colors():
        return
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    rich = curses.COLORS >= 256
    spec = {
        "accent": 45 if rich else curses.COLOR_CYAN,
        "hit": 46 if rich else curses.COLOR_GREEN,
        "miss": 203 if rich else curses.COLOR_RED,
        "dim": 244 if rich else curses.COLOR_WHITE,
        "warn": 214 if rich else curses.COLOR_YELLOW,
        "bright": 231 if rich else curses.COLOR_WHITE,
        "title": 51 if rich else curses.COLOR_CYAN,
    }
    for i, (name, fg) in enumerate(spec.items(), start=1):
        try:
            curses.init_pair(i, fg, bg)
            PAIRS[name] = curses.color_pair(i)
        except curses.error:
            PAIRS[name] = 0
    PAIRS["bold"] = curses.A_BOLD
    PAIRS["rev"] = curses.A_REVERSE


def A(name: str) -> int:
    return PAIRS.get(name, 0)


def put(win, y: int, x: int, text: str, attr: int = 0,
        width: int | None = None) -> None:
    h, w = win.getmaxyx()
    if y < 0 or y >= h or x >= w:
        return
    if width is None:
        width = w - x
    width = min(width, w - x)
    if width <= 0:
        return
    try:
        win.addstr(y, x, text[:width], attr)
    except curses.error:
        pass


def hline(win, y: int, label: str = "", attr: int = 0) -> None:
    h, w = win.getmaxyx()
    if y < 0 or y >= h:
        return
    try:
        win.hline(y, 0, curses.ACS_HLINE, w)
    except curses.error:
        pass
    if label:
        put(win, y, 2, f" {label} ", attr | A("dim"))


class Field:
    def __init__(self, key: str, label: str, value: str, help_: str = ""):
        self.key = key
        self.label = label
        self.value = value
        self.help = help_
        self.cursor = len(value)


class FormModal:
    def __init__(self, stdscr, title: str, fields: list[Field], footer: str):
        self.stdscr = stdscr
        self.title = title
        self.fields = fields
        self.footer = footer
        self.sel = 0

    def draw(self) -> None:
        s = self.stdscr
        s.erase()
        h, w = s.getmaxyx()
        put(s, 0, 0, self.title, A("title") | A("bold"))
        hline(s, 1, attr=A("dim"))
        y = 3
        for i, f in enumerate(self.fields):
            sel = i == self.sel
            marker = ">" if sel else " "
            attr = A("accent") if sel else 0
            put(s, y, 1, f"{marker} {f.label}", attr)
            boxw = max(10, min(w - len(f.label) - 6, 70))
            put(s, y + 1, 4, f.value.ljust(boxw - 2)[:boxw - 2],
                A("rev") if sel else A("dim"), boxw)
            y += 3
        if self.fields[self.sel].help:
            put(s, h - 3, 2, self.fields[self.sel].help[:w - 4], A("warn"))
        put(s, h - 2, 0, self.footer, A("dim"))
        s.refresh()

    def run(self) -> list[Field] | None:
        curses.curs_set(1)
        while True:
            self.draw()
            ch = self.stdscr.get_wch()
            f = self.fields[self.sel]
            if ch == curses.KEY_UP:
                self.sel = (self.sel - 1) % len(self.fields)
            elif ch in (curses.KEY_DOWN, "\t"):
                self.sel = (self.sel + 1) % len(self.fields)
            elif ch in ("\n", "\r", curses.KEY_ENTER):
                curses.curs_set(0)
                return self.fields
            elif ch == "\x1b":
                curses.curs_set(0)
                return None
            elif ch in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                if f.cursor > 0:
                    f.value = f.value[:f.cursor - 1] + f.value[f.cursor:]
                    f.cursor -= 1
            elif ch == curses.KEY_DC:
                f.value = f.value[:f.cursor] + f.value[f.cursor + 1:]
            elif ch == curses.KEY_LEFT:
                f.cursor = max(0, f.cursor - 1)
            elif ch == curses.KEY_RIGHT:
                f.cursor = min(len(f.value), f.cursor + 1)
            elif isinstance(ch, str) and ch.isprintable():
                f.value = f.value[:f.cursor] + ch + f.value[f.cursor:]
                f.cursor += 1


class App:
    def __init__(self, stdscr, cfg: Config):
        self.s = stdscr
        self.cfg = cfg
        self.events: queue.Queue = queue.Queue()
        self.runner: Runner | None = None
        self.log: deque[str] = deque(maxlen=500)
        self.rows: deque[Record] = deque(maxlen=400)
        self.hits: list[Record] = []
        self.spec: FormSpec | None = None
        self.cal: Calibrator | None = None
        self.phase = "setup"
        self.status = "ready"
        self.paused = False
        self.stop_on_hit = bool(cfg.stop_after)

    # ---- drawing -------------------------------------------------------
    def draw(self) -> None:
        s = self.s
        s.erase()
        h, w = s.getmaxyx()
        if w < 60 or h < 18:
            put(s, 0, 0, "terminal too small — widen the kitty window")
            s.refresh()
            return

        r = self.runner
        put(s, 0, 0, " brute ", A("title") | A("bold"))
        put(s, 0, 9, self.cfg.url[:w - 22], A("bright"))
        put(s, 0, w - 12, self.phase.upper().rjust(10), A("accent") | A("bold"))
        hline(s, 1, attr=A("dim"))

        if r:
            barw = max(10, w - 52)
            known = getattr(r, "total", None)
            if known:
                pct = int(100 * r.done / known)
                fill = int(barw * pct / 100)
            else:
                pct = r.done % 100
                fill = int(barw * pct / 100)
            put(s, 2, 1, "[", A("dim"))
            put(s, 2, 2, "█" * fill, A("accent"))
            put(s, 2, 2 + fill, "░" * (barw - fill), A("dim"))
            put(s, 2, 2 + barw, "]", A("dim"))
            label = (f"{pct:3d}%  {r.done}/{known}" if known
                     else f"     {r.done} tried")
            put(s, 2, barw + 4, label, A("bold"))
            stats = (f"hit {r.hits} (ok {r.confirmed})  err {r.errors}  "
                     f"thr {r.throttles}  w {r.limit}  d {self.cfg.delay:.1f}s"
                     f"{'  FAST' if not self.cfg.follow else ''}"
                     f"{'  +rockyou' if self.cfg.rockyou else ''}")
            put(s, 3, 2, stats, A("dim"))
            if self.paused:
                put(s, 3, w - 14, " PAUSED ", A("warn") | A("rev"))
            progress(pct if known else 0)
            set_title(f"brute {self.cfg.url} — {r.done} tried, {r.hits} hit")

        body_top = 5
        split = max(38, int(w * 0.55))
        hline(s, body_top - 1, " attempts ", attr=A("dim"))

        y = body_top
        for rec in list(self.rows)[-(h - body_top - 9):]:
            if y >= h - 9:
                break
            col = A("hit") if rec.confirmed else (A("warn") if rec.hit else 0)
            sig = ",".join(rec.signals)[:24]
            put(s, y, 1, rec.user[:16].ljust(16), A("dim"), 16)
            put(s, y, 18, rec.password[:22].ljust(22), col, 22)
            put(s, y, 41, f"{rec.status} {rec.length:>7}b {rec.score:>4}", A("dim"), 20)
            if rec.hit:
                put(s, y, 62, " HIT " if rec.confirmed else " hit?", col | A("bold"))
            put(s, y, 68, sig, A("dim"), max(0, w - 69))
            y += 1

        lx = split
        try:
            s.vline(body_top, lx - 1, curses.ACS_VLINE, h - body_top - 9)
        except curses.error:
            pass
        hline(s, body_top - 1, " log ", attr=A("dim"))

        ly = body_top
        for line in list(self.log)[-(h - body_top - 9):]:
            put(s, ly, lx, line[:w - lx - 1], A("dim"), w - lx - 1)
            ly += 1

        hy = h - 9
        hline(s, hy - 1, f" hits ({len(self.hits)}) ", attr=A("hit"))
        for i, rec in enumerate(self.hits[-5:]):
            col = A("hit") if rec.confirmed else A("warn")
            put(s, hy + i, 1,
                f"{'✔' if rec.confirmed else '·'} {rec.user}:{rec.password}", col, w - 20)
            put(s, hy + i, w - 14, rec.signals[0][:12], A("dim"))

        put(s, h - 3, 1, self.status[:w - 2], A("warn"))
        keys = ("q quit  p pause  +/- workers  [/] delay  s stop-on-hit  "
                "v open hit  r recalibrate  e report")
        put(s, h - 1, 1, keys[:w - 2], A("dim"))
        s.refresh()

    # ---- event pump ----------------------------------------------------
    def pump(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "log":
                    self.log.append(str(payload))
                elif kind in ("hit", "miss"):
                    self.rows.append(payload)
                    if kind == "hit":
                        self.hits.append(payload)
                elif kind == "notify":
                    notify("brute", str(payload))
        except queue.Empty:
            pass

    # ---- phases --------------------------------------------------------
    def ask_url(self) -> bool:
        f = [Field("url", "Login URL", self.cfg.url,
                   "site first — the login form is detected from here")]
        out = FormModal(self.s, " brute — 1/2 target ", f,
                        " enter next   esc cancel ").run()
        if not out:
            return False
        url = out[0].value.strip()
        if not url:
            self.status = "URL required"
            return False
        if "://" not in url:
            url = "https://" + url
        self.cfg.url = url
        return True

    def ask_config(self) -> bool:
        pw_default = "file:pw.txt" if Path("pw.txt").exists() else self.cfg.passwords_raw
        ry_default = self.cfg.rockyou_path or ("on" if self.cfg.rockyou else "off")
        f = [
            Field("users", "Users (comma / file:)", self.cfg.users_raw, "one account or many"),
            Field("passwords", "Passwords (builtin / file: / inline:)", pw_default,
                  "run gen.py to build pw.txt"),
            Field("rockyou", "rockyou (off / on / path)", ry_default,
                  "14.3M common passwords; 'on' auto-detects the system copy"),
            Field("mode", "Mode (single/spray/pair/combo)", self.cfg.mode,
                  "spray = one password across all users, avoids lockouts"),
            Field("threads", "Workers", str(self.cfg.threads), "1–32, live-adjustable"),
            Field("delay", "Base delay (s)", str(self.cfg.delay), "between attempts per worker"),
            Field("jitter", "Jitter (s)", str(self.cfg.jitter), "random extra delay"),
            Field("threshold", "Hit threshold 0-100", str(self.cfg.threshold),
                  "lower = noisier, higher = stricter"),
            Field("fast", "Fast mode (on/off)", "off",
                  "no redirects, no calibration, no verify — lockout risk with many workers"),
        ]
        out = FormModal(self.s, " brute — 2/2 credentials ", f,
                        " enter run   tab/↓ next   esc cancel ").run()
        if not out:
            return False
        vals = {x.key: x.value.strip() for x in out}
        self.cfg.users_raw = vals["users"]
        self.cfg.passwords_raw = vals["passwords"] or "builtin"

        ry = vals["rockyou"].strip()
        if ry.lower() in ("off", "no", "0", "n", ""):
            self.cfg.rockyou = False
        elif ry.lower() in ("on", "yes", "1", "y", "auto"):
            self.cfg.rockyou = True
            self.cfg.rockyou_path = ""
        else:
            self.cfg.rockyou = True
            self.cfg.rockyou_path = ry

        self.cfg.mode = vals["mode"] if vals["mode"] in MODES else "single"
        try:
            self.cfg.threads = max(1, min(MAX_WORKERS, int(vals["threads"])))
            self.cfg.delay = max(0.0, float(vals["delay"]))
            self.cfg.jitter = max(0.0, float(vals["jitter"]))
            self.cfg.threshold = max(0, min(100, int(vals["threshold"])))
        except ValueError:
            self.status = "bad numeric field"
            return False
        if vals["fast"].lower() in ("on", "1", "yes", "y"):
            apply_fast(self.cfg)
        return True

    def confirm_spec(self) -> bool:
        assert self.spec
        f = [
            Field("user_field", "Username field", self.spec.user_field),
            Field("pass_field", "Password field", self.spec.pass_field),
            Field("action", "Action URL", self.spec.action),
        ]
        notes = " | ".join(self.spec.notes) or "no hidden fields"
        out = FormModal(self.s, f" discovered form ({self.spec.method}) — {notes} ",
                        f, " enter accept   esc abort ").run()
        if not out:
            return False
        v = {x.key: x.value.strip() for x in out}
        action = v["action"] or self.spec.action
        try:
            require_local_target(action)
        except ValueError as exc:
            self.status = str(exc)
            return False
        self.spec.user_field = v["user_field"] or self.spec.user_field
        self.spec.pass_field = v["pass_field"] or self.spec.pass_field
        self.spec.action = action
        return True

    def calibrate(self) -> None:
        assert self.cal
        self.phase = "calibrate"
        self.status = "calibrating — sending bad probes"
        sess = make_session(self.cfg)
        for i in range(4):
            pw = "Zz!" + "".join(random.choices(string.ascii_letters + string.digits, k=14))
            data = dict(self.spec.hidden)
            data[self.spec.user_field] = f"probe{i}_{int(time.time())}"
            data[self.spec.pass_field] = pw
            try:
                resp = sess.post(self.spec.action, data=data,
                                 headers={"Referer": self.cfg.url},
                                 timeout=self.cfg.timeout, allow_redirects=False)
            except requests.RequestException as exc:
                self.log.append(f"! probe {i}: {exc}")
                continue
            self.cal.add(build_probe(resp, {}))
            self.log.append(f"probe {i + 1}/4: {resp.status_code} {len(resp.text)}b")
            self.draw()
            time.sleep(self.cfg.delay * 0.5)
        self.cal.finish()
        self.log.append(
            f"stable shingles: {len(self.cal.stable)}  baseline len: "
            f"{self.cal.base_len} ±{self.cal.len_sigma:.0f}")

    # ---- actions -------------------------------------------------------
    def open_hit(self) -> None:
        if not self.hits or not self.hits[-1].html_path:
            self.status = "no hit to open"
            return
        path = self.hits[-1].html_path
        curses.def_prog_mode()
        curses.endwin()
        try:
            open_path(path)
        except Exception as exc:
            print(f"cannot open {path}: {exc}")
        curses.reset_prog_mode()
        self.s.refresh()

    def handle_key(self, ch) -> bool:
        r = self.runner
        if ch == "q":
            return False
        if ch == "p" and r:
            self.paused = r.toggle_pause()
            self.status = "paused" if self.paused else "running"
        elif ch == "+" and r:
            r.set_limit(r.limit + 1)
            self.cfg.threads = r.limit
        elif ch == "-" and r:
            r.set_limit(r.limit - 1)
            self.cfg.threads = r.limit
        elif ch == "]":
            self.cfg.delay = min(30.0, self.cfg.delay + 0.25)
        elif ch == "[":
            self.cfg.delay = max(0.0, self.cfg.delay - 0.25)
        elif ch == "s":
            self.stop_on_hit = not self.stop_on_hit
            if r:
                r.cfg.stop_after = 1 if self.stop_on_hit else 0
            self.status = f"stop-on-hit {'on' if self.stop_on_hit else 'off'}"
        elif ch == "v":
            self.open_hit()
        elif ch == "r" and r and not self.paused:
            self.cal = Calibrator()
            self.calibrate()
            r.cal = self.cal
            self.phase = "run"
            self.status = "recalibrated"
        elif ch == "e" and r:
            self.status = f"report → {r.report()}"
        return True

    # ---- main ----------------------------------------------------------
    def run(self) -> None:
        curses.curs_set(0)
        init_colors()
        try:
            curses.set_escdelay(25)
        except Exception:
            pass
        try:
            while True:
                if not self.ask_url():
                    return
                self.draw()
                self.status = "discovering form…"
                self.draw()
                try:
                    self.spec = discover_form(make_session(self.cfg), self.cfg.url,
                                              self.cfg)
                    break
                except Exception as exc:
                    self.status = f"{type(exc).__name__}: {exc}"
                    self.draw()
                    time.sleep(2.5)

            if self.cfg.user_field:
                self.spec.user_field = self.cfg.user_field
            if self.cfg.pass_field:
                self.spec.pass_field = self.cfg.pass_field
            if not self.confirm_spec():
                return
            if not self.ask_config():
                return

            users = load_users(self.cfg.users_raw)
            if not users and self.cfg.mode != "combo":
                self.status = "no users given"
                self.draw()
                time.sleep(1.5)
                return
            if self.cfg.rockyou:
                path = find_rockyou(self.cfg.rockyou_path)
                self.log.append(f"rockyou: {path} (top {self.cfg.rockyou_top} first)")

            self.cal = Calibrator()
            if self.cfg.no_calibrate:
                self.cal.base_url = self.cfg.url
                self.log.append("calibration skipped")
            else:
                self.calibrate()

            self.runner = Runner(self.cfg, self.spec, self.cal, users, self.events)
            self.phase = "run"
            self.status = "running — q to stop"
            self.runner.start()

            self.s.timeout(120)
            while True:
                self.pump()
                self.draw()
                r = self.runner
                if (not r.queue and r.active == 0
                        and (r.exhausted or r.stopped.is_set())):
                    break
                try:
                    ch = self.s.get_wch()
                except curses.error:
                    continue
                if ch == curses.KEY_RESIZE:
                    continue
                if not self.handle_key(ch):
                    break
        finally:
            if self.runner:
                self.runner.stop()
                time.sleep(0.2)
                self.pump()
                self.draw()
            curses.curs_set(1)
            progress(100)
            set_title("brute")


# ===========================================================================
# plain (non-tty) fallback
# ===========================================================================
def plain_run(cfg: Config) -> None:
    sess = make_session(cfg)
    spec = discover_form(sess, cfg.url, cfg)
    print(f"form: {spec.method} {spec.action} "
          f"user={spec.user_field} pass={spec.pass_field} hidden={len(spec.hidden)}")

    cal = Calibrator()
    for i in range(0 if cfg.no_calibrate else 4):
        pw = "Zz!" + "".join(random.choices(string.ascii_letters + string.digits, k=12))
        d = dict(spec.hidden)
        d[spec.user_field] = f"probe{i}"
        d[spec.pass_field] = pw
        cal.add(build_probe(sess.post(spec.action, data=d, timeout=cfg.timeout,
                                      allow_redirects=False), {}))
        time.sleep(cfg.delay)
    if cal.probes:
        cal.finish()
    else:
        cal.base_url = cfg.url

    users = load_users(cfg.users_raw) or ["admin"]
    hits = 0
    for candidate_count, (u, p) in enumerate(queue_source(cfg, users)):
        if candidate_count >= min(cfg.max_attempts, MAX_PASSWORD_ATTEMPTS):
            break
        try:
            r = sess.post(spec.action,
                          data={**spec.hidden, spec.user_field: u, spec.pass_field: p},
                          timeout=cfg.timeout, allow_redirects=False)
        except requests.RequestException as exc:
            print(f"! {p}: {exc}")
            continue
        v = classify(build_probe(r, {}), cal, cfg, set())
        print(f"{'HIT' if v.hit else '   '} {u}:{p} {r.status_code} "
              f"{len(r.text)}b score={v.score}")
        if v.hit:
            hits += 1
        time.sleep(cfg.delay + random.uniform(0, cfg.jitter))
    print(f"done — {hits} hit(s)")


# ===========================================================================
# cli
# ===========================================================================
def parse_args() -> tuple[Config, bool]:
    p = argparse.ArgumentParser(description="interactive login auditor (kitty TUI)")
    p.add_argument("url", nargs="?", default=DEFAULT_URL)
    p.add_argument("-u", "--user", action="append", default=[])
    p.add_argument("-U", "--users-file")
    p.add_argument("-w", "--wordlist")
    p.add_argument("--builtin", action="store_true")
    p.add_argument("--rockyou", nargs="?", const="", default=None,
                   metavar="PATH", help="use rockyou.txt (auto-detects if no path)")
    p.add_argument("--rockyou-top", type=int, default=5000, metavar="N",
                   help="how many rockyou head entries jump the queue (default 5000)")
    p.add_argument("--mode", choices=MODES, default="single")
    p.add_argument("-t", "--threads", type=int, default=2)
    p.add_argument("-d", "--delay", type=float, default=0.6)
    p.add_argument("--jitter", type=float, default=0.5)
    p.add_argument("--threshold", type=int, default=50)
    p.add_argument("--timeout", type=float, default=15)
    p.add_argument("--retries", type=int, default=2)
    p.add_argument("--user-field")
    p.add_argument("--pass-field")
    p.add_argument("--success-url")
    p.add_argument("--success-text")
    p.add_argument("--failure-text")
    p.add_argument("--max-attempts", type=int, default=MAX_PASSWORD_ATTEMPTS,
                   help="maximum password candidates (hard limit: 100)")
    p.add_argument("--stop-after", type=int, default=0)
    p.add_argument("--out", default="results")
    p.add_argument("--proxy")
    p.add_argument("--basic")
    p.add_argument("--cookie")
    p.add_argument("-H", "--header", action="append", default=[])
    p.add_argument("--csrf-refresh", type=int, default=25)
    p.add_argument("--no-verify", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--no-calibrate", action="store_true")
    p.add_argument("--insecure", action="store_true")
    p.add_argument("--no-notify", action="store_true")
    p.add_argument("--plain", action="store_true")
    p.add_argument("--fast", action="store_true", help="all speed knobs at once")
    p.add_argument("--no-follow", action="store_true", help="do not follow redirects")
    a = p.parse_args()
    if a.max_attempts < 1 or a.max_attempts > MAX_PASSWORD_ATTEMPTS:
        p.error(f"--max-attempts must be between 1 and {MAX_PASSWORD_ATTEMPTS}")

    cfg = Config(
        url=a.url,
        users_raw=",".join(a.user) or (f"file:{a.users_file}" if a.users_file else ""),
        passwords_raw=(f"file:{a.wordlist}" if a.wordlist else
                       ("builtin" if a.builtin or not a.wordlist else "")),
        mode=a.mode, threads=a.threads, delay=a.delay, jitter=a.jitter,
        threshold=a.threshold, timeout=a.timeout, retries=a.retries,
        user_field=a.user_field or "", pass_field=a.pass_field or "",
        success_url=a.success_url or "", success_text=a.success_text or "",
        failure_text=a.failure_text or "", max_attempts=a.max_attempts,
        stop_after=a.stop_after, out=a.out, proxy=a.proxy or "", basic=a.basic or "",
        cookie=a.cookie or "", headers=a.header, csrf_refresh=a.csrf_refresh,
        verify_hits=not a.no_verify, insecure=a.insecure, json_body=a.json,
        resume=a.resume, no_calibrate=a.no_calibrate, notify=not a.no_notify,
        follow=not a.no_follow,
        rockyou=a.rockyou is not None, rockyou_path=a.rockyou or "",
        rockyou_top=max(0, a.rockyou_top),
    )
    if a.fast:
        apply_fast(cfg)
        if not cfg.success_url:
            print("note: --fast without --success-url relies on the 'login' in the "
                  "Location heuristic", file=sys.stderr)
    return cfg, a.plain


def main() -> None:
    cfg, plain = parse_args()
    try:
        require_local_target(cfg.url)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
    if plain or not sys.stdout.isatty():
        plain_run(cfg)
        return
    try:
        curses.wrapper(lambda s: App(s, cfg).run())
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write("\x1b]9;4;0\x07\x1b]2;\x07")
        sys.stdout.flush()


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal.default_int_handler)
    main()

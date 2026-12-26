#!/usr/bin/env python3
"""
tools/test_plugin.py — the plugin's own unit checks, run by CI after
tools/verify.py. Loads plugin.py with importlib against a stub `jen`
package and fake Flask/flask_login modules so nothing here needs Jen, a
database, or a browser; every check exercises a PURE function of the
plugin with hand-built inputs.

Run: `python3 tools/test_plugin.py` (exit 1 on the first failing check).
"""

import functools
import importlib.util
import os
import pathlib
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _stub_modules():
    """Enough of flask / flask_login for plugin.py to import."""
    flask = types.ModuleType("flask")

    class Blueprint:
        def __init__(self, *a, **k):
            pass

        def route(self, *a, **k):
            def deco(fn):
                return fn

            return deco

        def add_url_rule(self, *a, **k):
            pass

    flask.Blueprint = Blueprint
    for name in ("flash", "jsonify", "make_response", "redirect", "render_template", "url_for"):
        setattr(flask, name, lambda *a, **k: None)
    flask.request = None
    sys.modules["flask"] = flask
    fl = types.ModuleType("flask_login")
    fl.current_user = types.SimpleNamespace(username="tester", all_subnets=True, role="admin")
    fl.login_required = lambda fn: fn
    sys.modules["flask_login"] = fl


class _FakeApp:
    def register_blueprint(self, bp):
        pass


# The role gate the real jen.plugin_api provides (`is_admin_or_above`, `require_write`), reading the
# stub current_user's role LIVE so a check can flip it. plugin.py imports both at the top, so they
# must exist before it is loaded. A refusal is recorded (message, endpoint) and the route is not run,
# which is what the real decorator does for a page request: flash, redirect, never touch the request.
GATE_REFUSALS = []


def _gate_is_admin_or_above():
    return getattr(sys.modules["flask_login"].current_user, "role", None) in ("superadmin", "admin")


def _gate_is_superadmin():
    return getattr(sys.modules["flask_login"].current_user, "role", None) == "superadmin"


def _gate_require_write(message="Viewers can look at this but not change it.", redirect_endpoint="dashboard.dashboard"):
    def deco(fn):
        @functools.wraps(fn)
        def wrapped(*a, **k):
            if _gate_is_admin_or_above():
                return fn(*a, **k)
            GATE_REFUSALS.append((message, redirect_endpoint))
            return "refused"

        return wrapped

    return deco


def _install_gate_api(plugin_api=None):
    """Put the gate functions on the stub jen.plugin_api (creating the stub package when none exists yet)."""
    if plugin_api is None:
        plugin_api = sys.modules.get("jen.plugin_api")
        if plugin_api is None:
            jen_pkg = types.ModuleType("jen")
            plugin_api = types.ModuleType("jen.plugin_api")
            jen_pkg.plugin_api = plugin_api
            sys.modules["jen"] = jen_pkg
            sys.modules["jen.plugin_api"] = plugin_api
    plugin_api.is_admin_or_above = _gate_is_admin_or_above
    plugin_api.is_superadmin = _gate_is_superadmin
    plugin_api.require_write = _gate_require_write


def _stub_jen_plugin_api(periodic_min_minutes=None):
    """A stub `jen`/`jen.plugin_api` sufficient for register(app) to run
    end to end. Returns the list every register_periodic() call is
    recorded into, as (plugin_id, name, fn, every_minutes) tuples.
    `periodic_min_minutes=None` omits PERIODIC_MIN_MINUTES entirely, so
    `from jen.plugin_api import PERIODIC_MIN_MINUTES` raises ImportError
    the same way it does against a real pre-5.60.1 Jen."""
    calls = []

    def register_periodic(plugin_id, name, fn, every_minutes):
        calls.append((plugin_id, name, fn, every_minutes))

    jen_pkg = types.ModuleType("jen")
    plugin_api = types.ModuleType("jen.plugin_api")
    plugin_api.register_periodic = register_periodic
    plugin_api.register_alert_type = lambda *a, **k: None
    plugin_api.register_row_action = lambda *a, **k: None
    plugin_api.register_search_provider = lambda *a, **k: None
    plugin_api.register_investigation_provider = lambda *a, **k: INVESTIGATION_CALLS.append((a, k))
    plugin_api.api_key_required = lambda write=False: lambda fn: fn
    plugin_api.reservations4 = list

    def normalize_mac(raw):
        import re as _re

        if not isinstance(raw, str) or not raw.strip():
            return None
        cleaned = _re.sub(r"[^0-9a-fA-F]", "", raw).lower()
        if len(cleaned) != 12:
            return None
        mac = ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))
        return mac if _re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac) else None

    def like_pattern(text):
        return "%" + str(text).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"

    def in_placeholders(values):
        n = len(list(values))
        return ",".join(["%s"] * n) if n else "NULL"

    def search_scope(accessible_ids, all_subnets, column):
        if all_subnets:
            return "1=1", []
        ids = sorted({int(i) for i in (accessible_ids or [])})
        if not ids:
            return None
        return f"{column} IN ({in_placeholders(ids)})", ids

    def json_object_body():
        import sys as _sys

        req = getattr(_sys.modules.get("flask"), "request", None)
        try:
            body = req.get_json(silent=True) if req is not None else None
        except Exception:
            body = None
        if isinstance(body, dict):
            return body, None
        return None, ({"error": "expected a JSON object"}, 400)

    def str_field(body, name, max_len=None):
        value = body.get(name) if isinstance(body, dict) else None
        if not isinstance(value, str):
            return ""
        value = value.strip()
        return value[:max_len] if max_len is not None else value

    def api_key_can_access_subnet(key, subnet_id, *, allow_unattributed=False):
        if not key:
            return False
        scope = key.get("subnet_access")
        if scope is None:
            return True
        if subnet_id is None:
            return allow_unattributed
        return subnet_id in scope

    plugin_api.normalize_mac = normalize_mac
    plugin_api.like_pattern = like_pattern
    plugin_api.in_placeholders = in_placeholders
    plugin_api.search_scope = search_scope
    plugin_api.json_object_body = json_object_body
    plugin_api.str_field = str_field
    plugin_api.api_key_can_access_subnet = api_key_can_access_subnet
    _install_gate_api(plugin_api)
    if periodic_min_minutes is not None:
        plugin_api.PERIODIC_MIN_MINUTES = periodic_min_minutes
    jen_pkg.plugin_api = plugin_api
    sys.modules["jen"] = jen_pkg
    sys.modules["jen.plugin_api"] = plugin_api
    return calls


def load_plugin():
    _stub_modules()
    _install_gate_api()
    spec = importlib.util.spec_from_file_location("watchdog_plugin", os.path.join(ROOT, "plugin.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


failures = []
INVESTIGATION_CALLS = []  # every register_investigation_provider() call


def check(cond, msg):
    if cond:
        print(f"ok    {msg}")
    else:
        failures.append(msg)
        print(f"FAIL  {msg}")


def main():
    p = load_plugin()

    # ── probe string parsing ─────────────────────────────────────────────────
    check(p.parse_probe("ping") == ("ping", None), "parse_probe: bare 'ping'")
    check(p.parse_probe("tcp:80") == ("tcp", [80]), "parse_probe: single port")
    check(p.parse_probe("tcp:80,443") == ("tcp", [80, 443]), "parse_probe: multiple ports")
    kind, err = p.parse_probe("tcp:0")
    check(kind is None and "Invalid port" in err, "parse_probe: port 0 refused")
    kind, err = p.parse_probe("tcp:99999")
    check(kind is None and "Invalid port" in err, "parse_probe: port over 65535 refused")
    kind, err = p.parse_probe("garbage")
    check(kind is None and "Unknown probe" in err, "parse_probe: garbage refused")
    kind, err = p.parse_probe("")
    check(kind is None, "parse_probe: empty string refused")

    # ── ping output parsing ──────────────────────────────────────────────────
    up_stdout = (
        "PING 10.0.0.1 (10.0.0.1) 56(84) bytes of data.\n"
        "64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.045 ms\n\n"
        "--- 10.0.0.1 ping statistics ---\n"
        "1 packets transmitted, 1 received, 0% packet loss, time 0ms\n"
        "rtt min/avg/max/mdev = 0.045/0.045/0.045/0.000 ms\n"
    )
    ok, rtt = p.parse_ping(0, up_stdout)
    check(ok is True and rtt == 0.045, f"parse_ping: a reply parses ok=True, rtt=0.045 (got ok={ok}, rtt={rtt})")
    down_stdout = (
        "PING 10.0.0.99 (10.0.0.99) 56(84) bytes of data.\n\n"
        "--- 10.0.0.99 ping statistics ---\n"
        "1 packets transmitted, 0 received, 100% packet loss, time 0ms\n"
    )
    ok, rtt = p.parse_ping(1, down_stdout)
    check(ok is False and rtt is None, f"parse_ping: no reply parses ok=False, rtt=None (got ok={ok}, rtt={rtt})")

    # ── state machine ────────────────────────────────────────────────────────
    state, fails, transitioned = p.next_state("unknown", 0, 3, True)
    check((state, fails, transitioned) == ("up", 0, True), "next_state: unknown -> up on first success")
    state, fails, transitioned = p.next_state("unknown", 0, 3, False)
    check((state, fails, transitioned) == ("unknown", 1, False), "next_state: unknown stays unknown on 1st of 3 fails")
    state, fails, transitioned = p.next_state("unknown", 1, 3, False)
    check((state, fails, transitioned) == ("unknown", 2, False), "next_state: unknown stays unknown on 2nd of 3 fails")
    state, fails, transitioned = p.next_state("unknown", 2, 3, False)
    check((state, fails, transitioned) == ("down", 3, True), "next_state: 3rd of 3 fails flips to down")
    state, fails, transitioned = p.next_state("up", 0, 3, False)
    check((state, fails, transitioned) == ("up", 1, False), "next_state: a lone blip does not flip up early")
    state, fails, transitioned = p.next_state("up", 2, 1, False)
    check((state, fails, transitioned) == ("down", 3, True), "next_state: fails_to_down=1 flips on the first fail")
    state, fails, transitioned = p.next_state("down", 7, 3, False)
    check((state, fails, transitioned) == ("down", 8, False), "next_state: staying down never re-alerts")
    state, fails, transitioned = p.next_state("down", 9, 3, True)
    check((state, fails, transitioned) == ("up", 0, True), "next_state: down -> up on the first success")

    # ── due-target selection ─────────────────────────────────────────────────
    from datetime import datetime, timedelta

    now = datetime(2026, 9, 23, 12, 0, 0)
    targets = [
        {"id": 1, "interval_min": 5, "enabled": True},
        {"id": 2, "interval_min": 5, "enabled": True},
        {"id": 3, "interval_min": 5, "enabled": True},
        {"id": 4, "interval_min": 5, "enabled": False},
    ]
    last_checked = {
        1: now - timedelta(minutes=10),  # overdue
        2: now - timedelta(minutes=1),  # recent, not due
        # 3: never checked -> due
        4: now - timedelta(minutes=10),  # overdue but disabled -> excluded
    }
    due = set(p.due_targets(targets, last_checked, now))
    check(due == {1, 3}, f"due_targets: overdue + never-checked are due, recent + disabled are not (got {due})")

    # ── uptime maths ──────────────────────────────────────────────────────────
    check(p.uptime_pct([]) is None, "uptime_pct: no checks is None, not 0 or 100")
    check(p.uptime_pct([{"ok": True}] * 9 + [{"ok": False}]) == 90, "uptime_pct: 9/10 ok rounds to 90%")
    check(p.uptime_pct([{"ok": True}]) == 100, "uptime_pct: a single ok check is 100%")
    check(p.uptime_pct([{"ok": False}]) == 0, "uptime_pct: a single failed check is 0%")

    # ── subnet derivation (the Q55 rule) ─────────────────────────────────────
    subnet_map = {1: {"cidr": "10.0.0.0/24"}, 2: {"cidr": "192.168.1.0/24"}}
    check(p.derive_subnet_id("10.0.0.5", subnet_map) == 1, "derive_subnet_id: matches the containing CIDR")
    check(p.derive_subnet_id("192.168.1.200", subnet_map) == 2, "derive_subnet_id: matches the second subnet")
    check(p.derive_subnet_id("172.16.0.1", subnet_map) is None, "derive_subnet_id: no match is None, not an error")
    check(p.derive_subnet_id("not-an-ip", subnet_map) is None, "derive_subnet_id: garbage IP is None, not an error")

    _stub_jen_plugin_api()

    # ── MAC normalisation ────────────────────────────────────────────────────
    check(p._normalize_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff", "_normalize_mac: uppercase colon form")
    check(p._normalize_mac("aabbccddeeff") == "aa:bb:cc:dd:ee:ff", "_normalize_mac: bare hex form")
    check(p._normalize_mac("not-a-mac") == "", "_normalize_mac: garbage is refused, not raised")
    check(p._normalize_mac("") == "", "_normalize_mac: empty input is refused")

    # ── write gate — viewers can look at Watchdog but not change it ─────────
    p.current_user.role = "viewer"
    check(p.is_admin_or_above() is False, "a viewer is not admin")
    # request is None in this harness; a route that reaches request.form/
    # request.args raises AttributeError, so returning "refused" without raising
    # proves the require_write decorator stopped it first, with the plugin's own sentence and index page.
    for fn, args in (
        (p.add_target, ()),
        (p.toggle_target, (1,)),
        (p.delete_target, (1,)),
        (p.watch_from_row, ()),
    ):
        del GATE_REFUSALS[:]
        try:
            got = fn(*args)
            gated = got == "refused"
        except Exception:
            gated = False
        check(gated, f"{fn.__name__} refuses a viewer before touching the request")
        check(
            GATE_REFUSALS == [("Viewers can look at Watchdog but not change it.", "watchdog.index")],
            f"{fn.__name__}: the viewer is told the plugin's own sentence and sent to the Watchdog page (got {GATE_REFUSALS})",
        )
    p.current_user.role = "admin"
    check(p.is_admin_or_above() is True, "admin role restored for the rest of the run")
    check(
        all(
            fn.__name__ == fn.__wrapped__.__name__
            for fn in (p.add_target, p.toggle_target, p.delete_target, p.watch_from_row)
        ),
        "the four write routes carry the plugin_api require_write decorator (functools.wraps)",
    )
    src = pathlib.Path(ROOT, "plugin.py").read_text(encoding="utf-8")
    check(
        "def _is_admin" not in src and "def _require_write" not in src,
        "plugin.py no longer carries its own copies of the admin check or the write gate",
    )

    # ── 1.0.2: the first result of a new target is not an alert ─────────────
    check(
        p.should_alert("unknown", "up", True) is False,
        "should_alert: a new target's first success is not 'answering again'",
    )
    check(p.should_alert("down", "up", True) is True, "should_alert: down -> up is a recovery worth an alert")
    check(p.should_alert("up", "down", True) is True, "should_alert: up -> down alerts")
    check(
        p.should_alert("unknown", "down", True) is True,
        "should_alert: a target that never answered and crossed its threshold alerts",
    )
    check(p.should_alert("up", "up", False) is False, "should_alert: no transition, no alert")

    # ── a fake database and fake request, to run the impure routes ───────────
    _stub_jen_plugin_api()

    class FakeDB:
        def __init__(self, selects=None):
            self.statements = []
            self.selects = list(selects or [])
            self.lastrowid = 5

        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            self.statements.append((sql.split()[0].upper(), sql, params))

        def fetchone(self):
            return self.selects.pop(0) if self.selects else None

        def fetchall(self):
            return self.selects.pop(0) if self.selects else []

        def commit(self):
            pass

        def close(self):
            pass

        def kinds(self):
            return [s[0] for s in self.statements]

    only_one = lambda sid: sid == 1  # noqa: E731 - a subnet-restricted caller: subnet 1, and None is not theirs
    everything = lambda sid: True  # noqa: E731 - an unrestricted caller
    flashed = []
    p.flash = lambda msg, cat="message": flashed.append(msg)
    p.redirect = lambda where: "redirect"
    p.url_for = lambda *a, **k: "/"
    p.jsonify = lambda payload: payload

    # ── 1.0.2: by-id routes judge the row's OWN subnet ──────────────────────
    for label, row_subnet in (("a target in subnet 2", 2), ("a target in no subnet", None)):
        fdb = FakeDB([{"id": 9, "subnet_id": row_subnet, "enabled": 1}])
        p._get_db = lambda fdb=fdb: fdb
        p._can = only_one
        check(
            p.toggle_target(9) == "redirect" and flashed[-1] == "Target not found.",
            f"toggle: {label} reads as not found to a caller scoped to subnet 1",
        )
        check(fdb.kinds() == ["SELECT"], f"toggle: {label} — nothing was written")
        fdb = FakeDB([{"id": 9, "subnet_id": row_subnet, "enabled": 1}])
        p._get_db = lambda fdb=fdb: fdb
        check(
            p.delete_target(9) == "redirect" and fdb.kinds() == ["SELECT"],
            f"delete: {label} is not deleted by a caller scoped to subnet 1",
        )
        fdb = FakeDB([{"id": 9, "subnet_id": row_subnet, "enabled": 1}])
        p._get_db = lambda fdb=fdb: fdb
        result = p.target_history(9)
        check(result == ({"error": "not found"}, 404), f"history: {label} is a 404 to a caller scoped to subnet 1")

    fdb = FakeDB([{"id": 9, "subnet_id": 1, "enabled": 1}])
    p._get_db = lambda fdb=fdb: fdb
    check(
        p.toggle_target(9) == "redirect" and "UPDATE" in fdb.kinds(),
        "toggle: a target in the caller's own subnet is theirs to pause",
    )
    fdb = FakeDB([{"id": 9, "subnet_id": None, "enabled": 1}])
    p._get_db = lambda fdb=fdb: fdb
    p._can = everything
    check(
        p.delete_target(9) == "redirect" and "DELETE" in fdb.kinds(),
        "delete: an unrestricted caller may remove a target that has no subnet",
    )

    # ── 1.0.2: "Watch this host" derives the subnet from the ADDRESS ─────────
    p._subnet_map = lambda: {1: {"cidr": "10.1.0.0/24"}, 2: {"cidr": "10.2.0.0/24"}}
    p._can = only_one
    for label, ip in (("an address in subnet 2", "10.2.0.9"), ("an address in no subnet", "172.16.0.9")):
        fdb = FakeDB()
        p._get_db = lambda fdb=fdb: fdb
        p.request = types.SimpleNamespace(args={"ip": ip, "mac": "", "hostname": "h", "subnet_id": "1"})
        p.watch_from_row()
        check(fdb.statements == [], f"watch_from_row: {label} is refused even though the query string claims subnet 1")
    fdb = FakeDB()
    p._get_db = lambda fdb=fdb: fdb
    p.request = types.SimpleNamespace(args={"ip": "10.1.0.9", "mac": "", "hostname": "h", "subnet_id": "2"})
    p.watch_from_row()
    inserts = [s for s in fdb.statements if s[0] == "INSERT"]
    check(
        len(inserts) == 1 and inserts[0][2][2] == 1,
        "watch_from_row: stores the subnet the address is in (1), not the one the URL claimed (2)",
    )
    p.request = None

    # ── 1.0.2: the JSON API — a scoped key never gets a target with no subnet ─
    jen_api = sys.modules["jen.plugin_api"]

    def key_can(key, subnet_id, *, allow_unattributed=False):
        scope = key.get("subnet_ids")
        if scope is None:
            return True
        return subnet_id is not None and subnet_id in scope

    jen_api.api_key_can_access_subnet = key_can
    sys.modules["flask"].g = types.SimpleNamespace(api_key={"name": "k", "subnet_ids": [1]})
    rows = [
        {
            "id": 1,
            "ip": "10.1.0.5",
            "mac": "",
            "label": "mine",
            "subnet_id": 1,
            "probe": "ping",
            "enabled": 1,
            "state": "up",
            "uptime_pct": 100,
        },
        {
            "id": 2,
            "ip": "10.2.0.5",
            "mac": "",
            "label": "theirs",
            "subnet_id": 2,
            "probe": "ping",
            "enabled": 1,
            "state": "up",
            "uptime_pct": 100,
        },
        {
            "id": 3,
            "ip": "172.16.0.5",
            "mac": "",
            "label": "nowhere",
            "subnet_id": None,
            "probe": "ping",
            "enabled": 1,
            "state": "up",
            "uptime_pct": 100,
        },
    ]
    p._target_rows = lambda: rows
    listed = [t["label"] for t in p._api_list_targets()["targets"]]
    check(
        listed == ["mine"],
        f"api list: a scoped key sees its own subnet's targets only — not a subnet-less one (got {listed})",
    )
    sys.modules["flask"].g = types.SimpleNamespace(api_key={"name": "all", "subnet_ids": None})
    listed = [t["label"] for t in p._api_list_targets()["targets"]]
    check(listed == ["mine", "theirs", "nowhere"], "api list: an unrestricted key sees every target")
    sys.modules["flask"].g = types.SimpleNamespace(api_key={"name": "k", "subnet_ids": [1]})
    for label, ip in (("subnet 2", "10.2.0.7"), ("no subnet", "172.16.0.7")):
        fdb = FakeDB()
        p._get_db = lambda fdb=fdb: fdb
        sys.modules["flask"].request = types.SimpleNamespace(
            get_json=lambda silent=True, ip=ip: {"ip": ip, "label": "x"}
        )
        result = p._api_add_target()
        check(result[1] == 403 and fdb.statements == [], f"api add: a scoped key cannot add a target in {label}")
    fdb = FakeDB()
    p._get_db = lambda fdb=fdb: fdb
    sys.modules["flask"].request = types.SimpleNamespace(get_json=lambda silent=True: {"ip": "10.1.0.7", "label": "x"})
    result = p._api_add_target()
    check(
        isinstance(result, dict) and result.get("ok") is True and "INSERT" in fdb.kinds(),
        "api add: a scoped key can add a target in its own subnet",
    )
    p.request = None

    # ── 1.0.2: the picker never offers a scoped admin another subnet's hosts ─
    kea_rows = [
        {"ip": "10.1.0.5", "hostname": "mine", "ident_hex": "AABBCCDDEE01", "ident_type": 0, "subnet_id": 1},
        {"ip": "10.2.0.5", "hostname": "theirs", "ident_hex": "AABBCCDDEE02", "ident_type": 0, "subnet_id": 2},
        {"ip": "10.9.0.5", "hostname": "global", "ident_hex": "AABBCCDDEE03", "ident_type": 0, "subnet_id": None},
    ]
    ipam_rows = [
        {"ip": "10.1.0.6", "mac": "", "label": "ipam-mine", "subnet_id": 1},
        {"ip": "10.2.0.6", "mac": "", "label": "ipam-theirs", "subnet_id": 2},
    ]
    for label, can, expected in (
        ("a scoped admin", only_one, {"mine", "ipam-mine"}),
        ("an unrestricted admin", everything, {"mine", "theirs", "global", "ipam-mine", "ipam-theirs"}),
    ):
        jdb = FakeDB([list(ipam_rows)])
        p._reservations4 = lambda: [dict(r) for r in kea_rows]
        p._get_db = lambda jdb=jdb: jdb
        p._can = can
        got = {c["label"] for c in p._candidate_hosts()}
        check(got == expected, f"_candidate_hosts: {label} is offered {sorted(expected)} (got {sorted(got)})")

    # ── Q271: the plugin reads Kea through Jen, never through Kea's database ─
    _src = pathlib.Path(ROOT, "plugin.py").read_text(encoding="utf-8")
    check(
        not any(w in _src for w in ("lease4", "FROM hosts", "get_kea_db", "ACTIVE_LEASE4")),
        "source: the plugin names none of lease4, FROM hosts, get_kea_db, ACTIVE_LEASE4",
    )

    def _boom():
        raise RuntimeError("Kea's database is away")

    p._reservations4 = _boom
    p._get_db = lambda: FakeDB([[]])
    p._can = everything
    try:
        got = p._candidate_hosts()
        check(
            got == [],
            f"_candidate_hosts: a reservation read that raises gives the empty answer, never a crash (got {got})",
        )
    except Exception as e:
        check(False, f"_candidate_hosts: a reservation read that raises must not crash (got {e!r})")

    p._reservations4 = lambda: [
        {"ip": "", "hostname": "noaddr", "ident_hex": "AABBCCDDEE04", "ident_type": 0, "subnet_id": 1},
        {"ip": "10.1.0.8", "hostname": "kept", "ident_hex": "AABBCCDDEE05", "ident_type": 0, "subnet_id": 1},
    ]
    p._get_db = lambda: FakeDB([[]])
    got = [c["label"] for c in p._candidate_hosts()]
    check(
        got == ["kept"],
        f"_candidate_hosts: a reservation with no address is dropped, one with an address kept (got {got})",
    )

    # ── 1.0.2: recording results — UTC timestamps, no alert on a first success ─
    alerts = []
    p._alert_transition = lambda target, state: alerts.append((target["id"], state))
    by_id = {7: {"id": 7, "fails_to_down": 3}}
    fdb = FakeDB([None])  # no wd_state row yet: a brand-new target
    p._get_db = lambda: fdb
    p._record_results(by_id, {7: (True, 4, "")}, now)
    check(
        "checked_at" in fdb.statements[0][1]
        and "UTC_TIMESTAMP" not in fdb.statements[0][1]
        and fdb.statements[0][2][1] == now,
        "_record_results: checked_at is the start of the tick it was given, never the database clock at record time",
    )
    check(alerts == [], "_record_results: a new target's first success fires no 'answering again' alert")
    fdb = FakeDB([{"state": "down", "consecutive_fails": 4}])
    p._get_db = lambda: fdb
    p._record_results(by_id, {7: (True, 4, "")}, now)
    check(alerts == [(7, "up")], "_record_results: a down target that answers still alerts")
    alerts.clear()
    fdb = FakeDB([{"state": "up", "consecutive_fails": 2}])
    p._get_db = lambda: fdb
    p._record_results(by_id, {7: (False, None, "no reply")}, now)
    check(alerts == [(7, "down")], "_record_results: crossing the failure threshold still alerts")

    # ── 1.0.3: a database failure never reaches the page or the API ──────────
    def db_down(*a, **k):
        raise RuntimeError("Access denied for user 'jen'@'10.9.9.9' marker-q96")

    flashed.clear()
    p._can = everything
    p._get_db = db_down
    p.request = types.SimpleNamespace(
        form={"ip": "10.1.0.9", "label": "x", "probe": "ping", "interval_min": "5", "fails_to_down": "3"}, args={}
    )
    p.add_target()
    check(
        flashed and all("marker-q96" not in m and "10.9.9.9" not in m for m in flashed) and "Jen's log" in flashed[-1],
        f"add_target: a database failure shows a generic message and no exception text (got {flashed})",
    )
    sys.modules["flask"].g = types.SimpleNamespace(api_key={"name": "k", "subnet_ids": None})
    sys.modules["flask"].request = types.SimpleNamespace(get_json=lambda silent=True: {"ip": "10.1.0.7", "label": "x"})
    result = p._api_add_target()
    check(
        isinstance(result, tuple) and result[1] == 500 and "marker-q96" not in str(result[0]),
        f"_api_add_target: a database failure returns a generic 500, not the exception text (got {result})",
    )

    # ── 1.0.4: _load_target no longer 500s on a DB failure ───────────────────
    p._get_db = db_down
    row, why = p._load_target(1)
    check(
        row is None and "marker-q96" not in why and why,
        f"_load_target: a database failure is a generic refusal, not an uncaught exception (got {row}, {why!r})",
    )

    # ── 1.0.4: add_target and the API refuse a second target for one IP ──────
    p._can = everything
    p._subnet_map = lambda: {1: {"cidr": "10.1.0.0/24"}}
    flashed.clear()
    fdb = FakeDB(selects=[{"id": 1}])  # the duplicate-IP SELECT finds a row
    p._get_db = lambda: fdb
    p.request = types.SimpleNamespace(
        form={"ip": "10.1.0.9", "label": "x", "probe": "ping", "interval_min": "5", "fails_to_down": "3"}, args={}
    )
    p.add_target()
    check(
        fdb.kinds() == ["SELECT"] and any("already" in m for m in flashed),
        f"add_target: a duplicate IP is refused before any INSERT (got {fdb.kinds()}, {flashed})",
    )
    sys.modules["flask"].g = types.SimpleNamespace(api_key={"name": "k", "subnet_ids": None})
    sys.modules["flask"].request = types.SimpleNamespace(get_json=lambda silent=True: {"ip": "10.1.0.9", "label": "x"})
    fdb = FakeDB(selects=[{"id": 1}])
    p._get_db = lambda: fdb
    result = p._api_add_target()
    check(
        isinstance(result, tuple) and result[1] == 409 and fdb.kinds() == ["SELECT"],
        f"_api_add_target: a duplicate IP is a 409, not a silent second target (got {result}, {fdb.kinds()})",
    )
    sys.modules["flask"].request = types.SimpleNamespace(
        get_json=lambda silent=True: {"ip": "10.1.0.9", "label": "x", "mac": 5}
    )
    result = p._api_add_target()
    check(isinstance(result, tuple) and result[1] == 400, f"_api_add_target: a non-string mac is a 400 (got {result})")

    # ── 1.0.4: _target_rows reads every target's uptime in ONE query ─────────
    # a fresh module: the "results page" test earlier permanently replaced p._target_rows with a
    # canned lambda, and the real one is what this checks.
    fresh = load_plugin()
    fdb = FakeDB(
        selects=[
            [{"id": 1, "label": "a"}, {"id": 2, "label": "b"}],  # the targets query
            [{"target_id": 1, "ok": 1}, {"target_id": 1, "ok": 0}, {"target_id": 2, "ok": 1}],  # ALL checks, one query
        ]
    )
    fresh._get_db = lambda: fdb
    rows = fresh._target_rows()
    check(
        fdb.kinds() == ["SELECT", "SELECT"],
        f"_target_rows: one query for the targets and ONE for every target's checks, not one per target (got {fdb.kinds()})",
    )
    by_id = {r["id"]: r for r in rows}
    check(
        by_id[1]["uptime_pct"] == 50 and by_id[2]["uptime_pct"] == 100,
        f"_target_rows: each target's own checks feed its own uptime (got {by_id[1]['uptime_pct']}, {by_id[2]['uptime_pct']})",
    )

    # ── 1.0.4: an alert is sent only after the recording connection is closed ─
    order = []
    p._alert_transition = lambda target, new_state: order.append("alert")

    class _ClosingDB(FakeDB):
        def close(self):
            order.append("close")

    fdb = _ClosingDB(selects=[{"state": "up", "consecutive_fails": 0}])
    p._get_db = lambda: fdb
    p._record_results({1: {"id": 1, "ip": "10.1.0.1", "fails_to_down": 1}}, {1: (False, None, "timeout")}, now)
    check(
        order == ["close", "alert"],
        f"_record_results: the alert is sent after the connection closes, not inside the loop (got {order})",
    )

    # ── 1.1.2: an alert only for a transition that was STORED ─────────────────
    # The real _record_results against a transactional fake: statements are pending until commit() and are discarded by
    # rollback()/close() (the server's own rollback on a connection that never committed), so "state unchanged" is
    # asserted on what a later reader would actually find, not on whether the code reached a line.
    events = []
    sent = []

    class TxDB(FakeDB):
        def __init__(self, selects=None, break_on_insert=None):
            super().__init__(selects)
            self.pending = []
            self.committed = []
            self.insert_checks = 0
            self.break_on_insert = break_on_insert  # the Nth INSERT INTO wd_checks raises

        def execute(self, sql, params=()):
            if sql.lstrip().upper().startswith("INSERT INTO WD_CHECKS"):
                self.insert_checks += 1
                if self.break_on_insert == self.insert_checks:
                    raise RuntimeError("Lock wait timeout exceeded")
            super().execute(sql, params)
            words = sql.split()
            kind = words[0].upper()
            if kind in ("INSERT", "UPDATE", "DELETE"):  # a write: held until commit
                self.pending.append(f"{kind} {words[1] if kind == 'UPDATE' else words[2]}")

        def commit(self):
            events.append("commit")
            self.committed.extend(self.pending)
            self.pending = []

        def rollback(self):
            events.append("rollback")
            self.pending = []

        def close(self):
            events.append("close")
            self.pending = []  # whatever was never committed is gone

    p._alert_transition = lambda target, new_state: (sent.append((target["id"], new_state)), events.append("alert"))
    two = {7: {"id": 7, "ip": "10.1.0.7", "fails_to_down": 3}, 8: {"id": 8, "ip": "10.1.0.8", "fails_to_down": 3}}
    both = {7: (False, None, "no reply"), 8: (True, 3, "")}
    # target 7 is up with two failures behind it: this failed check crosses its threshold (a transition to alert);
    # target 8 is a brand-new target whose first check succeeds (stored, no alert)
    rows = [{"state": "up", "consecutive_fails": 2}, None]

    broken = TxDB(
        selects=list(rows), break_on_insert=2
    )  # target 8's wd_checks INSERT fails after 7's state was written
    p._get_db = lambda: broken
    p._record_results(two, both, now)
    check(
        sent == [],
        f"_record_results: an INSERT that fails sends no alert, even for the target recorded before it (got {sent})",
    )
    check(
        broken.committed == [] and broken.pending == [],
        f"_record_results: an INSERT that fails leaves nothing stored (committed {broken.committed})",
    )
    check(
        "commit" not in events and events[:2] == ["rollback", "close"],
        f"_record_results: a failed recording rolls back, closes and never commits (got {events})",
    )

    events.clear()
    working = TxDB(selects=list(rows))  # the next tick: the database answers, the same transition is found again
    p._get_db = lambda: working
    p._record_results(two, both, now)
    check(
        sent == [(7, "down")],
        f"_record_results: the next tick sends exactly one alert, for the transition (got {sent})",
    )
    check(
        events == ["commit", "close", "alert"],
        f"_record_results: the alert follows the commit and the close, in that order (got {events})",
    )
    check(
        "UPDATE wd_state" in working.committed and "INSERT wd_state" in working.committed,
        f"_record_results: both targets' state was committed (got {working.committed})",
    )

    # a commit that itself fails is the same refusal: nothing was stored, so nothing is announced
    class CommitFails(TxDB):
        def commit(self):
            events.append("commit")
            raise RuntimeError("server has gone away")

    events.clear()
    sent.clear()
    failing_commit = CommitFails(selects=list(rows))
    p._get_db = lambda: failing_commit
    p._record_results(two, both, now)
    check(sent == [], f"_record_results: a commit that fails sends no alert (got {sent})")

    # a second transition-free tick sends nothing: the alert is not repeated once it was stored and sent
    events.clear()
    sent.clear()
    settled = TxDB(selects=[{"state": "down", "consecutive_fails": 3}, {"state": "up", "consecutive_fails": 0}])
    p._get_db = lambda: settled
    p._record_results(two, {7: (False, None, "no reply"), 8: (True, 3, "")}, now)
    check(sent == [], f"_record_results: a target that stays down does not alert again (got {sent})")

    # ── 1.0.4: the search provider scopes in SQL, before its own LIMIT ────────
    fdb = FakeDB(selects=[[]])
    p._get_db = lambda: fdb
    p._watchdog_search("printer", {1}, False)
    kind, sql, params = fdb.statements[0]
    check(
        "t.subnet_id IN (%s)" in sql and params[0] == 1,
        f"search: the caller's own subnet scope is in the SQL, not applied afterward (got {sql!r}, {params})",
    )
    fdb = FakeDB()
    p._get_db = lambda: fdb
    p._watchdog_search("printer", set(), False)
    check(fdb.statements == [], "search: a caller who may see nothing runs no query at all")

    # ── 1.0.5: _tick() itself, end to end — the seam the real bug lived in ───
    # (the actual v1.0.0-1.0.4 bug: the SELECT that feeds due_targets() never
    # selected `enabled`, so every real row it fetched had no `enabled` key at
    # all and due_targets()'s own "if not t.get('enabled'): continue" skipped
    # every target unconditionally, forever — a hand-built dict carrying
    # `enabled` explicitly, the way due_targets() itself was already tested,
    # could never have caught it. This calls _tick() itself, never due_targets
    # or _record_results in isolation.)
    probed = []

    def _fake_probe(t):
        probed.append(t["id"])
        return (True, 4, "")

    p._probe_target = _fake_probe
    p._alert_transition = lambda target, new_state: (_ for _ in ()).throw(
        AssertionError("a brand-new target's first success must not alert")
    )

    target_row = {
        "id": 1,
        "ip": "10.1.0.5",
        "probe": "ping",
        "interval_min": 5,
        "fails_to_down": 3,
        "label": "tick-target",
        "subnet_id": 1,
        "mac": "",
        "enabled": 1,
    }
    fdb = FakeDB(selects=[[target_row], [], None])
    p._get_db = lambda: fdb
    p._tick()
    check(probed == [1], f"_tick: the enabled, due target actually reaches the probe pool (got {probed})")
    kinds_and_sql = [(k, sql) for k, sql, _params in fdb.statements]
    check(
        any(k == "INSERT" and "wd_checks" in sql for k, sql in kinds_and_sql),
        f"_tick: an enabled target gets a wd_checks row (got {fdb.kinds()})",
    )
    check(
        any(k == "INSERT" and "wd_state" in sql for k, sql in kinds_and_sql),
        f"_tick: a brand-new target also gets its first wd_state row (got {fdb.kinds()})",
    )

    # The real SQL's own WHERE enabled=1 means a disabled target is never even
    # fetched — this is what that looks like from _tick()'s side: an empty
    # targets result, same as an install with nothing enabled at all.
    probed.clear()
    fdb = FakeDB(selects=[[], []])
    p._get_db = lambda: fdb
    p._tick()
    check(probed == [], "_tick: no targets fetched means no probe ever runs")
    check(
        all(k == "SELECT" for k in fdb.kinds()),
        f"_tick: nothing is written when the enabled=1 query returns nothing (got {fdb.kinds()})",
    )

    # ── register(): the periodic tick is registered at Jen's real floor ─────
    # (the actual v1.0.1 bug: register_periodic(..., 1) is below Jen's
    # PERIODIC_MIN_MINUTES=5 and raises, so the plugin never loads at all —
    # this calls the real register(app) end to end, not just inspects source)
    INVESTIGATION_CALLS.clear()
    calls_with_export = _stub_jen_plugin_api(periodic_min_minutes=7)
    p.register(_FakeApp())
    check(
        len(INVESTIGATION_CALLS) == 1
        and INVESTIGATION_CALLS[0][0] == ("watchdog",)
        and INVESTIGATION_CALLS[0][1]["fn"] is p._investigate,
        "register(): exactly one investigation provider, the plugin's own",
    )

    # ── 1.1.0: the investigation provider ────────────────────────────────────
    ns = types.SimpleNamespace
    check(
        p.subject_addresses(
            ns(
                ip="10.0.0.5",
                leases4=[{"ip": "10.0.0.5"}, {"ip": "10.0.0.6"}, {"ip": "nope"}],
                reservations=[{"ip": "10.0.0.7"}],
            )
        )
        == ["10.0.0.5", "10.0.0.6", "10.0.0.7"],
        "subject_addresses: the typed address, the leases and the reservations, validated and de-duplicated",
    )
    check(
        p.subject_addresses(ns(ip="", leases4=None, reservations=None)) == [],
        "subject_addresses: nothing known is an empty list",
    )
    check(p.investigation_card([]) is None, "investigation_card: a client with no target adds no card")
    import datetime as _dt

    when = _dt.datetime(2026, 10, 1, 8, 30)
    up = {
        "ip": "10.0.0.5", "label": "printer", "state": "up", "since": when, "last_ok_at": when, "last_fail_at": None,
        "consecutive_fails": 0, "last_error": None, "probe": "ping", "enabled": 1,
    }  # fmt: skip
    card = p.investigation_card([up])
    check(
        card["status"] == "ok" and card["summary"] == "printer is answering (up since 2026-10-01 08:30 UTC)",
        f"investigation_card: an up target is an ok card (got {card['summary']!r})",
    )
    down = dict(up, state="down", consecutive_fails=3, last_fail_at=when, last_error="no answer")
    card = p.investigation_card([up, down])
    check(
        card["status"] == "warn"
        and card["summary"].startswith("printer is down since 2026-10-01 08:30 UTC (3 failed checks in a row)"),
        f"investigation_card: a down target makes it a warn card and is listed first (got {card['summary']!r})",
    )
    check(
        {"label": "Last error", "value": "no answer"} in card["rows"],
        "investigation_card: a down target shows its last error",
    )
    paused = p.investigation_card([dict(down, enabled=0)])
    check(
        paused["status"] == "ok" and "paused" in paused["summary"],
        "investigation_card: a paused target is not a warning, however its state reads",
    )
    check(
        "no result yet" in p.investigation_card([dict(up, state=None, since=None)])["summary"],
        "investigation_card: a target with no result yet says so",
    )
    check(
        len(
            [
                r
                for r in p.investigation_card([dict(up, ip=f"10.0.0.{i}", label=f"t{i}") for i in range(20)])["rows"]
                if r["label"] == "Probe"
            ]
        )
        == p._INVESTIGATION_MAX_TARGETS,
        "investigation_card: capped at five targets",
    )

    # the impure provider, end to end through the plugin's own query
    subject = ns(mac="AA:BB:CC:DD:EE:01", ip="10.0.0.5", leases4=[{"ip": "10.0.0.5"}], reservations=[])
    fdb = FakeDB(selects=[[dict(up)]])
    p._get_db = lambda: fdb
    got = p._investigate(subject, {1}, False)
    kind, sql, params = fdb.statements[0]
    check(
        got is not None and got["href"] == "/network/watchdog" and "printer" in got["summary"],
        f"_investigate: the card for a seeded client, linking to the plugin's own page (got {got})",
    )
    check(
        "t.subnet_id IN (%s)" in sql
        and "t.mac=%s" in sql
        and "t.ip IN (%s)" in sql
        and params == (1, "aa:bb:cc:dd:ee:01", "10.0.0.5"),
        f"_investigate: the caller's scope, the MAC and the address are all in the one parameterised query (got {sql!r}, {params})",
    )
    fdb = FakeDB()
    p._get_db = lambda: fdb
    check(
        p._investigate(subject, set(), False) is None and fdb.statements == [],
        "_investigate: a caller who may see no subnet runs no query at all",
    )
    fdb = FakeDB(selects=[[]])
    p._get_db = lambda: fdb
    check(p._investigate(subject, None, True) is None, "_investigate: an unknown client gets None")
    check("1=1" in fdb.statements[0][1], "_investigate: an unrestricted caller's scope is 1=1")
    fdb = FakeDB()
    p._get_db = lambda: fdb
    check(
        p._investigate(ns(mac="", ip="", leases4=[], reservations=[]), None, True) is None and fdb.statements == [],
        "_investigate: a subject with no MAC and no address runs no query",
    )
    tick_calls = [c for c in calls_with_export if c[1] == "probe-tick"]
    check(
        len(tick_calls) == 1 and tick_calls[0][3] == 7,
        f"register(): uses the exported PERIODIC_MIN_MINUTES when Jen offers it (got {tick_calls})",
    )

    calls_without_export = _stub_jen_plugin_api(periodic_min_minutes=None)
    p.register(_FakeApp())
    tick_calls2 = [c for c in calls_without_export if c[1] == "probe-tick"]
    check(
        len(tick_calls2) == 1 and tick_calls2[0][3] == 5,
        f"register(): falls back to 5 when PERIODIC_MIN_MINUTES isn't exported yet (got {tick_calls2})",
    )
    check(
        all(c[3] >= 5 for c in calls_with_export + calls_without_export),
        "register_periodic is never called below 5 — Jen's own PERIODIC_MIN_MINUTES floor",
    )

    # ── 1.1.1: an alert about a target in no Kea subnet is `scoped=True`, and only that one ──
    _stub_jen_plugin_api()
    sent_alerts = []
    sys.modules["jen.plugin_api"].send_alert = lambda alert_type, **kw: sent_alerts.append((alert_type, kw))
    sys.modules["jen.plugin_api"].emit = lambda *a, **k: None
    q = load_plugin()  # an untouched copy: p._alert_transition was replaced by a recorder above
    q._subnet_map = lambda: {1: {"name": "A", "cidr": "10.1.0.0/24"}}
    for label, subnet_id, expect_scoped in (
        ("a target in a Kea subnet", 1, False),
        ("a target in no Kea subnet", None, True),
    ):
        for state, kind in (("down", "watchdog_down"), ("up", "watchdog_up")):
            sent_alerts.clear()
            q._alert_transition({"id": 3, "ip": "10.1.0.5", "label": "nas", "subnet_id": subnet_id}, state)
            ok = (
                len(sent_alerts) == 1
                and sent_alerts[0][0] == kind
                and sent_alerts[0][1]["subnet_id"] == subnet_id
                and bool(sent_alerts[0][1].get("scoped", False)) is expect_scoped
                and ("scoped" in sent_alerts[0][1]) is expect_scoped
            )
            check(ok, f"_alert_transition ({state}): {label} is sent with scoped={expect_scoped} (got {sent_alerts})")

    # ── 1.1.1: ONE refusal for an address the caller may not add - in a Kea subnet they cannot see, or in no Kea subnet at all ──
    check(
        p.ADDRESS_REFUSAL == "That address is not in a subnet you can access.",
        "ADDRESS_REFUSAL: the one sentence, which does not say whether the address is in a Kea subnet",
    )
    p._can = only_one
    p._subnet_map = lambda: {1: {"cidr": "10.1.0.0/24"}, 2: {"cidr": "10.2.0.0/24"}}
    refusals = {}
    for label, ip in (("an address in subnet 2", "10.2.0.9"), ("an address in no Kea subnet", "172.16.0.9")):
        fdb = FakeDB()
        p._get_db = lambda fdb=fdb: fdb
        flashed.clear()
        p.request = types.SimpleNamespace(
            form={"ip": ip, "label": "x", "probe": "ping", "interval_min": "5", "fails_to_down": "3"}, args={}
        )
        p.add_target()
        refusals[label] = list(flashed)
        check(
            flashed == [p.ADDRESS_REFUSAL] and fdb.statements == [],
            f"add_target: {label} - refused with the one sentence, nothing written (got {flashed})",
        )
    check(
        len({tuple(v) for v in refusals.values()}) == 1,
        f"add_target: the two refusals are the very same text, so neither tells whether the address is in a Kea subnet (got {refusals})",
    )
    for label, ip in (("an address in subnet 2", "10.2.0.9"), ("an address in no Kea subnet", "172.16.0.9")):
        fdb = FakeDB()
        p._get_db = lambda fdb=fdb: fdb
        flashed.clear()
        p.request = types.SimpleNamespace(args={"ip": ip, "mac": "", "hostname": "h"})
        p.watch_from_row()
        check(
            flashed == [p.ADDRESS_REFUSAL] and fdb.statements == [],
            f"watch_from_row: {label} - the same sentence, nothing written (got {flashed})",
        )
    fdb = FakeDB([None])
    p._get_db = lambda fdb=fdb: fdb
    flashed.clear()
    p.request = types.SimpleNamespace(
        form={"ip": "10.1.0.9", "label": "x", "probe": "ping", "interval_min": "5", "fails_to_down": "3"}, args={}
    )
    p.add_target()
    check(
        "INSERT" in fdb.kinds() and p.ADDRESS_REFUSAL not in flashed,
        f"add_target: the control - an address in the caller's own subnet is still added (got {fdb.kinds()}, {flashed})",
    )
    p.request = None

    # ── 1.1.3: a probe that cannot fit its VARCHAR(40) column is refused with one precise sentence ──────────────────
    long_probe = "tcp:" + ",".join(str(8000 + i) for i in range(8))  # 4 + 8*4 + 7 = 43 characters
    fits_probe = "tcp:" + ",".join(str(8000 + i) for i in range(7))  # 4 + 7*4 + 6 = 38 characters
    check(len(long_probe) == 43 and len(fits_probe) == 38, "the two probe fixtures are 43 and 38 characters")
    kind, err = p.parse_probe(long_probe)
    check(
        kind is None and err == "That probe is 43 characters long and a probe holds at most 40 - list fewer ports.",
        f"parse_probe: a 43-character probe is refused with the length sentence (got {kind!r}, {err!r})",
    )
    check(p.parse_probe(fits_probe)[0] == "tcp", "parse_probe: a 38-character probe is accepted")
    check(
        p.parse_probe("tcp:65536")[1] == "Invalid port(s): [65536]",
        "parse_probe: a port above 65535 keeps its own sentence",
    )
    check(p.parse_probe("tcp:0")[1] == "Invalid port(s): [0]", "parse_probe: port 0 keeps its own sentence")
    check(p.parse_probe("tcp:65535") == ("tcp", [65535]), "parse_probe: port 65535 is the last valid one")
    fdb = FakeDB()
    p._get_db = lambda fdb=fdb: fdb
    p._can = everything
    p._subnet_map = lambda: {1: {"cidr": "10.1.0.0/24"}}
    flashed.clear()
    p.request = types.SimpleNamespace(
        form={"ip": "10.1.0.9", "label": "x", "probe": long_probe, "interval_min": "5", "fails_to_down": "3"}, args={}
    )
    p.add_target()
    check(
        flashed == [err] and fdb.statements == [],
        f"add_target: a probe too long for its column is refused before any statement runs (got {flashed}, {fdb.kinds()})",
    )
    sys.modules["flask"].g = types.SimpleNamespace(api_key={"name": "k"})
    p.request = types.SimpleNamespace(get_json=lambda silent=True: {"ip": "10.1.0.9", "probe": long_probe})
    sys.modules["flask"].request = p.request
    got = p._api_add_target()
    check(
        got == ({"error": err}, 400) or (isinstance(got, tuple) and got[1:] == (400,)),
        f"_api_add_target: the same too-long probe is a 400 with the same sentence (got {got})",
    )
    check(fdb.statements == [], "_api_add_target: nothing was written for the too-long probe")
    sys.modules["flask"].request = None
    p.request = None

    # ── 1.1.3: the row action no longer sends a subnet_id the route never read ───────────────────────────────────────
    row_action_calls = []
    _stub_jen_plugin_api()
    sys.modules["jen.plugin_api"].register_row_action = lambda *a, **k: row_action_calls.append(k)
    p.register(_FakeApp())
    check(
        len(row_action_calls) == 1
        and "subnet_id" not in row_action_calls[0]["href"]
        and "{ip}" in row_action_calls[0]["href"],
        f"register(): the Watch row action's link carries the address, not a subnet_id (got {row_action_calls})",
    )
    check(
        'request.args.get("subnet_id"' not in src,
        "plugin.py never reads a subnet_id from the query string (the subnet is derived from the address)",
    )

    # ── 1.1.3: every row that names a host carries the Investigate action (Jen's macro) ──────────────────────────────
    page = pathlib.Path(ROOT, "templates", "watchdog", "index.html").read_text(encoding="utf-8")
    check(
        "{% from '_investigate.html' import investigate_link %}" in page
        and 'investigate_link(r.mac or r.ip, "icon")' in page,
        "index.html: each target row carries Jen's Investigate macro, given the MAC or else the address",
    )

    # ── 1.1.4 (WD-1): a 5-minute target is checked on EVERY tick, however long the run before it took ────────────────
    q = load_plugin()
    base = datetime(2026, 11, 20, 12, 0, 0)
    five = [{"id": 1, "interval_min": 5, "enabled": True}, {"id": 2, "interval_min": 15, "enabled": True}]
    check(
        q.due_targets(five, {1: base - timedelta(seconds=299.9), 2: base - timedelta(minutes=14, seconds=59)}, base)
        == [1, 2],
        "due_targets: a check a fraction of a second younger than its interval is due (the tick's own jitter)",
    )
    check(
        q.due_targets(five, {1: base - timedelta(seconds=200), 2: base - timedelta(minutes=10)}, base) == [],
        "due_targets: a check well inside its interval is still not due",
    )

    class _Clock:
        """Stands in for `datetime` inside the plugin: `now()` is whatever the test set."""

        at = base

        @classmethod
        def now(cls, tz=None):
            return cls.at.replace(tzinfo=tz)

    class _Store:
        """A database that KEEPS what _record_results writes, so a second tick reads the first one's check."""

        def __init__(self, targets):
            self.targets = targets
            self.checks = []  # (target_id, checked_at, ok)
            self.state = {}  # target_id -> {"state", "consecutive_fails", "last_error"}
            self._answer = None

        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            if sql.startswith("SELECT id, ip, probe"):
                self._answer = [dict(t) for t in self.targets]
            elif "MAX(checked_at)" in sql:
                last = {}
                for tid, at, _ok in self.checks:
                    last[tid] = max(at, last.get(tid, at))
                self._answer = [{"target_id": tid, "last": at} for tid, at in last.items()]
            elif sql.startswith("INSERT INTO wd_checks"):
                self.checks.append((params[0], params[1], params[2]))
            elif sql.startswith("SELECT state"):
                row = self.state.get(params[0])
                self._answer = dict(row) if row else None
            elif sql.startswith("UPDATE wd_state SET last_error"):
                self.state[params[1]]["last_error"] = params[0]
            elif sql.startswith("UPDATE wd_state"):
                self.state[params[-1]].update(state=params[0], consecutive_fails=params[1], last_error=params[4])
            elif sql.startswith("INSERT INTO wd_state (target_id, state, consecutive_fails, since, last_error)"):
                self.state[params[0]] = {"state": "unknown", "consecutive_fails": 0, "last_error": params[1]}
            elif sql.startswith("INSERT INTO wd_state"):
                self.state[params[0]] = {"state": params[1], "consecutive_fails": params[2], "last_error": params[5]}
            elif sql.startswith("DELETE FROM wd_checks"):
                pass
            else:
                raise AssertionError(f"a statement the store does not know: {sql}")
            return 1

        def fetchall(self):
            return self._answer or []

        def fetchone(self):
            return self._answer

        def commit(self):
            pass

        def rollback(self):
            pass

        def close(self):
            pass

    def _slow_dead_host(t):
        _Clock.at += timedelta(seconds=1.2)  # `ping -W 1` on a host that does not answer
        return (False, None, "no reply")

    store = _Store(
        [
            {
                "id": 1,
                "ip": "10.1.0.5",
                "probe": "ping",
                "interval_min": 5,
                "fails_to_down": 3,
                "label": "nas",
                "subnet_id": 1,
                "mac": "",
                "enabled": 1,
            }
        ]
    )
    went_down = []
    q.datetime = _Clock
    q._get_db = lambda: store
    q._probe_target = _slow_dead_host
    q._alert_transition = lambda target, state: went_down.append((_Clock.at - base).total_seconds())
    for tick in range(4):
        _Clock.at = base + timedelta(seconds=300 * tick)
        q._tick()
    check(
        [(at - base).total_seconds() for _tid, at, _ok in store.checks] == [0.0, 300.0, 600.0, 900.0],
        f"_tick: a 5-minute target that does not answer is checked on every tick (got {[(at - base).total_seconds() for _t, at, _o in store.checks]})",
    )
    check(
        len(went_down) == 1 and went_down[0] < 700,
        f"_tick: three failures in a row are the third tick, ten minutes after the first, not twenty (alert at {went_down})",
    )

    # ── 1.1.4 (WD-2): a probe that could not be MADE is not a host that did not answer ────────────────────────────────
    w = load_plugin()
    ping_target = {"ip": "10.1.0.5", "probe": "ping"}

    def _no_ping(*a, **k):
        raise FileNotFoundError(2, "No such file or directory", "ping")

    w.subprocess = types.SimpleNamespace(run=_no_ping)
    got = w._probe_target(ping_target)
    check(
        got[0] is None and got[2].startswith(w.COULD_NOT_PROBE + ": ping could not be run"),
        f"_probe_target: no ping on this host is 'could not probe', not a failure (got {got})",
    )
    w.subprocess = types.SimpleNamespace(
        run=lambda *a, **k: types.SimpleNamespace(
            returncode=2, stdout="", stderr="ping: socket: Operation not permitted\n"
        )
    )
    got = w._probe_target(ping_target)
    check(
        got == (None, None, "could not probe: ping: socket: Operation not permitted"),
        f"_probe_target: ping's own error (exit 2) is 'could not probe' with ping's sentence (got {got})",
    )
    w.subprocess = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(returncode=1, stdout="", stderr=""))
    check(
        w._probe_target(ping_target) == (False, None, "no reply"), "_probe_target: no reply (exit 1) is still a failure"
    )
    w.subprocess = types.SimpleNamespace(
        run=lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="64 bytes from 10.1.0.5: time=0.5 ms", stderr="")
    )
    check(w._probe_target(ping_target) == (True, 0.5, ""), "_probe_target: a reply (exit 0) is still a success")

    import errno as _errno

    def _out_of_descriptors(*a, **k):
        raise OSError(_errno.EMFILE, "Too many open files")

    def _refused(*a, **k):
        raise ConnectionRefusedError(_errno.ECONNREFUSED, "Connection refused")

    tcp_target = {"ip": "10.1.0.5", "probe": "tcp:22"}
    w.socket = types.SimpleNamespace(create_connection=_out_of_descriptors)
    got = w._probe_target(tcp_target)
    check(
        got == (None, None, "could not probe: Too many open files"),
        f"_probe_target: this process out of descriptors is 'could not probe' (got {got})",
    )
    w.socket = types.SimpleNamespace(create_connection=_refused)
    got = w._probe_target(tcp_target)
    check(
        got[0] is False and "Connection refused" in got[2],
        f"_probe_target: a refused port is still a failure (got {got})",
    )

    store = _Store([])
    store.state[7] = {"state": "up", "consecutive_fails": 2, "last_error": ""}
    sent = []
    w._get_db = lambda: store
    w._alert_transition = lambda target, state: sent.append(state)
    for _ in range(5):
        w._record_results(
            {7: {"id": 7, "fails_to_down": 3}}, {7: (None, None, "could not probe: ping could not be run")}, base
        )
    check(
        store.checks == []
        and store.state[7]["state"] == "up"
        and store.state[7]["consecutive_fails"] == 2
        and sent == [],
        f"_record_results: five probes that could not be made store no check, move no state and send no alert (got {store.state[7]}, {sent})",
    )
    check(
        store.state[7]["last_error"] == "could not probe: ping could not be run",
        "_record_results: the sentence is kept in last_error for the page",
    )
    w._record_results({8: {"id": 8, "fails_to_down": 3}}, {8: (None, None, "could not probe: x")}, base)
    check(
        store.state[8] == {"state": "unknown", "consecutive_fails": 0, "last_error": "could not probe: x"},
        f"_record_results: a target never probed before gets an 'unknown' state row with the sentence (got {store.state.get(8)})",
    )
    w._record_results({7: {"id": 7, "fails_to_down": 3}}, {7: (False, None, "no reply")}, base)
    check(
        store.state[7]["state"] == "down" and sent == ["down"],
        f"_record_results: a real failure after them still counts from where the count stood (got {store.state[7]}, {sent})",
    )

    def _probe_bug(t):
        raise RuntimeError("probe code broke")

    store = _Store(
        [
            {
                "id": 1,
                "ip": "10.1.0.5",
                "probe": "ping",
                "interval_min": 5,
                "fails_to_down": 1,
                "label": "",
                "subnet_id": 1,
                "mac": "",
                "enabled": 1,
            }
        ]
    )
    w._get_db = lambda: store
    w._probe_target = _probe_bug
    sent.clear()
    w._tick()
    check(
        store.checks == [] and sent == [] and store.state[1]["last_error"].startswith("could not probe"),
        f"_tick: a probe that raises is 'could not probe', never a down alert (got {store.state.get(1)}, {sent})",
    )

    # ── 1.1.4 (WD-3): the label and the subnet name are escaped before they reach an alert ────────────────────────────
    a = load_plugin()
    api = sys.modules["jen.plugin_api"]
    alert_calls = []
    api.send_alert = lambda alert_type, **kw: alert_calls.append(kw)
    api.emit = lambda *args, **kw: None
    a._subnet_map = lambda: {1: {"name": "Lab <A&B>", "cidr": "10.1.0.0/24"}}
    hostile = {"id": 1, "ip": "10.1.0.5", "label": "AT&T <gateway>", "subnet_id": 1, "mac": ""}
    had_safe_text = hasattr(api, "safe_text")
    if had_safe_text:
        del api.safe_text
    a._alert_transition(hostile, "down")
    check(
        alert_calls[-1]["label"] == "AT&amp;T &lt;gateway&gt;" and alert_calls[-1]["subnet"] == "Lab &lt;A&amp;B&gt;",
        f"_alert_transition: on a Jen without safe_text the label and subnet name are escaped (got {alert_calls[-1]})",
    )
    api.safe_text = lambda value: "SAFE(" + str(value) + ")"
    a._alert_transition(hostile, "down")
    check(
        alert_calls[-1]["label"] == "SAFE(AT&T <gateway>)",
        f"_alert_transition: on a Jen that exports safe_text, Jen's own function is the one used (got {alert_calls[-1]})",
    )
    del api.safe_text, api.send_alert, api.emit

    # ── 1.1.4 (WD-4): the template is the one Jen bundles - no browser alert(), and the could-not-probe line ──────────
    page = pathlib.Path(ROOT, "templates", "watchdog", "index.html").read_text(encoding="utf-8")
    check(
        "alert(" not in page and 'id="wd-port-note"' in page,
        "index.html: an empty port list is a field note, not a browser alert()",
    )
    check(
        f"r.last_error.startswith('{a.COULD_NOT_PROBE}')" in page and 'data-wd-note="could-not-probe"' in page,
        "index.html: a target whose probe could not be made says so under its state, keyed on the plugin's own prefix",
    )

    # ── 1.1.5 (V52, addition 11): a page with no target shows the first steps, not an empty table and idle filters ────
    import re as _re

    first = page.find("{% if not rows %}\n{# v1.1.5")
    other = page.find('{% else %}\n<div class="card">\n    <div class="flex gap-2 wrap" id="wd-filters">')
    block = page[first:other]
    steps = _re.findall(r"<li>(.*?)</li>", block, _re.S)
    step_count = len(steps)
    steps += [""] * 3  # a page with fewer steps fails the checks below one by one; it does not stop the run
    check(
        0 < first < other and '<div class="card first-run">' in block and "<h3>Getting started</h3>" in block,
        "index.html: with no target the page shows one first-run card headed Getting started",
    )
    check(
        step_count == 3
        and 'class="btn btn-sm btn-primary wd-add-open">{{ icon("plus") }} Add Target</button>' in steps[0]
        and "{% if is_admin %}" in steps[0],
        f"index.html: the card has three steps and the first carries the Add Target button, for an admin (got {step_count})",
    )
    check(
        "(5 minutes unless you pick a longer one)" in steps[1]
        and "(3 unless you change it)" in steps[1]
        and "{% if m == 5 %}selected{% endif %}" in page
        and "{% if f == 3 %}selected{% endif %}" in page
        and 5 in a._INTERVAL_CHOICES
        and 3 in a._FAILS_CHOICES
        and "_tick_every = 5" in src,
        "index.html: the second step's 5 minutes and 3 failed checks are the form's own defaults and the tick's floor",
    )
    check(
        '<a href="/settings/alerts">Settings - Alerts</a>' in steps[2]
        and all(
            f'"{label}"' in steps[2] and f'label="{label}"' in src
            for label in ("Watchdog: host down", "Watchdog: host back up")
        ),
        "index.html: the third step links Settings - Alerts and names the two alerts by the labels register() gives them",
    )
    check(
        page.find('id="wd-filters"') > other
        and page.find('<table id="wd-table"') > other
        and "No targets yet" not in page
        and page.count("{% if not rows %}") == 2
        and "{% if rows %}\ndocument.getElementById('wd-filters')" in page,
        "index.html: the filters, their script and the table are drawn only when there is a target (no empty-table row)",
    )
    check(
        "document.querySelectorAll('.wd-add-open')" in page
        and 'id="wd-add-btn" class="btn btn-primary wd-add-open"' in page
        and "getElementById('wd-add-btn')" not in page,
        "index.html: the header's Add Target button and the first step's open the same dialog",
    )
    labels = []
    for body in _re.findall(r"<button\b[^>]*>(.*?)</button>", page, _re.S):
        text = _re.sub(r"\{\{.*?\}\}|\{%.*?%\}|<[^>]+>", " ", body, flags=_re.S)
        labels.extend(w for w in text.split() if w[:1].isalpha())
    check(
        labels and all(w[:1].isupper() for w in labels),
        f"index.html: every button's words are Title Case (got {sorted(set(labels))})",
    )
    check(
        _re.search(r"\sstyle\s*=", page) is None
        and page.count("<script") == page.count('<script nonce="{{ csp_nonce }}">'),
        "index.html: the new markup carries no inline style and every script tag has its nonce",
    )

    # ══ 1.3.0: BV12 (the picker says why it is empty), BU19 (a probe of Jen's own that broke is not a host that is down),
    # ══ and IPv6 targets (an address, a stored column, the paired subnet, the probes, the picker) ═════════════════════
    import subprocess as _subprocess

    v = load_plugin()
    v6_api = sys.modules["jen.plugin_api"]
    v6_api.api_key_can_access_subnet = (
        key_can  # the one the 1.0.2 block defined: a key's `subnet_ids`, None means every subnet
    )
    SUBNETS4 = {1: {"name": "A", "cidr": "10.1.0.0/24"}, 2: {"name": "B", "cidr": "10.2.0.0/24"}}
    SUBNETS6 = {
        10: {"name": "A6", "cidr": "2001:db8:1::/64", "paired_subnet4_id": 1},
        11: {"name": "B6", "cidr": "2001:db8:2::/64", "paired_subnet4_id": 2},
        12: {"name": "Loose6", "cidr": "2001:db8:3::/64", "paired_subnet4_id": None},
        13: {"name": "Wide6", "cidr": "2001:db8:4::/48", "paired_subnet4_id": 1},
        14: {"name": "Narrow6", "cidr": "2001:db8:4:5::/64", "paired_subnet4_id": 2},
        15: {"name": "Text6", "cidr": "2001:db8:6::/64", "paired_subnet4_id": "2"},
    }

    # the address a target may have
    for raw, want in (
        ("10.0.0.5", "10.0.0.5"),
        ("  10.0.0.5 ", "10.0.0.5"),
        ("2001:DB8::0:5", "2001:db8::5"),
        ("2001:0db8:0000:0000:0000:0000:0000:0005", "2001:db8::5"),
        ("::1", "::1"),
        ("fd00::5", "fd00::5"),
        ("fec0::1", "fec0::1"),
    ):
        check(
            v.parse_target_address(raw) == (want, ""),
            f"parse_target_address: {raw!r} is accepted as {want!r} (got {v.parse_target_address(raw)})",
        )
    for raw, sentence in (
        ("fe80::1%eth0", v.ZONE_REFUSAL),
        ("2001:db8::1%eth0", v.ZONE_REFUSAL),
        ("2001:db8::1%", v.ZONE_REFUSAL),
        ("fe80::1", v.LINK_LOCAL_REFUSAL),
        ("febf::1", v.LINK_LOCAL_REFUSAL),
        ("::ffff:10.0.0.5", v.MAPPED_REFUSAL.format(v4="10.0.0.5")),
        ("::ffff:a00:5", v.MAPPED_REFUSAL.format(v4="10.0.0.5")),
        ("", v.INVALID_ADDRESS),
        ("garbage", v.INVALID_ADDRESS),
        ("10.0.0", v.INVALID_ADDRESS),
        ("10.0.0.5/24", v.INVALID_ADDRESS),
        ("2001:db8::/64", v.INVALID_ADDRESS),
        ("[2001:db8::1]", v.INVALID_ADDRESS),
        ("2001:db8::g", v.INVALID_ADDRESS),
        ("2001:db8:::1", v.INVALID_ADDRESS),
        ("abc%eth0", v.INVALID_ADDRESS),
        (None, v.INVALID_ADDRESS),
        (12345, v.INVALID_ADDRESS),
    ):
        check(
            v.parse_target_address(raw) == (None, sentence),
            f"parse_target_address: {raw!r} is refused with its own sentence (got {v.parse_target_address(raw)})",
        )
    check(
        v.INVALID_ADDRESS == "Invalid IP address.", "the sentence for anything that is not an address is the 1.2.0 one"
    )

    # the subnet an address is stored under: an IPv6 address is in the IPv4 subnet its IPv6 subnet is paired with
    for label, ip, want in (
        ("an IPv4 address", "10.2.0.9", 2),
        ("an IPv6 address in a paired subnet", "2001:db8:1::5", 1),
        ("an IPv6 address in another paired subnet", "2001:db8:2::5", 2),
        ("an IPv6 address in an unpaired subnet", "2001:db8:3::5", None),
        ("an IPv6 address in no subnet", "2001:db8:99::5", None),
        ("an IPv6 address in two subnets: the longer prefix decides", "2001:db8:4:5::7", 2),
        ("an IPv6 address in the wider one only", "2001:db8:4:9::7", 1),
        ("an IPv6 address whose pair is spelled as text", "2001:db8:6::7", 2),
    ):
        got = v.derive_subnet_id(ip, SUBNETS4, SUBNETS6)
        check(got == want, f"derive_subnet_id: {label} is stored under {want} (got {got})")
    check(
        v.derive_subnet_id("2001:db8:1::5", SUBNETS4) is None
        and v.derive_subnet_id("2001:db8:1::5", SUBNETS4, {}) is None,
        "derive_subnet_id: an IPv6 address with no IPv6 subnets given is in no subnet, as in 1.2.0",
    )
    check(
        v.derive_subnet_id("10.2.0.9", SUBNETS4, SUBNETS6) == v.derive_subnet_id("10.2.0.9", SUBNETS4) == 2,
        "derive_subnet_id: an IPv4 address does not depend on the IPv6 subnets",
    )
    check(
        v.derive_subnet_id("::ffff:10.2.0.9", SUBNETS4, SUBNETS6) is None,
        "derive_subnet_id: an IPv4-mapped address is not looked up as an IPv4 address",
    )
    bad6 = {
        1: {"cidr": "not-a-prefix", "paired_subnet4_id": 1},
        2: {"paired_subnet4_id": 1},
        3: {"cidr": "2001:db8::/32", "paired_subnet4_id": "x"},
    }
    check(
        v.derive_subnet_id("2001:db8::5", SUBNETS4, bad6) is None,
        "derive_subnet_id: an IPv6 subnet that cannot be read, or whose pair is not a number, is no subnet",
    )

    # BV12: the picker
    class StoreSaid(Exception):
        def __init__(self, sentence):
            super().__init__(sentence)
            self.sentence = sentence

    def reads(rows=None, error=None):
        asked = []

        def _read():
            asked.append(1)
            if error is not None:
                raise error
            return [dict(r) for r in rows]

        _read.asked = asked
        return _read

    host4 = {"ip": "10.1.0.5", "hostname": "four", "ident_hex": "AABBCCDDEE01", "ident_type": 0, "subnet_id": 1}
    host4b = {"ip": "10.2.0.5", "hostname": "four-b", "ident_hex": "AABBCCDDEE02", "ident_type": 0, "subnet_id": 2}
    res6 = [
        {
            "addresses": ("2001:db8:1::10", "2001:DB8:1::11"),
            "prefixes": ("2001:db8:ff00::/56",),
            "hostname": "six",
            "ident_hex": "AABBCCDDEE03",
            "ident_type": 0,
            "subnet_id": 10,
        },
        {
            "addresses": ("2001:db8:2::10",),
            "prefixes": (),
            "hostname": "six-b",
            "ident_hex": "00030001AABBCCDDEE04",
            "ident_type": 1,
            "subnet_id": 11,
        },
        {
            "addresses": ("2001:db8:3::10",),
            "prefixes": (),
            "hostname": "six-loose",
            "ident_hex": "",
            "ident_type": 1,
            "subnet_id": 12,
        },
        {
            "addresses": ("fe80::10", "2001:db8:1::12%eth0"),
            "prefixes": (),
            "hostname": "six-bad",
            "ident_hex": "",
            "ident_type": 1,
            "subnet_id": 10,
        },
        {
            "addresses": ("2001:db8:1::13",),
            "prefixes": (),
            "hostname": "six-global",
            "ident_hex": "",
            "ident_type": 1,
            "subnet_id": None,
        },
        {
            "addresses": (),
            "prefixes": ("2001:db8:ff01::/56",),
            "hostname": "prefix-only",
            "ident_hex": "",
            "ident_type": 1,
            "subnet_id": 10,
        },
        {
            "addresses": ("2001:db8:77::10",),
            "prefixes": (),
            "hostname": "six-unknown",
            "ident_hex": "",
            "ident_type": 1,
            "subnet_id": 77,
        },
    ]
    state = {"v6_on": False}
    r4 = reads([host4, host4b])
    r6 = reads(res6)
    v._reservations4, v._reservations6 = r4, r6
    v._ipv6_on = lambda: state["v6_on"]
    v._subnet6_map = lambda: SUBNETS6
    v._get_db = lambda: FakeDB([[]])
    v._can = lambda sid: sid == 1
    got, unread = v._candidates()
    check(
        [c["label"] for c in got] == ["four"] and unread == [],
        f"_candidates: with IPv6 off a scoped admin is offered the IPv4 reservations of the subnet, no sentence (got {got}, {unread})",
    )
    check(r6.asked == [], "_candidates: with IPv6 off no IPv6 reservation is asked for")
    v._get_db = lambda: FakeDB([[{"ip": "10.1.0.9", "mac": "", "label": "ipam", "subnet_id": 1}]])
    check(
        [c["label"] for c in v._candidates()[0]] == ["four", "ipam"],
        "_candidates: IPAM Lite's entries are still listed after Kea's",
    )

    # 1.3.2 - the picker's read of IPAM Lite's entries names its family; an IPAM Lite before 1.10.0 (error 1054) is read as it always was
    class OldIpamDB(FakeDB):
        """A statement that names `family` is refused with `exc`; every other one answers."""

        def __init__(self, exc, selects=None):
            super().__init__(selects)
            self.exc = exc

        def execute(self, sql, params=()):
            super().execute(sql, params)
            if "family" in sql:
                raise self.exc

    class _DbError(Exception):
        pass

    ipam_rows = [
        {"ip": "10.1.0.9", "mac": "", "label": "ipam", "subnet_id": 1},
        {"ip": "10.2.0.9", "mac": "", "label": "ipam-two", "subnet_id": 2},
    ]
    new_db = FakeDB([list(ipam_rows)])
    v._get_db = lambda: new_db
    got, unread = v._candidates()
    asked = [s[1] for s in new_db.statements]
    check(
        [c["label"] for c in got] == ["four", "ipam"]
        and unread == []
        and len(asked) == 1
        and "WHERE subnet_kind='kea' AND family=4 AND entry_status IN ('static','planned')" in asked[0],
        f"_candidates (1.3.2): with IPAM Lite 1.10.0 the one read asks for family=4, and a row is still judged by its subnet (got {got}, {asked})",
    )
    old_db = OldIpamDB(_DbError(1054, "Unknown column 'family' in 'where clause'"), [list(ipam_rows)])
    v._get_db = lambda: old_db
    got, unread = v._candidates()
    asked = [s[1] for s in old_db.statements]
    check(
        [c["label"] for c in got] == ["four", "ipam"]
        and unread == []
        and len(asked) == 2
        and "family=4" in asked[0]
        and "family" not in asked[1]
        and asked[1] == asked[0].replace("AND family=4 ", ""),
        f"_candidates (1.3.2): error 1054 is an IPAM Lite before 1.10.0: the read it always was, once, and its entries are listed (got {got}, {asked})",
    )
    for label, exc in (
        ("1146, IPAM Lite not installed", _DbError(1146, "no such table")),
        ("2006", _DbError(2006, "gone away")),
        ("no code", _DbError()),
    ):
        other_db = OldIpamDB(exc, [list(ipam_rows)])
        v._get_db = lambda other_db=other_db: other_db
        got, unread = v._candidates()
        check(
            [c["label"] for c in got] == ["four"] and len(other_db.statements) == 1,
            f"_candidates (1.3.2): an error that is not 1054 ({label}) is not retried without family, and Kea's hosts are still listed (got {got})",
        )

    state["v6_on"] = True
    v._get_db = lambda: FakeDB([[]])
    got, unread = v._candidates()
    labels = [(c["label"], c["ip"], c["subnet_id"], c["mac"]) for c in got]
    check(
        labels
        == [
            ("four", "10.1.0.5", 1, "aa:bb:cc:dd:ee:01"),
            ("six", "2001:db8:1::10", 1, "aa:bb:cc:dd:ee:03"),
            ("six", "2001:db8:1::11", 1, "aa:bb:cc:dd:ee:03"),
        ]
        and unread == [],
        f"_candidates: with IPv6 on a scoped admin is offered each IPv6 ADDRESS of a reservation in a subnet paired with theirs, under that IPv4 subnet, never a prefix, a link-local address or a zone (got {labels})",
    )
    v._can = lambda sid: True
    got, unread = v._candidates()
    labels = {c["label"]: c["subnet_id"] for c in got}
    check(
        labels
        == {
            "four": 1,
            "four-b": 2,
            "six": 1,
            "six-b": 2,
            "six-loose": None,
            "six-global": None,
            "six-unknown": None,
        },
        f"_candidates: an unrestricted admin is offered the reservations of every subnet, unpaired, global and unknown ones under no subnet (got {labels})",
    )
    check(
        [c["mac"] for c in got if c["label"] == "six-b"] == [""],
        "_candidates: a DUID is not a MAC",
    )
    v._can = lambda sid: sid == 1
    check(
        [c["label"] for c in v._candidates()[0] if c["ip"].count(":")] == ["six", "six"],
        "_candidates: a scoped admin is never offered an unpaired, a global or an unknown subnet's reservation",
    )

    v._reservations4 = reads(error=StoreSaid("Kea (kea-1) did not answer when Jen asked it for its leases: timed out"))
    v._reservations6 = reads(res6)
    got, unread = v._candidates()
    check(
        [c["label"] for c in got] == ["six", "six"]
        and len(unread) == 1
        and unread[0].startswith("Kea (kea-1) did not answer when Jen asked it for its leases: timed out.")
        and "leaves out Kea's reservations." in unread[0]
        and unread[0].endswith("An address can still be typed."),
        f"_candidates: Kea's reservations failing says so with the store's sentence and the IPv6 half is still listed (got {unread})",
    )
    v._reservations4 = reads([host4])
    v._reservations6 = reads(error=StoreSaid("kea-dhcp6 (kea-1) did not answer."))
    got, unread = v._candidates()
    check(
        [c["label"] for c in got] == ["four"]
        and len(unread) == 1
        and unread[0].startswith(
            "kea-dhcp6 (kea-1) did not answer. The list below leaves out Kea's IPv6 reservations."
        ),
        f"_candidates: the IPv6 reservations failing says so, apart, and the IPv4 half is still listed (got {unread})",
    )
    v._reservations4 = reads(error=RuntimeError("Access denied for user 'jen'@'10.9.9.9' marker-bv12"))
    v._reservations6 = reads(error=OSError("marker-bv12-six"))
    got, unread = v._candidates()
    check(
        got == [] and len(unread) == 2 and not any("marker-bv12" in n or "Access denied" in n for n in unread),
        f"_candidates: both failing gives two sentences and an error with none of its own never shows its text (got {unread})",
    )
    check(
        all("details are in Jen's log" in n for n in unread)
        and "Kea's reservations" in unread[0]
        and "Kea's IPv6 reservations" in unread[1],
        f"_candidates: the fixed sentences name what each leaves out (got {unread})",
    )
    v._reservations4 = reads(error=StoreSaid("IPv6 is off in Jen."))
    state["v6_on"] = False
    check(
        v._candidates()[1][0].startswith("IPv6 is off in Jen. The list below"),
        "_candidates: a sentence that already ends in a full stop gets no second one",
    )
    v._reservations4 = reads(error=StoreSaid(""))
    check(
        "details are in Jen's log" in v._candidates()[1][0],
        "_candidates: an empty sentence is replaced by the fixed one",
    )
    v._reservations4 = reads([])
    check(v._candidates() == ([], []), "_candidates: a store that answered with none says nothing")
    v2 = load_plugin()
    v6_api.ipv6_enabled = lambda: (_ for _ in ()).throw(RuntimeError("settings unreadable"))
    check(v2._ipv6_on() is False, "_ipv6_on: a question that cannot be answered is 'off'")
    v6_api.ipv6_enabled = lambda: True
    check(v2._ipv6_on() is True, "_ipv6_on: asks Jen")
    del v6_api.ipv6_enabled

    # the page carries the sentences and the switch; a viewer's page asks for nothing
    state["v6_on"] = True
    v._reservations4 = reads(error=StoreSaid("Kea did not answer."))
    v._reservations6 = reads(res6)
    v._target_rows = list
    v._subnet_map = lambda: SUBNETS4
    v.render_template = lambda name, **kw: kw
    sys.modules["flask_login"].current_user.role = "admin"
    page_ctx = v.index()
    check(
        len(page_ctx["candidates_unread"]) == 1 and page_ctx["ipv6_on"] is True,
        "index: an admin's page carries the sentences and says IPv6 is on",
    )
    asked_before = len(v._reservations4.asked)
    sys.modules["flask_login"].current_user.role = "viewer"
    page_ctx = v.index()
    check(
        page_ctx["candidates"] == []
        and page_ctx["candidates_unread"] == []
        and len(v._reservations4.asked) == asked_before,
        "index: a viewer's page asks Kea for nothing and carries no sentence",
    )
    sys.modules["flask_login"].current_user.role = "admin"
    state["v6_on"] = False
    check(v.index()["ipv6_on"] is False, "index: with IPv6 off the page says so")

    # BU19: a probe that broke inside Jen is not a host that did not answer
    ping4 = {"ip": "10.1.0.5", "probe": "ping"}
    ping6 = {"ip": "2001:db8:1::5", "probe": "ping"}
    seen_commands = []

    def _timeout(command, **k):
        seen_commands.append(command)
        raise _subprocess.TimeoutExpired(command, 3)

    def _ns(run):
        return types.SimpleNamespace(run=run, TimeoutExpired=_subprocess.TimeoutExpired)

    v.subprocess = _ns(_timeout)
    check(
        v._probe_target(ping4) == (False, None, "no reply"),
        f"_probe_target: a ping that did not come back in time is 'no reply' (got {v._probe_target(ping4)})",
    )

    def _broken(command, **k):
        raise ValueError("secret detail marker-bu19")

    v.subprocess = _ns(_broken)
    got = v._probe_target(ping4)
    check(
        got[0] is None
        and got[1] is None
        and got[2].startswith(v.COULD_NOT_PROBE)
        and "ValueError" in got[2]
        and "marker-bu19" not in got[2],
        f"_probe_target: any other exception of Jen's own in a ping is 'could not probe', its text is not on the row (got {got})",
    )

    def _ran(command, **k):
        seen_commands.append(command)
        return types.SimpleNamespace(returncode=0, stdout="64 bytes from x: time=0.5 ms", stderr="")

    del seen_commands[:]
    v.subprocess = _ns(_ran)
    v._probe_target(ping4)
    v._probe_target(ping6)
    check(
        seen_commands
        == [["ping", "-c", "1", "-W", "1", "10.1.0.5"], ["ping", "-6", "-c", "1", "-W", "1", "2001:db8:1::5"]],
        f"_probe_target: an IPv4 target is pinged as 1.2.0 did, an IPv6 target with -6 (got {seen_commands})",
    )
    v.subprocess = _ns(
        lambda *a, **k: types.SimpleNamespace(returncode=2, stdout="", stderr="ping: connect: Network is unreachable\n")
    )
    check(
        v._probe_target(ping6) == (None, None, "could not probe: ping: connect: Network is unreachable"),
        "_probe_target: ping's own error (exit 2), for an IPv6 target too, is 'could not probe'",
    )

    import errno as _errno_v

    def _connect_error(code):
        def _c(*a, **k):
            raise OSError(code, "an error")

        return _c

    def _connect_bug(*a, **k):
        raise ValueError("secret detail marker-bu19")

    tcp4 = {"ip": "10.1.0.5", "probe": "tcp:22,80"}
    tcp6 = {"ip": "2001:db8:1::5", "probe": "tcp:22,80"}
    v.socket = types.SimpleNamespace(create_connection=_connect_bug)
    for target in (tcp4, tcp6):
        got = v._probe_target(target)
        check(
            got[0] is None
            and got[2].startswith(v.COULD_NOT_PROBE)
            and "ValueError" in got[2]
            and "marker-bu19" not in got[2],
            f"_probe_target: a TCP probe that broke inside Jen is 'could not probe', and it stops at the first port ({target['ip']}: {got})",
        )
    tried = []

    def _refuse_and_count(address, timeout=None):
        tried.append(address)
        raise ConnectionRefusedError(_errno_v.ECONNREFUSED, "Connection refused")

    v.socket = types.SimpleNamespace(create_connection=_refuse_and_count)
    got = v._probe_target(tcp6)
    check(
        got[0] is False and tried == [("2001:db8:1::5", 22), ("2001:db8:1::5", 80)] and "Connection refused" in got[2],
        f"_probe_target: an IPv6 target is connected to by its address, every port in turn, and a refusal is a down host (got {got}, {tried})",
    )
    for code in (_errno_v.EAFNOSUPPORT, _errno_v.EADDRNOTAVAIL):
        v.socket = types.SimpleNamespace(create_connection=_connect_error(code))
        check(
            v._probe_target(tcp6)[0] is None,
            f"_probe_target: an IPv6 target on a host with no IPv6 (errno {code}) is 'could not probe'",
        )
    # v1.3.1 - ENETUNREACH is this host's own answer only when this host has no route to the address
    v.socket = types.SimpleNamespace(create_connection=_connect_error(_errno_v.ENETUNREACH))
    _real_route6 = v._this_host_has_a_route6
    asked = []

    def _no_route(address):
        asked.append(address)
        return False

    v._this_host_has_a_route6 = _no_route
    got = v._probe_target(tcp6)
    check(
        got[0] is None and got[2].startswith(v.COULD_NOT_PROBE) and asked == [tcp6["ip"]],
        f"_probe_target: ENETUNREACH on an IPv6 target this host has no route to is 'could not probe' ({got}, {asked})",
    )
    v._this_host_has_a_route6 = lambda address: True
    got = v._probe_target(tcp6)
    check(
        got[0] is False and got[2].startswith("no response on port(s)"),
        f"_probe_target: ENETUNREACH on an IPv6 target this host has a route to is the network's answer, a down host ({got})",
    )
    asked.clear()
    v._this_host_has_a_route6 = _no_route
    check(
        v._probe_target(tcp4)[0] is False and asked == [],
        "_probe_target: the same error for an IPv4 target is a down host, as it was in 1.2.0, and no route is looked up",
    )
    v._this_host_has_a_route6 = _real_route6
    import socket as _socket_real

    _kept_socket = v.socket
    v.socket = _socket_real
    check(
        v._this_host_has_a_route6("::1") is True,
        "_this_host_has_a_route6: the loopback address has a route",
    )

    def _no_ipv6_socket(*args, **kwargs):
        raise OSError(_errno_v.EAFNOSUPPORT, "Address family not supported by protocol")

    v.socket = types.SimpleNamespace(
        socket=_no_ipv6_socket, AF_INET6=_socket_real.AF_INET6, SOCK_DGRAM=_socket_real.SOCK_DGRAM
    )
    check(
        v._this_host_has_a_route6("2001:db8::5") is False,
        "_this_host_has_a_route6: a host whose kernel has no IPv6 has no route",
    )
    v.socket = _kept_socket
    v.socket = types.SimpleNamespace(create_connection=_connect_error(_errno_v.EHOSTUNREACH))
    check(
        v._probe_target(tcp6)[0] is False,
        "_probe_target: no route to an IPv6 host (a router said so) is a down host",
    )
    check(
        v._probe_target({"ip": "10.1.0.5", "probe": "garbage"})[0] is None
        and v._probe_target({"ip": "10.1.0.5", "probe": "garbage"})[2]
        == v.COULD_NOT_PROBE + ": invalid probe configuration",
        "_probe_target: a stored probe that cannot be read is 'could not probe', not a down host",
    )

    # the same through a tick: such a probe moves no state and sends no alert
    for broken in ("timeout-is-a-failure", "bug"):
        store6 = _Store(
            [
                {
                    "id": 1,
                    "ip": "2001:db8:1::5",
                    "probe": "ping",
                    "interval_min": 5,
                    "fails_to_down": 1,
                    "label": "",
                    "subnet_id": 1,
                    "mac": "",
                    "enabled": 1,
                }
            ]
        )
        store6.state[1] = {"state": "up", "consecutive_fails": 0, "last_error": ""}
        sent6 = []
        t = load_plugin()
        t._get_db = lambda store6=store6: store6
        t._alert_transition = lambda target, new, sent6=sent6: sent6.append(new)
        t.subprocess = _ns(_timeout if broken.startswith("timeout") else _broken)
        t._tick()
        if broken.startswith("timeout"):
            check(
                store6.state[1]["state"] == "down" and sent6 == ["down"],
                f"_tick: an IPv6 target whose ping times out is a failed check (got {store6.state[1]}, {sent6})",
            )
        else:
            check(
                store6.checks == []
                and store6.state[1]["state"] == "up"
                and sent6 == []
                and store6.state[1]["last_error"].startswith(t.COULD_NOT_PROBE),
                f"_tick: an IPv6 target whose probe broke inside Jen stores no check, moves no state and sends no alert (got {store6.state[1]}, {sent6})",
            )

    # the routes
    def route_world(can, key=None):
        w6 = load_plugin()
        sys.modules["flask"].g = types.SimpleNamespace(api_key=key)
        flashed6 = []
        w6.flash = lambda msg, cat="message": flashed6.append(msg)
        w6.redirect = lambda where: "redirect"
        w6.url_for = lambda *a, **k: "/"
        w6.jsonify = lambda payload: payload
        w6._subnet_map = lambda: SUBNETS4
        w6._subnet6_map = lambda: SUBNETS6
        w6._can = can
        w6._ipv6_on = lambda: (_ for _ in ()).throw(AssertionError("a typed address needs no switch"))
        return w6, flashed6

    form = lambda **kw: types.SimpleNamespace(form=kw, args=kw)  # noqa: E731
    for label, can, typed, stored_ip, stored_subnet in (
        ("a scoped admin, an address in a subnet paired with theirs", only_one, "2001:DB8:1:0::5", "2001:db8:1::5", 1),
        ("an unrestricted admin, an address in an unpaired subnet", everything, "2001:db8:3::5", "2001:db8:3::5", None),
        ("an unrestricted admin, an address in no subnet", everything, "fd00::5", "fd00::5", None),
        (
            "an unrestricted admin, an address in a subnet paired with B",
            everything,
            "2001:db8:2::5",
            "2001:db8:2::5",
            2,
        ),
    ):
        w6, flashed6 = route_world(can)
        fdb = FakeDB()
        w6._get_db = lambda fdb=fdb: fdb
        w6.request = form(ip=typed, label="six", probe="ping")
        w6.add_target()
        inserts = [s for s in fdb.statements if s[0] == "INSERT"]
        check(
            len(inserts) == 1 and inserts[0][2][0] == stored_ip and inserts[0][2][2] == stored_subnet,
            f"add_target: {label}: stored compressed and lower case, under the IPv4 subnet of the pair ({stored_ip}, {stored_subnet}; got {inserts})",
        )
        check(
            fdb.statements[0][2] == (stored_ip,),
            "add_target: the duplicate check is made on the address as it is stored",
        )
    for label, can, typed in (
        ("a scoped admin, an address in a subnet paired with B", only_one, "2001:db8:2::5"),
        ("a scoped admin, an address in an unpaired subnet", only_one, "2001:db8:3::5"),
        ("a scoped admin, an address in no subnet", only_one, "fd00::5"),
    ):
        w6, flashed6 = route_world(can)
        fdb = FakeDB()
        w6._get_db = lambda fdb=fdb: fdb
        w6.request = form(ip=typed, label="six", probe="ping")
        w6.add_target()
        check(
            fdb.statements == [] and flashed6 == [w6.ADDRESS_REFUSAL],
            f"add_target: {label} is refused with the one sentence and nothing is written (got {flashed6})",
        )
    for typed, sentence in (
        ("fe80::1%eth0", v.ZONE_REFUSAL),
        ("fe80::1", v.LINK_LOCAL_REFUSAL),
        ("::ffff:10.1.0.5", v.MAPPED_REFUSAL.format(v4="10.1.0.5")),
        ("not an address", v.INVALID_ADDRESS),
    ):
        w6, flashed6 = route_world(everything)
        fdb = FakeDB()
        w6._get_db = lambda fdb=fdb: fdb
        w6.request = form(ip=typed, label="six", probe="ping")
        w6.add_target()
        check(
            fdb.statements == [] and flashed6 == [sentence],
            f"add_target: {typed!r} is refused and the page says why (got {flashed6})",
        )
    w6, flashed6 = route_world(everything)
    fdb = FakeDB([{"id": 3}])
    w6._get_db = lambda fdb=fdb: fdb
    w6.request = form(ip="2001:0DB8:1::0005", label="", probe="ping")
    w6.add_target()
    check(
        fdb.kinds() == ["SELECT"] and "already being watched" in flashed6[-1] and "2001:db8:1::5" in flashed6[-1],
        f"add_target: a second spelling of an address that is watched is not a second target (got {flashed6})",
    )
    w6, flashed6 = route_world(only_one)
    fdb = FakeDB()
    w6._get_db = lambda fdb=fdb: fdb
    w6.request = types.SimpleNamespace(args={"ip": "2001:db8:1::9", "mac": "", "hostname": "h", "subnet_id": "2"})
    w6.watch_from_row()
    inserts = [s for s in fdb.statements if s[0] == "INSERT"]
    check(
        len(inserts) == 1 and inserts[0][2][0] == "2001:db8:1::9" and inserts[0][2][2] == 1,
        f"watch_from_row: an IPv6 address is stored under the subnet of its pair, not the one the URL claimed (got {inserts})",
    )
    w6, flashed6 = route_world(only_one)
    fdb = FakeDB()
    w6._get_db = lambda fdb=fdb: fdb
    w6.request = types.SimpleNamespace(args={"ip": "fe80::1%eth0", "mac": "", "hostname": "h"})
    w6.watch_from_row()
    check(fdb.statements == [] and flashed6 == [w6.ZONE_REFUSAL], "watch_from_row: a zone index is refused")

    for ip, ok in (("2001:db8:1::7", True), ("2001:db8:2::7", False), ("2001:db8:3::7", False), ("fd00::7", False)):
        w6, flashed6 = route_world(only_one, {"name": "k", "subnet_ids": [1]})
        fdb = FakeDB()
        w6._get_db = lambda fdb=fdb: fdb
        sys.modules["flask"].request = types.SimpleNamespace(
            get_json=lambda silent=True, ip=ip: {"ip": ip, "label": "x"}
        )
        result = w6._api_add_target()
        if ok:
            check(
                isinstance(result, dict)
                and result.get("ok") is True
                and result["ip"] == ip
                and any(s[0] == "INSERT" and s[2][2] == 1 for s in fdb.statements),
                f"api add: a key scoped to subnet 1 can add {ip}, in the subnet paired with it (got {result})",
            )
        else:
            check(
                result[1] == 403 and fdb.statements == [],
                f"api add: a key scoped to subnet 1 cannot add {ip} (got {result})",
            )
    for ip, answer in (("fe80::1", v.LINK_LOCAL_REFUSAL), ("fe80::1%eth0", v.ZONE_REFUSAL), ("nope", "invalid ip")):
        w6, flashed6 = route_world(everything, {"name": "k", "subnet_ids": None})
        sys.modules["flask"].request = types.SimpleNamespace(get_json=lambda silent=True, ip=ip: {"ip": ip})
        got = w6._api_add_target()
        check(got == ({"error": answer}, 400), f"api add: {ip!r} is a 400 that says why (got {got})")
    w6, flashed6 = route_world(everything, {"name": "k", "subnet_ids": None})
    fdb = FakeDB()
    w6._get_db = lambda fdb=fdb: fdb
    sys.modules["flask"].request = types.SimpleNamespace(
        get_json=lambda silent=True: {"ip": "2001:db8:3::7", "label": "x"}
    )
    got = w6._api_add_target()
    check(
        got.get("ok") is True and any(s[0] == "INSERT" and s[2][2] is None for s in fdb.statements),
        "api add: an unrestricted key can add an IPv6 address in an unpaired subnet, under no subnet",
    )

    # the Investigation page finds a target by the IPv6 addresses of the client too
    subject = types.SimpleNamespace(
        ip="2001:DB8:1::5",
        leases4=[{"ip": "10.1.0.5"}],
        reservations=[],
        leases6=[{"address": "2001:db8:1::6"}, {"address": "fe80::1"}, {"address": "2001:db8:1::5"}],
        reservations6=[{"addresses": ("2001:db8:1::7",)}, "junk", {"addresses": None}],
    )
    check(
        v.subject_addresses(subject) == ["2001:db8:1::5", "10.1.0.5", "2001:db8:1::6", "2001:db8:1::7"],
        f"subject_addresses: the client's IPv6 addresses are found in the form a target is stored in, link-local ones not (got {v.subject_addresses(subject)})",
    )
    check(
        v.subject_addresses(
            types.SimpleNamespace(
                ip="10.1.0.5",
                leases4=[{"ip": "10.1.0.5"}, {"ip": "x"}, {"ip": None}],
                reservations=[{"ip": "10.1.0.6"}],
            )
        )
        == ["10.1.0.5", "10.1.0.6"],
        "subject_addresses: a client with IPv4 addresses only gets what 1.2.0 gave",
    )

    # the page (rendered with jinja2, the engine Jen's pages use): the notes, the switch, and the page as it was with IPv6 off
    from jinja2 import DictLoader, Environment

    _tpl = pathlib.Path(ROOT, "templates", "watchdog", "index.html").read_text(encoding="utf-8")

    def _render(source, **ctx):
        env = Environment(
            loader=DictLoader(
                {
                    "base.html": "{% block content %}{% endblock %}",
                    "_investigate.html": "{% macro investigate_link(a, b) %}{% endmacro %}",
                    "wd.html": source,
                }
            ),
            autoescape=True,
        )
        env.globals.update(
            icon=lambda *a, **k: "", csrf_token=lambda: "t", csp_nonce="n", url_for=lambda e, **k: "/x/" + e
        )
        env.filters["utcfmt"] = str
        base = {"rows": [], "candidates": [], "is_admin": True, "interval_choices": (5,), "fails_choices": (3,)}
        base.update(ctx)
        return env.get_template("wd.html").render(**base)

    a_row = {
        "id": 1,
        "ip": "2001:db8:1::5",
        "label": "six",
        "state": "up",
        "enabled": 1,
        "subnet_name": "A",
        "last_ok_at": None,
        "uptime_pct": 100,
        "probe": "ping",
        "last_error": "",
        "mac": "",
    }
    said = ["Kea did not <b>answer</b>. The list below leaves out Kea's reservations.", "Second."]
    with_notes = _render(_tpl, candidates_unread=said, ipv6_on=True)
    check(
        with_notes.count('data-wd-note="candidates-unread"') == 2
        and "&lt;b&gt;answer&lt;/b&gt;" in with_notes
        and "<b>answer</b>" not in with_notes,
        "index.html: each sentence is printed once, escaped, under the address field",
    )
    check(
        "probes IPv4 and IPv6 addresses" in with_notes
        and 'placeholder="10.0.0.5 or 2001:db8::5"' in with_notes
        and "IPv4 addresses only" not in with_notes,
        "index.html: with IPv6 on the page says it probes both, and the field shows an IPv6 example",
    )
    off = _render(_tpl, ipv6_on=False, candidates_unread=[])
    check(
        'placeholder="10.0.0.5"' in off
        and "IPv6" not in off
        and "2001:db8" not in off
        and "candidates-unread" not in off,
        "index.html: with IPv6 off nothing of IPv6 is on the page",
    )
    note_span = _re.search(r"\{% for note in candidates_unread %\}.*?\{% endfor %\}", _tpl, _re.S)
    banner_span = _re.search(r"\{% if ipv6_on %\}.*?\{% endif %\}", _tpl, _re.S)
    placeholder = "{{ '10.0.0.5 or 2001:db8::5' if ipv6_on else '10.0.0.5' }}"
    check(
        note_span is not None and banner_span is not None and placeholder in _tpl,
        "index.html: the three IPv6 pieces are the ones the check below takes away",
    )
    plain = _tpl.replace(note_span.group(0), "").replace(banner_span.group(0), "").replace(placeholder, "10.0.0.5")
    for rows in ([], [a_row]):
        for admin in (True, False):
            check(
                _render(_tpl, rows=rows, is_admin=admin, ipv6_on=False, candidates_unread=[])
                == _render(plain, rows=rows, is_admin=admin),
                f"index.html: with IPv6 off the page is byte for byte the page without the new pieces ({len(rows)} rows, admin {admin})",
            )

    import json as _json

    manifest = _json.loads(pathlib.Path(ROOT, "manifest.json").read_text(encoding="utf-8"))
    check(
        manifest["requires_jen"] == "7.4.0"
        and [m["version"] for m in manifest["db_migrations"]] == [1, 2, 3, 4, 5]
        and manifest["db_migrations"][-1]["sql"] == "ALTER TABLE wd_targets MODIFY COLUMN ip VARCHAR(45) NOT NULL",
        "manifest: 1.3.0 needs Jen 7.4.0 (it imports the IPv6 names) and adds one plain ALTER as migration 5",
    )
    check(manifest["version"] == "1.3.2", "manifest: 1.3.2, and no migration after 5")

    if failures:
        print(f"\n{len(failures)} check(s) failed")
        return 1
    print("\nall plugin checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

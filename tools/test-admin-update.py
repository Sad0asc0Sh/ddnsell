#!/usr/bin/env python3
"""The admin API's update paths, for a sales bot that manages accounts.

Two ways to change an account without an SSH session or the admin panel:
set its device count, and a PATCH that combines any of quota, usage reset,
expiry, days, devices, speed, template and status in one call. What has to
hold: only an admin key gets in (and a reseller's key only for its own
customers, and only templates it may give); every value is checked before
anything is written; conflicting fields are refused; an account topped up
enough to be valid again comes back to active on its own; and a retried
PATCH carrying an Idempotency-Key is not applied twice.
"""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
fails = []
GB = 1024 ** 3


def check(label, cond, detail=""):
    print(("  ok   " if cond else "  FAIL ") + label +
          ((" - " + detail) if detail and not cond else ""))
    if not cond:
        fails.append(label)


def load(name, mod):
    spec = importlib.util.spec_from_loader(
        mod, importlib.machinery.SourceFileLoader(
            mod, os.path.join(HERE, "..", "templates", name)))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


panel = load("smartdns-panel", "panel")
logs = []
panel.log = lambda *a: logs.append(" ".join(str(x) for x in a))
panel.print = lambda *a, **k: None
tmp = tempfile.mkdtemp()
store = panel.Store(os.path.join(tmp, "panel.db"))

NOW = datetime.now(timezone.utc)
FUTURE = (NOW + timedelta(days=5)).isoformat(timespec="seconds")
PAST = (NOW - timedelta(days=2)).isoformat(timespec="seconds")

default_t = store.run("INSERT INTO templates (name, is_default, created_at)"
                      " VALUES ('کامل', 1, ?)", (panel.now(),)).lastrowid
vip_t = store.run("INSERT INTO templates (name, is_default, created_at)"
                  " VALUES ('VIP', 0, ?)", (panel.now(),)).lastrowid
given_t = store.run("INSERT INTO templates (name, is_default, created_at)"
                    " VALUES ('هدیه', 0, ?)", (panel.now(),)).lastrowid
seller_id = store.run(
    "INSERT INTO admins (username, password_hash, password_salt, templates_mode,"
    " templates, created_at) VALUES ('sara', 'x', 'y', 'own', ?, ?)",
    (json.dumps([given_t]), panel.now())).lastrowid
sara_t = store.run("INSERT INTO templates (name, is_default, created_at, owner_admin)"
                   " VALUES ('سارا', 0, ?, ?)", (panel.now(), seller_id)).lastrowid

for name, token, scope, owner in (("shop", "dd_shop", "customer", None),
                                  ("boss", "dd_boss", "admin", None),
                                  ("sara", "dd_sara", "admin", seller_id)):
    store.run("INSERT INTO api_tokens (name, token_hash, scope, admin_id, created_at)"
              " VALUES (?, ?, ?, ?, ?)",
              (name, panel.token_hash(token), scope, owner, panel.now()))


def add_user(name, status="active", quota=10 * GB, used=0, expires=None, max_ips=1,
             speed=0, tpl=None, warned=0, owner=None):
    return store.run(
        "INSERT INTO users (username, first_name, created_at, status, quota_bytes,"
        " used_bytes, max_ips, expires_at, speed_kbps, template_id, warned, owner_admin)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (name, name, panel.now(), status, quota, used, max_ips, expires, speed, tpl,
         warned, owner)).lastrowid


def row(uid):
    return dict(store.one("SELECT * FROM users WHERE id = ?", (uid,)))


panel.BotAPI.store = store
panel.BotAPI.relays = ("198.51.100.4",)
server = panel.BotServer(("127.0.0.1", 0), None, None)
threading.Thread(target=server.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d/api/v1" % server.server_address[1]


def call(method, path, body=None, key="dd_boss", headers=None, raw=None):
    data = raw if raw is not None else (
        json.dumps(body).encode("utf-8") if body is not None else None)
    req = urllib.request.Request(BASE + path, method=method, data=data)
    req.add_header("Authorization", "Bearer " + key)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        r = urllib.request.urlopen(req, timeout=10)
        return r.status, json.loads(r.read()), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), dict(e.headers)


print("only an admin key, and a reseller only for its own")
u = add_user("door", quota=10 * GB, used=2 * GB, expires=FUTURE, tpl=default_t)
code, res, _ = call("POST", "/admin/users/%d/devices" % u, {"devices": 2}, key="dd_shop")
check("a customer key on devices: 403 admin_only",
      code == 403 and res["error"] == "admin_only", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % u, {"speed_kbps": 10}, key="dd_shop")
check("a customer key on PATCH: 403 admin_only",
      code == 403 and res["error"] == "admin_only", str(res))
check("and nothing changed", row(u)["max_ips"] == 1 and row(u)["speed_kbps"] == 0)

own = add_user("owneruser", quota=5 * GB, used=0, expires=FUTURE)
mine = add_user("sarauser", quota=5 * GB, used=0, expires=FUTURE, owner=seller_id)
code, res, _ = call("POST", "/admin/users/%d/devices" % own, {"devices": 2},
                    key="dd_sara")
check("a reseller's key cannot touch someone else's customer",
      code == 404 and res["error"] == "user_not_found", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % own, {"speed_kbps": 10}, key="dd_sara")
check("neither by PATCH", code == 404 and row(own)["speed_kbps"] == 0, str(res))
code, res, _ = call("POST", "/admin/users/%d/devices" % mine, {"devices": 2},
                    key="dd_sara")
check("its own customer's devices can be set",
      code == 200 and res["user"]["max_ips"] == 2 and row(mine)["max_ips"] == 2,
      str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % mine, {"speed_kbps": 1234}, key="dd_sara")
check("and its own customer edited", code == 200 and row(mine)["speed_kbps"] == 1234,
      str(res))

print("POST /admin/users/{id}/devices")
before = row(u)["max_ips"]
for bad in ({}, {"devices": 0}, {"devices": panel.MAX_DEVICES + 1}, {"devices": -1},
            {"devices": "abc"}, {"devices": 2.5}, {"devices": True}, {"devices": None}):
    code, res, _ = call("POST", "/admin/users/%d/devices" % u, bad)
    check("devices %r: 400 bad_devices" % (bad,),
          code == 400 and res["error"] == "bad_devices", "%s %s" % (code, res))
check("an invalid count changes nothing", row(u)["max_ips"] == before)
code, res, _ = call("POST", "/admin/users/%d/devices" % u, {"devices": 3})
check("a valid count: 200, message and user",
      code == 200 and res["ok"] and res["message"] == "تعداد دستگاه تنظیم شد"
      and res["user"]["id"] == u and res["user"]["max_ips"] == 3
      and row(u)["max_ips"] == 3, str(res))
check("the change is in the admin log",
      any("bot-api admin" in m and "devices of user #%d -> 3" % u in m for m in logs))

trim = add_user("trim", quota=10 * GB, used=0, expires=FUTURE)
for n in range(4):
    store.run("INSERT INTO ips (user_id, ip, added_at) VALUES (?, ?, ?)",
              (trim, "5.6.7.%d" % (n + 1), "2026-01-0%dT00:00:00+00:00" % (n + 1)))
code, res, _ = call("POST", "/admin/users/%d/devices" % trim, {"devices": 2})
left = sorted(r["ip"] for r in store.q("SELECT ip FROM ips WHERE user_id = ?", (trim,)))
check("lowering the count lets the oldest addresses go",
      code == 200 and left == ["5.6.7.3", "5.6.7.4"] and res["user"]["ips"] == left,
      str(left))
code, res, _ = call("POST", "/admin/users/999999/devices", {"devices": 2})
check("an unknown user: 404", code == 404 and res["error"] == "user_not_found", str(res))

print("PATCH with a combination of fields")
combo = add_user("combo", quota=10 * GB, used=2 * GB, expires=FUTURE,
                 tpl=default_t, warned=3)
old_exp = panel.parse_ts(row(combo)["expires_at"])
code, res, _ = call("PATCH", "/admin/users/%d" % combo, {
    "add_quota_bytes": 5 * GB, "add_days": 10, "reset_usage": True,
    "template_id": vip_t, "speed_kbps": 512})
got = row(combo)
check("200, message and user", code == 200 and res["ok"]
      and res["message"] == "حساب کاربر به‌روزرسانی شد"
      and res["user"]["id"] == combo, str(res))
check("quota, usage and warning reset added up",
      got["quota_bytes"] == 15 * GB and got["used_bytes"] == 0 and got["warned"] == 0,
      str(got))
check("expiry moved ten days past the old date",
      abs((panel.parse_ts(got["expires_at"]) - (old_exp + timedelta(days=10))
           ).total_seconds()) <= 1, "%s vs %s" % (got["expires_at"], old_exp))
check("template and speed set",
      got["template_id"] == vip_t and got["speed_kbps"] == 512
      and res["user"]["template"] == "VIP", str(res["user"]))
check("the response shows the same account",
      res["user"]["quota_bytes"] == 15 * GB and res["user"]["used_bytes"] == 0
      and res["user"]["speed_kbps"] == 512
      and res["user"]["expires_at"] == got["expires_at"]
      and res["user"]["status"] == "active", str(res["user"]))
check("the change is in the admin log",
      any("bot-api admin" in m and "user #%d updated:" % combo in m
          and "quota=%d" % (15 * GB) in m for m in logs))
code, res, _ = call("GET", "/admin/users/%d" % combo)
check("GET /admin/users/{id} still reads it back",
      code == 200 and res["user"]["quota_bytes"] == 15 * GB, str(res))

print("auto-activation and date arithmetic")
p1 = add_user("p1", status="pending", quota=0, used=0, expires=None)
code, res, _ = call("PATCH", "/admin/users/%d" % p1, {"quota_bytes": 5 * GB})
check("a pending account given quota becomes active",
      code == 200 and row(p1)["status"] == "active" and row(p1)["warned"] == 0,
      str(res))
p2 = add_user("p2", status="pending", quota=0, used=0, expires=None)
code, res, _ = call("PATCH", "/admin/users/%d" % p2,
                    {"quota_bytes": 5 * GB, "expires_at": PAST})
check("a pending account whose expiry is already past stays pending",
      code == 200 and row(p2)["status"] == "pending" and row(p2)["quota_bytes"] == 5 * GB,
      str(row(p2)))

over = add_user("over", status="over_quota", quota=10 * GB, used=10 * GB,
                expires=FUTURE, warned=2)
code, res, _ = call("PATCH", "/admin/users/%d" % over, {"add_quota_bytes": 1})
check("an over-quota account topped up by one byte becomes active",
      code == 200 and row(over)["status"] == "active" and row(over)["warned"] == 0
      and row(over)["quota_bytes"] == 10 * GB + 1, str(row(over)))
over2 = add_user("over2", status="over_quota", quota=10 * GB, used=10 * GB,
                 expires=FUTURE, warned=2)
code, res, _ = call("PATCH", "/admin/users/%d" % over2, {"speed_kbps": 100})
check("an over-quota account still full stays over_quota",
      code == 200 and row(over2)["status"] == "over_quota"
      and row(over2)["warned"] == 2 and row(over2)["speed_kbps"] == 100,
      str(row(over2)))
code, res, _ = call("PATCH", "/admin/users/%d" % over2, {"quota_bytes": 10 * GB})
check("quota equal to what was used is still not enough",
      code == 200 and row(over2)["status"] == "over_quota", str(row(over2)))
code, res, _ = call("PATCH", "/admin/users/%d" % over2, {"quota_bytes": 11 * GB})
check("one byte more of quota does bring it back",
      code == 200 and row(over2)["status"] == "active" and row(over2)["warned"] == 0,
      str(row(over2)))
over3 = add_user("over3", status="over_quota", quota=10 * GB, used=10 * GB,
                 expires=FUTURE, warned=2)
code, res, _ = call("PATCH", "/admin/users/%d" % over3, {"reset_usage": True})
check("resetting usage of an over-quota account brings it back",
      code == 200 and row(over3)["status"] == "active" and row(over3)["used_bytes"] == 0
      and row(over3)["warned"] == 0, str(row(over3)))

expired = add_user("expired", status="expired", quota=10 * GB, used=3 * GB,
                   expires=PAST, warned=1)
t0 = datetime.now(timezone.utc)
code, res, _ = call("PATCH", "/admin/users/%d" % expired, {"add_days": 30})
t1 = datetime.now(timezone.utc)
due = panel.parse_ts(row(expired)["expires_at"])
check("an expired account extended with add_days becomes active",
      code == 200 and row(expired)["status"] == "active"
      and row(expired)["warned"] == 0, str(row(expired)))
check("  counted from now, since its old date had passed",
      t0 + timedelta(days=30) - timedelta(seconds=2) <= due
      <= t1 + timedelta(days=30) + timedelta(seconds=2), str(due))
expired2 = add_user("expired2", status="expired", quota=10 * GB, used=3 * GB,
                    expires=PAST, warned=1)
code, res, _ = call("PATCH", "/admin/users/%d" % expired2, {"add_quota_bytes": 5 * GB})
check("an expired account given only quota stays expired",
      code == 200 and row(expired2)["status"] == "expired"
      and row(expired2)["warned"] == 1 and row(expired2)["quota_bytes"] == 15 * GB,
      str(row(expired2)))
expired3 = add_user("expired3", status="expired", quota=10 * GB, used=1 * GB,
                    expires=PAST, warned=1)
code, res, _ = call("PATCH", "/admin/users/%d" % expired3,
                    {"expires_at": "2030-01-02T03:04:05Z"})
check("an expired account given a future expires_at becomes active",
      code == 200 and row(expired3)["status"] == "active"
      and row(expired3)["warned"] == 0
      and row(expired3)["expires_at"] == "2030-01-02T03:04:05+00:00", str(row(expired3)))

future = add_user("future", quota=10 * GB, used=0, expires=FUTURE)
old_future = panel.parse_ts(row(future)["expires_at"])
code, res, _ = call("PATCH", "/admin/users/%d" % future, {"add_days": 5})
check("add_days adds to a still-running expiry date",
      code == 200 and abs((panel.parse_ts(row(future)["expires_at"])
                           - (old_future + timedelta(days=5))).total_seconds()) <= 1,
      str(row(future)["expires_at"]))
nodate = add_user("nodate", quota=10 * GB, used=0, expires=None)
t0 = datetime.now(timezone.utc)
code, res, _ = call("PATCH", "/admin/users/%d" % nodate, {"add_days": 2})
t1 = datetime.now(timezone.utc)
due = panel.parse_ts(row(nodate)["expires_at"])
check("add_days with no old date counts from now",
      code == 200 and t0 + timedelta(days=2) - timedelta(seconds=2) <= due
      <= t1 + timedelta(days=2) + timedelta(seconds=2), str(due))

ov_susp = add_user("ovsusp", status="over_quota", quota=10 * GB, used=10 * GB,
                   expires=FUTURE, warned=2)
code, res, _ = call("PATCH", "/admin/users/%d" % ov_susp,
                    {"add_quota_bytes": 5 * GB, "status": "suspended"})
check("an explicit suspended is not auto-activated",
      code == 200 and row(ov_susp)["status"] == "suspended"
      and row(ov_susp)["quota_bytes"] == 15 * GB and row(ov_susp)["warned"] == 2,
      str(row(ov_susp)))
susp = add_user("susp", status="suspended", quota=10 * GB, used=1 * GB,
                expires=FUTURE, warned=4)
code, res, _ = call("PATCH", "/admin/users/%d" % susp, {"status": "active"})
check("an explicit active clears the warnings",
      code == 200 and row(susp)["status"] == "active" and row(susp)["warned"] == 0,
      str(row(susp)))
manual = add_user("manual", status="expired", quota=10 * GB, used=1 * GB, expires=PAST)
code, res, _ = call("PATCH", "/admin/users/%d" % manual, {"status": "active"})
check("an explicit active is honoured even with a past expiry",
      code == 200 and row(manual)["status"] == "active", str(row(manual)))

keep = add_user("keep", quota=10 * GB, used=2 * GB, expires=FUTURE, warned=3)
code, res, _ = call("PATCH", "/admin/users/%d" % keep,
                    {"reset_usage": False, "speed_kbps": 77})
check("reset_usage false leaves usage and warnings alone",
      code == 200 and row(keep)["used_bytes"] == 2 * GB and row(keep)["warned"] == 3
      and row(keep)["speed_kbps"] == 77, str(row(keep)))
code, res, _ = call("PATCH", "/admin/users/%d" % keep, {"reset_usage": True})
check("reset_usage true zeroes both",
      code == 200 and row(keep)["used_bytes"] == 0 and row(keep)["warned"] == 0
      and row(keep)["speed_kbps"] == 77, str(row(keep)))

print("each field checked before anything is written")
field = add_user("field", quota=10 * GB, used=1 * GB, expires=FUTURE, tpl=default_t,
                 warned=5)
before = row(field)
for bad in (-1, "abc", 2.5, True, None):
    code, res, _ = call("PATCH", "/admin/users/%d" % field, {"quota_bytes": bad})
    check("quota_bytes %r: 400" % (bad,), code == 400 and res["error"] == "bad_quota",
          "%s %s" % (code, res))
for bad in (0, -5, "abc", 2.5, True, None):
    code, res, _ = call("PATCH", "/admin/users/%d" % field, {"add_quota_bytes": bad})
    check("add_quota_bytes %r: 400" % (bad,), code == 400 and res["error"] == "bad_quota",
          "%s %s" % (code, res))
for bad in (1, 0, "true", None):
    code, res, _ = call("PATCH", "/admin/users/%d" % field, {"reset_usage": bad})
    check("reset_usage %r: 400" % (bad,),
          code == 400 and res["error"] == "bad_reset_usage", "%s %s" % (code, res))
for bad in ("tomorrow", "2026-13-40T00:00:00+00:00", 12345, []):
    code, res, _ = call("PATCH", "/admin/users/%d" % field, {"expires_at": bad})
    check("expires_at %r: 400" % (bad,),
          code == 400 and res["error"] == "bad_expires_at", "%s %s" % (code, res))
for bad in (0, -1, "abc", None, True):
    code, res, _ = call("PATCH", "/admin/users/%d" % field, {"add_days": bad})
    check("add_days %r: 400" % (bad,),
          code == 400 and res["error"] == "bad_add_days", "%s %s" % (code, res))
for bad in (-1, "fast", 1.5, True, None):
    code, res, _ = call("PATCH", "/admin/users/%d" % field, {"speed_kbps": bad})
    check("speed_kbps %r: 400" % (bad,),
          code == 400 and res["error"] == "bad_speed", "%s %s" % (code, res))
for bad in ("deleted", 123, None, "Active"):
    code, res, _ = call("PATCH", "/admin/users/%d" % field, {"status": bad})
    check("status %r: 400" % (bad,), code == 400 and res["error"] == "bad_status",
          "%s %s" % (code, res))
code, res, _ = call("PATCH", "/admin/users/%d" % field,
                    {"quota_bytes": 1000, "add_quota_bytes": 1000})
check("quota_bytes with add_quota_bytes: 400 conflict",
      code == 400 and res["error"] == "quota_conflict", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % field,
                    {"expires_at": FUTURE, "add_days": 5})
check("expires_at with add_days: 400 conflict",
      code == 400 and res["error"] == "expiry_conflict", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % field,
                    {"expires_at": None, "add_days": 5})
check("even a null expires_at with add_days conflicts",
      code == 400 and res["error"] == "expiry_conflict", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {})
check("an empty body: 400 no_fields",
      code == 400 and res["error"] == "no_fields", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"something": 1})
check("only unknown fields: 400 no_fields",
      code == 400 and res["error"] == "no_fields", str(res))
check("after all those refusals nothing changed", row(field) == before, str(row(field)))
code, res, _ = call("PATCH", "/admin/users/999999", {"speed_kbps": 1})
check("an unknown user: 404", code == 404 and res["error"] == "user_not_found", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % field, raw=b"{not json")
check("broken JSON on PATCH: 400 bad_json",
      code == 400 and res["error"] == "bad_json", "%s %s" % (code, res))
code, res, _ = call("PATCH", "/admin/users/%d/status" % field, {"status": "active"})
check("PATCH on a POST-only route: 405",
      code == 405 and res["error"] == "method_not_allowed", str(res))

code, res, _ = call("PATCH", "/admin/users/%d" % field, {"quota_bytes": 0})
check("quota_bytes 0 means unlimited",
      code == 200 and row(field)["quota_bytes"] == 0
      and res["user"]["unlimited"] is True, str(res["user"]))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"quota_bytes": 7 * GB})
check("and a number sets the allowance again",
      code == 200 and row(field)["quota_bytes"] == 7 * GB
      and res["user"]["unlimited"] is False, str(res["user"]))
code, res, _ = call("PATCH", "/admin/users/%d" % field,
                    {"expires_at": "2031-05-06T07:08:09+03:30"})
check("expires_at with an offset is kept as UTC",
      code == 200 and row(field)["expires_at"] == "2031-05-06T03:38:09+00:00",
      str(row(field)))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"expires_at": "  "})
check("an empty expires_at clears it",
      code == 200 and row(field)["expires_at"] is None, str(row(field)))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"expires_at": None})
check("and null clears it too",
      code == 200 and row(field)["expires_at"] is None, str(row(field)))

code, res, _ = call("PATCH", "/admin/users/%d" % field, {"max_ips": 4})
check("max_ips works like devices",
      code == 200 and row(field)["max_ips"] == 4, str(row(field)))
code, res, _ = call("PATCH", "/admin/users/%d" % field,
                    {"devices": 2, "max_ips": 2})
check("devices and max_ips agreeing is accepted",
      code == 200 and row(field)["max_ips"] == 2, str(row(field)))
code, res, _ = call("PATCH", "/admin/users/%d" % field,
                    {"devices": 3, "max_ips": 4})
check("devices and max_ips disagreeing: 400",
      code == 400 and res["error"] == "bad_devices" and row(field)["max_ips"] == 2,
      str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"devices": 0})
check("devices out of range in PATCH: 400",
      code == 400 and res["error"] == "bad_devices", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"speed_kbps": 0})
check("speed_kbps 0 is accepted",
      code == 200 and row(field)["speed_kbps"] == 0, str(row(field)))

print("templates, and what a reseller's key may give")
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"template_id": "x"})
check("a non-integer template_id: 400",
      code == 400 and res["error"] == "bad_template", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"template_id": 999999})
check("a template that does not exist: 404",
      code == 404 and res["error"] == "template_not_found", str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"template_id": vip_t})
check("the owner's key may give any template",
      code == 200 and row(field)["template_id"] == vip_t, str(row(field)))
code, res, _ = call("PATCH", "/admin/users/%d" % mine, {"template_id": vip_t},
                    key="dd_sara")
check("a reseller's key cannot give a template not ticked for it: 403",
      code == 403 and res["error"] == "template_not_allowed"
      and row(mine)["template_id"] is None, str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % mine, {"template_id": default_t},
                    key="dd_sara")
check("nor the default template when it was not ticked: 403",
      code == 403 and row(mine)["template_id"] is None, str(res))
code, res, _ = call("PATCH", "/admin/users/%d" % mine, {"template_id": given_t},
                    key="dd_sara")
check("a ticked template is allowed",
      code == 200 and row(mine)["template_id"] == given_t, str(res["user"]))
code, res, _ = call("PATCH", "/admin/users/%d" % mine, {"template_id": sara_t},
                    key="dd_sara")
check("and the reseller's own template in own mode",
      code == 200 and row(mine)["template_id"] == sara_t, str(res["user"]))
code, res, _ = call("PATCH", "/admin/users/%d" % field, {"template_id": vip_t},
                    key="dd_sara")
check("but not for someone else's customer", code == 404, str(res))

print("a retried PATCH is applied once")
idem = add_user("idem", quota=10 * GB, used=0, expires=FUTURE)
old_idem = panel.parse_ts(row(idem)["expires_at"])
body = {"add_quota_bytes": 5 * GB, "add_days": 3}
code, res, hdr = call("PATCH", "/admin/users/%d" % idem, body,
                      headers={"Idempotency-Key": "topup-idem-1"})
check("the first call applies it",
      code == 200 and row(idem)["quota_bytes"] == 15 * GB, str(res))
exp_once = row(idem)["expires_at"]
code, res, hdr = call("PATCH", "/admin/users/%d" % idem, body,
                      headers={"Idempotency-Key": "topup-idem-1"})
check("the second gets the same answer and does nothing twice",
      code == 200 and hdr.get("Idempotent-Replayed") == "true"
      and row(idem)["quota_bytes"] == 15 * GB and row(idem)["expires_at"] == exp_once,
      "%s %s" % (res, hdr))
check("  with the expiry added once",
      abs((panel.parse_ts(exp_once) - (old_idem + timedelta(days=3))
           ).total_seconds()) <= 1, str(exp_once))
code, res, hdr = call("PATCH", "/admin/users/%d" % idem,
                      {"add_quota_bytes": 1},
                      headers={"Idempotency-Key": "topup-idem-1"})
check("the same key for a different PATCH: 422",
      code == 422 and res["error"] == "idempotency_key_reused", str(res))

server.shutdown()
shutil.rmtree(tmp, ignore_errors=True)
print()
if fails:
    print("%d FAILED: %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("all checks passed")

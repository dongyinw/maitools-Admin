# -*- coding: utf-8 -*-
"""maitools 授权管理端后端（FastAPI + SQLite）。

角色：
  super  超级管理员：全部权限，设置管理员的授权人数上限
  admin  管理层（授权用户）：在自己名下新增/管理用户、续期、封禁、对普通用户提权（受上限约束）
  user   普通用户：仅能登录客户端
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

DB_PATH = os.environ.get("DB_PATH", "/data/maitools.db")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")
CLIENT_TOKEN_TTL = int(os.environ.get("CLIENT_TOKEN_TTL", 7 * 86400))
ADMIN_TOKEN_TTL = int(os.environ.get("ADMIN_TOKEN_TTL", 12 * 3600))
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
DAY = 86400

app = FastAPI(title="maitools 授权管理端")


# ───────────────────────── DB ─────────────────────────
@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def hash_pw(pw: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200_000).hex()
    return f"{salt}${h}"


def verify_pw(pw: str, stored: str) -> bool:
    salt, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_pw(pw, salt), stored)


def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    with db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS users(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              username TEXT UNIQUE NOT NULL,
              password_hash TEXT NOT NULL,
              role TEXT NOT NULL DEFAULT 'user',
              parent_id INTEGER,
              expires_at REAL,
              banned INTEGER NOT NULL DEFAULT 0,
              ban_reason TEXT DEFAULT '',
              user_quota INTEGER NOT NULL DEFAULT 0,
              admin_quota INTEGER NOT NULL DEFAULT 0,
              note TEXT DEFAULT '',
              created_at REAL NOT NULL,
              last_login REAL,
              last_device TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS sessions(
              token TEXT PRIMARY KEY,
              user_id INTEGER NOT NULL,
              kind TEXT NOT NULL,
              expires_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS logs(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, actor TEXT, action TEXT, target TEXT, detail TEXT
            );
            """
        )
        if not c.execute("SELECT 1 FROM users WHERE role='super'").fetchone():
            c.execute(
                "INSERT INTO users(username,password_hash,role,user_quota,admin_quota,created_at)"
                " VALUES(?,?,?,?,?,?)",
                (ADMIN_USER, hash_pw(ADMIN_PASSWORD), "super", -1, -1, time.time()),
            )
        c.execute(
            "INSERT OR IGNORE INTO settings(k,v) VALUES('renew_message','授权即将/已经到期，请联系您的授权管理员续费。')"
        )


init_db()


def setting(c, k: str) -> str:
    r = c.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    return r["v"] if r else ""


def log(c, actor, action, target="", detail=""):
    c.execute("INSERT INTO logs(ts,actor,action,target,detail) VALUES(?,?,?,?,?)",
              (time.time(), actor, action, target, detail))


def descendants(c, uid: int) -> list[int]:
    rows = c.execute(
        """WITH RECURSIVE t(id) AS (SELECT id FROM users WHERE parent_id=?
           UNION ALL SELECT u.id FROM users u JOIN t ON u.parent_id=t.id) SELECT id FROM t""",
        (uid,),
    ).fetchall()
    return [r["id"] for r in rows]


def get_user(c, uid: int):
    u = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        raise HTTPException(404, "用户不存在")
    return u


def user_out(c, u) -> dict:
    now = time.time()
    exp = u["expires_at"]
    parent = c.execute("SELECT username FROM users WHERE id=?", (u["parent_id"],)).fetchone() if u["parent_id"] else None
    d = {k: u[k] for k in ("id", "username", "role", "parent_id", "expires_at", "banned", "ban_reason",
                           "user_quota", "admin_quota", "note", "created_at", "last_login", "last_device")}
    d["parent"] = parent["username"] if parent else None
    d["days_left"] = None if exp is None else round((exp - now) / DAY, 2)
    d["expired"] = exp is not None and exp < now
    if u["role"] != "user":
        d["used_users"] = c.execute("SELECT COUNT(*) FROM users WHERE parent_id=?", (u["id"],)).fetchone()[0]
        d["used_admins"] = c.execute("SELECT COUNT(*) FROM users WHERE parent_id=? AND role='admin'",
                                     (u["id"],)).fetchone()[0]
    return d


def new_token(c, uid: int, kind: str, ttl: int) -> str:
    tok = secrets.token_urlsafe(32)
    c.execute("DELETE FROM sessions WHERE expires_at<?", (time.time(),))
    c.execute("INSERT INTO sessions VALUES(?,?,?,?)", (tok, uid, kind, time.time() + ttl))
    return tok


def err(status: int, code: str, message: str, **extra):
    raise HTTPException(status, {"code": code, "message": message, **extra})


def check_usable(c, u):
    """客户端可用性校验：封禁 / 到期。"""
    if u["banned"]:
        err(403, "banned", f"账号已被封禁{('：' + u['ban_reason']) if u['ban_reason'] else ''}")
    if u["expires_at"] is not None and u["expires_at"] < time.time():
        err(403, "expired", "账号授权已到期", expires_at=u["expires_at"],
            renew_message=setting(c, "renew_message"))


def session_user(c, authorization: Optional[str], kind: str):
    if not authorization or not authorization.startswith("Bearer "):
        err(401, "unauthorized", "未登录")
    s = c.execute("SELECT * FROM sessions WHERE token=? AND kind=?", (authorization[7:], kind)).fetchone()
    if not s or s["expires_at"] < time.time():
        err(401, "unauthorized", "登录已失效，请重新登录")
    u = c.execute("SELECT * FROM users WHERE id=?", (s["user_id"],)).fetchone()
    if not u:
        err(401, "unauthorized", "账号已被删除")
    return u


# ───────────────────────── 客户端 API ─────────────────────────
class LoginIn(BaseModel):
    username: str
    password: str
    device: str = ""


def client_payload(c, u, token=None):
    d = {"user": {"username": u["username"], "role": u["role"], "expires_at": u["expires_at"],
                  "days_left": None if u["expires_at"] is None else round((u["expires_at"] - time.time()) / DAY, 2)},
         "renew_message": setting(c, "renew_message")}
    if token:
        d["token"] = token
    return d


@app.post("/api/client/login")
def client_login(body: LoginIn):
    with db() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
        if not u or not verify_pw(body.password, u["password_hash"]):
            err(401, "invalid", "账号或密码错误")
        check_usable(c, u)
        c.execute("UPDATE users SET last_login=?, last_device=? WHERE id=?",
                  (time.time(), body.device[:120], u["id"]))
        tok = new_token(c, u["id"], "client", CLIENT_TOKEN_TTL)
        return client_payload(c, u, tok)


@app.get("/api/client/status")
def client_status(authorization: Optional[str] = Header(None)):
    with db() as c:
        u = session_user(c, authorization, "client")
        check_usable(c, u)
        return client_payload(c, u)


# ───────────────────────── 管理端 API ─────────────────────────
def current_admin(authorization: Optional[str] = Header(None)):
    with db() as c:
        u = session_user(c, authorization, "admin")
        if u["role"] not in ("super", "admin"):
            err(403, "forbidden", "无管理权限")
        if u["role"] == "admin":
            check_usable(c, u)
        return dict(u)


def ensure_manageable(c, actor: dict, target) -> None:
    if target["id"] == actor["id"]:
        raise HTTPException(400, "不能操作自己")
    if target["role"] == "super":
        raise HTTPException(403, "不能操作超级管理员")
    if actor["role"] != "super" and target["id"] not in descendants(c, actor["id"]):
        raise HTTPException(403, "只能管理自己名下的用户")


def cap_expiry(actor: dict, exp: Optional[float]) -> Optional[float]:
    """非超管授予的有效期不能超过自身有效期。"""
    if actor["role"] == "super" or actor["expires_at"] is None:
        return exp
    if exp is None or exp > actor["expires_at"]:
        raise HTTPException(400, "授予的有效期不能超过您自身的有效期")
    return exp


def check_quota_values(actor: dict, uq: int, aq: int):
    if actor["role"] == "super":
        return
    if (actor["user_quota"] != -1 and (uq == -1 or uq > actor["user_quota"])) or \
       (actor["admin_quota"] != -1 and (aq == -1 or aq > actor["admin_quota"])):
        raise HTTPException(400, "下级的授权人数上限不能超过您自己的上限")


@app.post("/api/admin/login")
def admin_login(body: LoginIn):
    with db() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
        if not u or not verify_pw(body.password, u["password_hash"]):
            err(401, "invalid", "账号或密码错误")
        if u["role"] not in ("super", "admin"):
            err(403, "forbidden", "该账号没有管理权限")
        if u["role"] == "admin":
            check_usable(c, u)
        tok = new_token(c, u["id"], "admin", ADMIN_TOKEN_TTL)
        log(c, u["username"], "admin_login")
        return {"token": tok, "user": user_out(c, u)}


@app.get("/api/admin/me")
def me(actor=Depends(current_admin)):
    with db() as c:
        return {"user": user_out(c, get_user(c, actor["id"])), "renew_message": setting(c, "renew_message")}


@app.get("/api/admin/users")
def list_users(actor=Depends(current_admin)):
    with db() as c:
        if actor["role"] == "super":
            rows = c.execute("SELECT * FROM users WHERE id<>? ORDER BY id DESC", (actor["id"],)).fetchall()
        else:
            ids = descendants(c, actor["id"])
            rows = [get_user(c, i) for i in sorted(ids, reverse=True)]
        return [user_out(c, r) for r in rows]


class CreateIn(BaseModel):
    username: str = Field(min_length=2, max_length=32)
    password: str = Field(min_length=4, max_length=64)
    days: Optional[float] = 30  # None = 永久
    note: str = ""


@app.post("/api/admin/users")
def create_user(body: CreateIn, actor=Depends(current_admin)):
    with db() as c:
        if actor["role"] != "super" and actor["user_quota"] != -1:
            used = c.execute("SELECT COUNT(*) FROM users WHERE parent_id=?", (actor["id"],)).fetchone()[0]
            if used >= actor["user_quota"]:
                raise HTTPException(400, f"已达到授权人数上限（{actor['user_quota']}）")
        if c.execute("SELECT 1 FROM users WHERE username=?", (body.username,)).fetchone():
            raise HTTPException(400, "用户名已存在")
        exp = cap_expiry(actor, None if body.days is None else time.time() + body.days * DAY)
        c.execute("INSERT INTO users(username,password_hash,role,parent_id,expires_at,note,created_at)"
                  " VALUES(?,?,?,?,?,?,?)",
                  (body.username, hash_pw(body.password), "user", actor["id"], exp, body.note, time.time()))
        log(c, actor["username"], "create", body.username, f"days={body.days}")
        return {"ok": True}


class UpdateIn(BaseModel):
    password: Optional[str] = None
    expires_at: Optional[float] = None
    permanent: bool = False
    note: Optional[str] = None
    user_quota: Optional[int] = None
    admin_quota: Optional[int] = None


@app.patch("/api/admin/users/{uid}")
def update_user(uid: int, body: UpdateIn, actor=Depends(current_admin)):
    with db() as c:
        t = get_user(c, uid)
        ensure_manageable(c, actor, t)
        if body.password:
            c.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_pw(body.password), uid))
            c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        if body.permanent or body.expires_at is not None:
            exp = cap_expiry(actor, None if body.permanent else body.expires_at)
            c.execute("UPDATE users SET expires_at=? WHERE id=?", (exp, uid))
        if body.note is not None:
            c.execute("UPDATE users SET note=? WHERE id=?", (body.note, uid))
        if body.user_quota is not None or body.admin_quota is not None:
            if t["role"] != "admin":
                raise HTTPException(400, "只有管理层账号才有授权人数上限")
            uq = t["user_quota"] if body.user_quota is None else body.user_quota
            aq = t["admin_quota"] if body.admin_quota is None else body.admin_quota
            check_quota_values(actor, uq, aq)
            c.execute("UPDATE users SET user_quota=?, admin_quota=? WHERE id=?", (uq, aq, uid))
        log(c, actor["username"], "update", t["username"], body.model_dump_json(exclude={"password"}))
        return user_out(c, get_user(c, uid))


class RenewIn(BaseModel):
    days: float


@app.post("/api/admin/users/{uid}/renew")
def renew(uid: int, body: RenewIn, actor=Depends(current_admin)):
    with db() as c:
        t = get_user(c, uid)
        ensure_manageable(c, actor, t)
        if t["expires_at"] is None:
            raise HTTPException(400, "该账号已是永久授权")
        base = max(t["expires_at"], time.time())
        exp = cap_expiry(actor, base + body.days * DAY)
        c.execute("UPDATE users SET expires_at=? WHERE id=?", (exp, uid))
        log(c, actor["username"], "renew", t["username"], f"+{body.days}d")
        return user_out(c, get_user(c, uid))


class BanIn(BaseModel):
    reason: str = ""
    cascade: bool = True


@app.post("/api/admin/users/{uid}/ban")
def ban(uid: int, body: BanIn, actor=Depends(current_admin)):
    with db() as c:
        t = get_user(c, uid)
        ensure_manageable(c, actor, t)
        ids = [uid] + (descendants(c, uid) if body.cascade else [])
        q = ",".join("?" * len(ids))
        c.execute(f"UPDATE users SET banned=1, ban_reason=? WHERE id IN ({q})", (body.reason, *ids))
        c.execute(f"DELETE FROM sessions WHERE user_id IN ({q})", ids)
        log(c, actor["username"], "ban", t["username"], f"cascade={body.cascade} count={len(ids)} {body.reason}")
        return {"ok": True, "count": len(ids)}


@app.post("/api/admin/users/{uid}/unban")
def unban(uid: int, body: BanIn, actor=Depends(current_admin)):
    with db() as c:
        t = get_user(c, uid)
        ensure_manageable(c, actor, t)
        ids = [uid] + (descendants(c, uid) if body.cascade else [])
        q = ",".join("?" * len(ids))
        c.execute(f"UPDATE users SET banned=0, ban_reason='' WHERE id IN ({q})", ids)
        log(c, actor["username"], "unban", t["username"], f"cascade={body.cascade} count={len(ids)}")
        return {"ok": True, "count": len(ids)}


class PromoteIn(BaseModel):
    user_quota: int = 10
    admin_quota: int = 0


@app.post("/api/admin/users/{uid}/promote")
def promote(uid: int, body: PromoteIn, actor=Depends(current_admin)):
    with db() as c:
        t = get_user(c, uid)
        ensure_manageable(c, actor, t)
        if t["role"] != "user":
            raise HTTPException(400, "该账号已是管理层")
        if actor["role"] != "super":
            if actor["admin_quota"] != -1:
                used = c.execute("SELECT COUNT(*) FROM users WHERE parent_id=? AND role='admin'",
                                 (actor["id"],)).fetchone()[0]
                if used >= actor["admin_quota"]:
                    raise HTTPException(400, f"已达到可提权人数上限（{actor['admin_quota']}）")
            if t["parent_id"] != actor["id"]:
                raise HTTPException(403, "只能对自己直属的用户提权")
        check_quota_values(actor, body.user_quota, body.admin_quota)
        c.execute("UPDATE users SET role='admin', user_quota=?, admin_quota=? WHERE id=?",
                  (body.user_quota, body.admin_quota, uid))
        log(c, actor["username"], "promote", t["username"], f"uq={body.user_quota} aq={body.admin_quota}")
        return user_out(c, get_user(c, uid))


@app.post("/api/admin/users/{uid}/demote")
def demote(uid: int, actor=Depends(current_admin)):
    with db() as c:
        t = get_user(c, uid)
        ensure_manageable(c, actor, t)
        if t["role"] != "admin":
            raise HTTPException(400, "该账号不是管理层")
        # 下属用户挂回其上级
        c.execute("UPDATE users SET parent_id=? WHERE parent_id=?", (t["parent_id"], uid))
        c.execute("UPDATE users SET role='user', user_quota=0, admin_quota=0 WHERE id=?", (uid,))
        c.execute("DELETE FROM sessions WHERE user_id=? AND kind='admin'", (uid,))
        log(c, actor["username"], "demote", t["username"])
        return user_out(c, get_user(c, uid))


@app.delete("/api/admin/users/{uid}")
def delete_user(uid: int, actor=Depends(current_admin)):
    with db() as c:
        t = get_user(c, uid)
        ensure_manageable(c, actor, t)
        c.execute("UPDATE users SET parent_id=? WHERE parent_id=?", (t["parent_id"], uid))
        c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        c.execute("DELETE FROM users WHERE id=?", (uid,))
        log(c, actor["username"], "delete", t["username"])
        return {"ok": True}


class SettingsIn(BaseModel):
    renew_message: str


@app.put("/api/admin/settings")
def put_settings(body: SettingsIn, actor=Depends(current_admin)):
    if actor["role"] != "super":
        raise HTTPException(403, "仅超级管理员可修改")
    with db() as c:
        c.execute("UPDATE settings SET v=? WHERE k='renew_message'", (body.renew_message,))
        return {"ok": True}


class PwIn(BaseModel):
    old_password: str
    new_password: str = Field(min_length=4)


@app.post("/api/admin/password")
def change_pw(body: PwIn, actor=Depends(current_admin)):
    with db() as c:
        if not verify_pw(body.old_password, actor["password_hash"]):
            raise HTTPException(400, "原密码错误")
        c.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_pw(body.new_password), actor["id"]))
        return {"ok": True}


@app.get("/api/admin/logs")
def get_logs(actor=Depends(current_admin)):
    with db() as c:
        if actor["role"] == "super":
            rows = c.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 300").fetchall()
        else:
            rows = c.execute("SELECT * FROM logs WHERE actor=? ORDER BY id DESC LIMIT 300",
                             (actor["username"],)).fetchall()
        return [dict(r) for r in rows]


# ───────────────────────── 前端 ─────────────────────────
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
@app.get("/admin")
def index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))

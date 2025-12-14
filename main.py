# backend/main.py
import os
import pyotp

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.sessions import SessionMiddleware

from authlib.integrations.starlette_client import OAuth

from store import get_user, create_user_local, create_or_update_user_sso
from auth import hash_password, verify_password, create_token, decode_token

app = FastAPI(title="Auth Backend API")

from dotenv import dotenv_values

config = dotenv_values(".env") 

# ---- Config (env) ----
FRONTEND_URL = config.get("FRONTEND_URL", "http://127.0.0.1:5500")  # где откроется index.html
SESSION_SECRET = config.get("SESSION_SECRET", "CHANGE_ME_SESSION_SECRET")

GOOGLE_CLIENT_ID = config.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = config.get("GOOGLE_CLIENT_SECRET", "")

COOKIE_NAME = "access_token"

# ---- CORS (frontend -> backend with cookies) ----
app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_URL],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---- Session middleware for OAuth state/nonce ----
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET)

# ---- OAuth (Google OIDC) ----
oauth = OAuth()
if GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET:
    oauth.register(
        name="google",
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )

def set_auth_cookie(resp: JSONResponse | RedirectResponse, token: str):
    resp.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=False,  # в проде True (HTTPS)
        path="/",
    )

def clear_auth_cookie(resp: JSONResponse | RedirectResponse):
    resp.delete_cookie(COOKIE_NAME, path="/")

def current_user_from_cookie(request: Request):
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    username = decode_token(token)
    if not username:
        return None
    return get_user(username)

# -------------------------
# API endpoints
# -------------------------

@app.post("/api/register")
async def api_register(payload: dict):
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""

    if not username or not password:
        raise HTTPException(400, "Заполни username и password")
    if len(username) < 3:
        raise HTTPException(400, "Username слишком короткий (>= 3)")
    if len(password) < 8:
        raise HTTPException(400, "Пароль слишком короткий (>= 8)")

    if get_user(username):
        raise HTTPException(409, "Пользователь уже существует")

    secret = pyotp.random_base32()
    create_user_local(username=username, password_hash=hash_password(password), totp_secret=secret)

    uri = pyotp.TOTP(secret).provisioning_uri(username, issuer_name="AuthWebApp")
    return {"ok": True, "totp_secret": secret, "otpauth_uri": uri}

@app.post("/api/login")
async def api_login(payload: dict):
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""

    user = get_user(username)
    if not user:
        raise HTTPException(401, "Пользователь не найден")
    if user.get("password") is None:
        raise HTTPException(400, "Этот аккаунт создан через SSO. Войди через SSO.")
    if not verify_password(password, user["password"]):
        raise HTTPException(401, "Неверный пароль")

    # Если у пользователя включён TOTP — просим OTP
    if user.get("totp"):
        return {"ok": True, "next": "totp"}

    # иначе сразу выдаём токен
    token = create_token(username)
    resp = JSONResponse({"ok": True, "next": "done"})
    set_auth_cookie(resp, token)
    return resp

@app.post("/api/totp")
async def api_totp(payload: dict):
    username = (payload.get("username") or "").strip()
    code = (payload.get("code") or "").strip()

    user = get_user(username)
    if not user:
        raise HTTPException(401, "Пользователь не найден")
    if not user.get("totp"):
        raise HTTPException(400, "У пользователя не включен TOTP")

    totp = pyotp.TOTP(user["totp"])
    if not totp.verify(code, valid_window=1):
        raise HTTPException(401, "Неверный OTP-код")

    token = create_token(username)
    resp = JSONResponse({"ok": True})
    set_auth_cookie(resp, token)
    return resp

@app.get("/api/me")
async def api_me(request: Request):
    user = current_user_from_cookie(request)
    if not user:
        raise HTTPException(401, "Не авторизован")
    return {"username": user["username"], "email": user.get("email"), "sso_provider": user.get("sso_provider")}

@app.post("/api/logout")
async def api_logout():
    resp = JSONResponse({"ok": True})
    clear_auth_cookie(resp)
    return resp

# -------------------------
# SSO: Google OIDC
# -------------------------

@app.get("/api/sso/google")
async def sso_google(request: Request):
    if "google" not in oauth._clients:
        raise HTTPException(500, "Google SSO не настроен (нет GOOGLE_CLIENT_ID/SECRET)")

    redirect_uri = request.url_for("sso_google_callback")
    return await oauth.google.authorize_redirect(request, redirect_uri)

@app.get("/api/sso/google/callback")
async def sso_google_callback(request: Request):
    if "google" not in oauth._clients:
        raise HTTPException(500, "Google SSO не настроен")

    token = await oauth.google.authorize_access_token(request)
    userinfo = token.get("userinfo")
    if not userinfo:
        # иногда надо распарсить id_token
        userinfo = await oauth.google.parse_id_token(request, token)

    email = userinfo.get("email")
    if not email:
        raise HTTPException(400, "SSO не вернул email")

    username_hint = (userinfo.get("given_name") or userinfo.get("name") or "user").lower().replace(" ", "")
    user = create_or_update_user_sso(provider="google", email=email, username_hint=username_hint)

    jwt_token = create_token(user["username"])
    resp = RedirectResponse(url=f"{FRONTEND_URL}/#dashboard", status_code=302)
    set_auth_cookie(resp, jwt_token)
    return resp
"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execSync } = require("node:child_process");

const BASE = process.env.BASE_URL || "http://127.0.0.1:4000";
const ROOT = path.resolve(__dirname, "..", "..");

class Jar {
    constructor() { this.c = {}; }
    update(res) {
        for (const sc of res.headers.getSetCookie()) {
            const [pair] = sc.split(";");
            const i = pair.indexOf("=");
            this.c[pair.slice(0, i)] = pair.slice(i + 1);
        }
    }
    header() { return Object.entries(this.c).map(([k, v]) => `${k}=${v}`).join("; "); }
}

async function req(jar, url, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (jar && jar.header()) headers.cookie = jar.header();
    const res = await fetch(BASE + url, { redirect: "manual", ...opts, headers });
    if (jar) jar.update(res);
    return res;
}

function csrfFrom(html) {
    const m = html.match(/name="_csrf" value="([^"]*)"/);
    return m ? m[1] : "";
}

function sessionCookie(jar) {
    const name = Object.keys(jar.c).find(k => /sid|session/i.test(k));
    return name ? `${name}=${jar.c[name]}` : "";
}

async function login(jar, user = "user1", pass = "User1_123") {
    const page = await (await req(jar, "/login")).text();
    const body = new URLSearchParams({ userName: user, password: pass, _csrf: csrfFrom(page) });
    return req(jar, "/login", { method: "POST", body,
        headers: { "content-type": "application/x-www-form-urlencoded" } });
}

function docker(cmd) {
    return execSync(`docker compose ${cmd}`, { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

test("У1: відповіді містять заголовки безпеки (CSP, X-Frame-Options, nosniff, HSTS, no-store)", async () => {
    const res = await req(null, "/login");
    const h = res.headers;
    assert.ok(h.get("content-security-policy"), "немає Content-Security-Policy");
    assert.match(h.get("content-security-policy"), /frame-ancestors 'none'/);
    assert.equal(h.get("x-frame-options"), "DENY");
    assert.equal(h.get("x-content-type-options"), "nosniff");
    assert.ok(h.get("strict-transport-security"), "немає Strict-Transport-Security");
    assert.match(h.get("cache-control") || "", /no-store/);
});

test("У2: заголовок X-Powered-By не розкриває технологію сервера", async () => {
    const res = await req(null, "/login");
    assert.equal(res.headers.get("x-powered-by"), null);
});

test("У3: сторінка помилки не розкриває тип і текст винятку", async () => {
    const res = await req(null, "/login", { method: "POST", body: "{bad",
        headers: { "content-type": "application/json" } });
    const html = await res.text();
    assert.ok(res.status >= 400);
    assert.doesNotMatch(html, /SyntaxError|Unexpected token|at .*\.js:\d+/);
});

test("У4: секрети не зберігаються в коді, приватний ключ видалено з репозиторію", () => {
    const all = fs.readFileSync(path.join(ROOT, "config/env/all.js"), "utf8");
    assert.doesNotMatch(all, /session_cookie_secret_key_here|a_secure_key_for_crypto_here/);
    for (const f of ["config/env/development.js", "config/env/test.js"]) {
        assert.doesNotMatch(fs.readFileSync(path.join(ROOT, f), "utf8"), /v9dn0balpqas1pcc281tn5ood1/);
    }
    assert.equal(fs.existsSync(path.join(ROOT, "artifacts/cert/server.key")), false);
});

test("У4: конфігурація з секретами не виводиться в журнал контейнера", () => {
    const logs = docker("logs --no-color web");
    assert.doesNotMatch(logs, /(cookieSecret|cryptoKey|zapApiKey):\s*'/);
    const envFile = path.join(ROOT, ".env");
    if (fs.existsSync(envFile)) {
        for (const line of fs.readFileSync(envFile, "utf8").split(/\r?\n/)) {
            const [k, v] = line.split("=");
            if (/SECRET|KEY|PASSWORD/.test(k || "") && v) assert.ok(!logs.includes(v), `значення ${k} є в журналі`);
        }
    }
});

test("У5: cookie сесії має нестандартну назву, HttpOnly, SameSite=Strict і обмежений строк дії", async () => {
    const res = await req(null, "/login");
    const sc = res.headers.getSetCookie().find(c => /sid|session/i.test(c)) || "";
    assert.ok(sc, "cookie сесії не встановлено");
    assert.doesNotMatch(sc, /^connect\.sid=/);
    assert.match(sc, /HttpOnly/i);
    assert.match(sc, /SameSite=Strict/i);
    assert.match(sc, /Expires=|Max-Age=/i);
});

test("У5: після входу ідентифікатор сесії змінюється (захист від фіксації сесії)", async () => {
    const jar = new Jar();
    await req(jar, "/login");
    const before = sessionCookie(jar);
    const res = await login(jar);
    assert.equal(res.status, 302);
    assert.equal(res.headers.get("location"), "/dashboard");
    const after = sessionCookie(jar);
    assert.notEqual(before, after, "ідентифікатор сесії не змінився після входу");
    const old = await fetch(BASE + "/dashboard", { redirect: "manual", headers: { cookie: before } });
    assert.equal(old.status, 302);
});

test("У6: запит, що змінює стан, без CSRF-токена відхиляється", async () => {
    const jar = new Jar();
    await login(jar);
    const body = new URLSearchParams({ firstName: "John", lastName: "Doe", bankAcc: "CSRF-ATTACK" });
    const res = await req(jar, "/profile", { method: "POST", body,
        headers: { "content-type": "application/x-www-form-urlencoded" } });
    assert.equal(res.status, 403);
    const profile = await (await req(jar, "/profile")).text();
    assert.doesNotMatch(profile, /CSRF-ATTACK/);
});

test("У6: легітимна форма з CSRF-токеном приймається", async () => {
    const jar = new Jar();
    await login(jar);
    const page = await (await req(jar, "/memos")).text();
    const token = csrfFrom(page);
    assert.ok(token, "у формі немає CSRF-токена");
    const res = await req(jar, "/memos", { method: "POST",
        body: new URLSearchParams({ memo: "regression", _csrf: token }),
        headers: { "content-type": "application/x-www-form-urlencoded" } });
    assert.ok(res.status === 200 || res.status === 302, `статус ${res.status}`);
});

test("У7: MongoDB не приймає підключення без облікових даних", () => {
    const js = "require('mongodb').MongoClient.connect('mongodb://mongo:27017/nodegoat'," +
        "(e,db)=>{if(e){console.log('CONNECT_ERR');process.exit(0)}" +
        "db.collection('users').count((e2,n)=>{console.log(e2?'DENIED':'OPEN '+n);process.exit(0)})})";
    const out = docker(`exec -T web node -e "${js}"`);
    assert.match(out, /DENIED|CONNECT_ERR/);
});

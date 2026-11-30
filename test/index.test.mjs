import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";

const SECRET = "secreto-de-pruebas-con-mas-de-32-bytes!!";
process.env.JWT_SECRET = SECRET;
const { handler } = await import("../index.mjs");

const b64 = (o) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");

function firmar(header, claims, secret = SECRET) {
  const base = `${b64(header)}.${b64(claims)}`;
  return `${base}.${createHmac("sha256", secret).update(base).digest("base64url")}`;
}

const ahora = () => Math.floor(Date.now() / 1000);
const claimsOk = (extra = {}) => ({ iss: "ms-usuarios", sub: "7", email: "a@b.cl", rol: "ADMIN", iat: ahora(), exp: ahora() + 3600, ...extra });
const evento = (auth, nombre = "authorization") => ({ headers: auth === undefined ? {} : { [nombre]: auth } });

test("token valido autoriza y entrega contexto", async () => {
  const r = await handler(evento(`Bearer ${firmar({ alg: "HS256", typ: "JWT" }, claimsOk())}`));
  assert.deepEqual(r, { isAuthorized: true, context: { userId: "7", rol: "ADMIN" } });
});

test("token vencido se rechaza", async () => {
  const t = firmar({ alg: "HS256" }, claimsOk({ exp: ahora() - 10 }));
  assert.equal((await handler(evento(`Bearer ${t}`))).isAuthorized, false);
});

test("firma alterada se rechaza", async () => {
  const t = firmar({ alg: "HS256" }, claimsOk());
  const [h, , s] = t.split(".");
  const alterado = `${h}.${b64(claimsOk({ rol: "OPERADOR", sub: "99" }))}.${s}`;
  assert.equal((await handler(evento(`Bearer ${alterado}`))).isAuthorized, false);
});

test("firma con otro secreto se rechaza", async () => {
  const t = firmar({ alg: "HS256" }, claimsOk(), "otro-secreto-distinto-de-32-bytes-o-mas!!");
  assert.equal((await handler(evento(`Bearer ${t}`))).isAuthorized, false);
});

test("alg=none se rechaza", async () => {
  const t = `${b64({ alg: "none", typ: "JWT" })}.${b64(claimsOk())}.`;
  assert.equal((await handler(evento(`Bearer ${t}`))).isAuthorized, false);
});

test("alg distinto de HS256 se rechaza aunque la firma coincida", async () => {
  const base = `${b64({ alg: "HS512" })}.${b64(claimsOk())}`;
  const t = `${base}.${createHmac("sha256", SECRET).update(base).digest("base64url")}`;
  assert.equal((await handler(evento(`Bearer ${t}`))).isAuthorized, false);
});

test("iss incorrecto se rechaza", async () => {
  const t = firmar({ alg: "HS256" }, claimsOk({ iss: "otro" }));
  assert.equal((await handler(evento(`Bearer ${t}`))).isAuthorized, false);
});

test("sin cabecera Authorization se rechaza", async () => {
  assert.equal((await handler(evento(undefined))).isAuthorized, false);
  assert.equal((await handler({})).isAuthorized, false);
});

test("esquema Bearer sin distinguir mayusculas y cabecera en cualquier caso", async () => {
  const t = firmar({ alg: "HS256" }, claimsOk());
  assert.equal((await handler(evento(`bEaReR ${t}`))).isAuthorized, true);
  assert.equal((await handler(evento(`BEARER ${t}`, "Authorization"))).isAuthorized, true);
});

test("esquema distinto de Bearer se rechaza", async () => {
  const t = firmar({ alg: "HS256" }, claimsOk());
  assert.equal((await handler(evento(`Basic ${t}`))).isAuthorized, false);
});

test("faltan sub o rol se rechaza", async () => {
  const sinSub = firmar({ alg: "HS256" }, claimsOk({ sub: undefined }));
  const sinRol = firmar({ alg: "HS256" }, claimsOk({ rol: undefined }));
  assert.equal((await handler(evento(`Bearer ${sinSub}`))).isAuthorized, false);
  assert.equal((await handler(evento(`Bearer ${sinRol}`))).isAuthorized, false);
});

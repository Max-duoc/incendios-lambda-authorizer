import { createHmac, timingSafeEqual } from "node:crypto";

const ISSUER = "ms-usuarios";
const DENEGADO = { isAuthorized: false };

function b64urlADatos(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  return Buffer.from(s, "base64url");
}

function parseJson(buf) {
  try {
    const v = JSON.parse(buf.toString("utf8"));
    return v && typeof v === "object" && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

function buscarCabecera(headers, nombre) {
  if (!headers) return undefined;
  const clave = Object.keys(headers).find((k) => k.toLowerCase() === nombre);
  return clave ? headers[clave] : undefined;
}

/** Devuelve los claims si el token es valido; si no, null. */
export function verificar(token, secret, ahoraSeg = Math.floor(Date.now() / 1000)) {
  const partes = typeof token === "string" ? token.split(".") : [];
  if (partes.length !== 3) return null;
  const [h, p, s] = partes;
  const cabecera = b64urlADatos(h) && parseJson(b64urlADatos(h));
  if (!cabecera || cabecera.alg !== "HS256") return null;

  const esperada = createHmac("sha256", Buffer.from(secret, "utf8")).update(`${h}.${p}`).digest();
  const recibida = b64urlADatos(s);
  if (!recibida || recibida.length !== esperada.length || !timingSafeEqual(recibida, esperada)) return null;

  const claims = b64urlADatos(p) && parseJson(b64urlADatos(p));
  if (!claims) return null;
  if (claims.iss !== ISSUER) return null;
  if (typeof claims.exp !== "number" || claims.exp <= ahoraSeg) return null;
  if (typeof claims.sub !== "string" || claims.sub === "") return null;
  if (typeof claims.rol !== "string" || claims.rol === "") return null;
  return claims;
}

export const handler = async (event) => {
  const secret = process.env.JWT_SECRET;
  if (!secret || Buffer.byteLength(secret, "utf8") < 32) {
    console.error("JWT_SECRET no configurada o menor a 32 bytes");
    return DENEGADO;
  }
  const auth = buscarCabecera(event?.headers, "authorization");
  const m = typeof auth === "string" ? /^bearer\s+(\S+)\s*$/i.exec(auth) : null;
  if (!m) return DENEGADO;

  const claims = verificar(m[1], secret);
  if (!claims) return DENEGADO;
  return { isAuthorized: true, context: { userId: claims.sub, rol: claims.rol } };
};

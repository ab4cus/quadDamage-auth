// qd-auth — Servicio de cuentas y autenticación de QuadDamage contra e4Coin L1.
//
// La CUENTA DE JUGADOR ES SU DIRECCIÓN e4Coin. Flujo:
//   1. POST /register  { address, signature }   firma del mensaje de registro
//   2. POST /challenge { address }              nonce de un solo uso
//   3. POST /login     { address, challenge, signature }
//        → verifica la firma vía RPC `verifymessage` del nodo e4coind (L1)
//        → emite ticket HMAC-SHA256 de corta vida
//        → escribe el ticket en el spool dir que lee el engine QuadDamage
//   4. GET  /validate?ticket=...                para servicios del lado servidor
//
// Sin dependencias externas (Node >= 20). Implementación de referencia del
// sidecar de F3; la versión de producción (F4) migra a Rust junto al Oracle.
// Diseño: PLAN-UNIFICADO.md §5, whitepaper/04-identidad-gasless.md.

import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// ---------------------------------------------------------------- configuración
const CFG = {
  port: parseInt(process.env.QD_AUTH_PORT ?? "8777", 10),
  // RPC del nodo e4coind (L1). En regtest la cookie vive en <datadir>/regtest/.cookie
  rpcUrl: process.env.E4COIND_RPC_URL ?? "http://127.0.0.1:17839",
  rpcCookieFile: process.env.E4COIND_COOKIE ?? "",
  rpcUser: process.env.E4COIND_RPC_USER ?? "",
  rpcPass: process.env.E4COIND_RPC_PASS ?? "",
  // Spool de tickets que valida el engine (fs_homepath del servidor QuadDamage)
  ticketDir: process.env.QD_TICKET_DIR ?? "./tickets",
  // Secreto HMAC de los tickets (generar uno estable en producción)
  secret: process.env.QD_SECRET ?? crypto.randomBytes(32).toString("hex"),
  ticketTtlSec: parseInt(process.env.QD_TICKET_TTL ?? "3600", 10),
  challengeTtlSec: 120,
  accountsFile: process.env.QD_ACCOUNTS_FILE ?? "./accounts.json",
};

const REGISTER_MSG = (address) => `QuadDamage account registration for ${address}`;

// ---------------------------------------------------------------- estado
/** address -> { gameAccountId, createdAt } */
let accounts = {};
try {
  accounts = JSON.parse(fs.readFileSync(CFG.accountsFile, "utf8"));
} catch { /* primer arranque */ }

/** address -> { challenge, expiresAt } */
const challenges = new Map();

function persistAccounts() {
  fs.writeFileSync(CFG.accountsFile, JSON.stringify(accounts, null, 2));
}

// ---------------------------------------------------------------- RPC e4coind
function rpcAuthHeader() {
  if (CFG.rpcCookieFile) {
    const cookie = fs.readFileSync(CFG.rpcCookieFile, "utf8").trim();
    return "Basic " + Buffer.from(cookie).toString("base64");
  }
  return "Basic " + Buffer.from(`${CFG.rpcUser}:${CFG.rpcPass}`).toString("base64");
}

async function e4coindRpc(method, params = []) {
  const res = await fetch(CFG.rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: rpcAuthHeader() },
    body: JSON.stringify({ jsonrpc: "1.0", id: "qd-auth", method, params }),
  });
  const body = await res.json();
  if (body.error) throw new Error(`e4coind RPC ${method}: ${body.error.message}`);
  return body.result;
}

/// Verifica una firma de mensaje contra una dirección e4Coin (L1).
async function verifyL1Signature(address, signature, message) {
  try {
    return (await e4coindRpc("verifymessage", [address, signature, message])) === true;
  } catch (e) {
    console.error("[qd-auth] verifymessage fallo:", e.message);
    return false;
  }
}

// ---------------------------------------------------------------- tickets
function hmac(data) {
  return crypto.createHmac("sha256", CFG.secret).update(data).digest("hex");
}

/** ticket = base64url(address.exp.rand).firma — validable offline con el secreto */
function issueTicket(address) {
  const exp = Math.floor(Date.now() / 1000) + CFG.ticketTtlSec;
  const payload = `${address}.${exp}.${crypto.randomBytes(8).toString("hex")}`;
  const b64 = Buffer.from(payload).toString("base64url");
  const ticket = `${b64}.${hmac(b64)}`;

  // Spool para el engine: fichero <hash-del-ticket>.ok con la dirección dentro.
  // El engine solo comprueba existencia+frescura (sin crypto ni red en código GPL).
  fs.mkdirSync(CFG.ticketDir, { recursive: true });
  const spoolName = crypto.createHash("sha256").update(ticket).digest("hex").slice(0, 32);
  fs.writeFileSync(path.join(CFG.ticketDir, `${spoolName}.ok`), `${address}\n${exp}\n`);
  return { ticket, spool: spoolName, expiresAt: exp };
}

function validateTicket(ticket) {
  const [b64, sig] = String(ticket).split(".");
  if (!b64 || !sig || hmac(b64) !== sig) return null;
  const [address, expStr] = Buffer.from(b64, "base64url").toString().split(".");
  if (Math.floor(Date.now() / 1000) > parseInt(expStr, 10)) return null;
  return { address, expiresAt: parseInt(expStr, 10) };
}

// Limpieza periódica del spool (tickets caducados)
setInterval(() => {
  try {
    const now = Math.floor(Date.now() / 1000);
    for (const f of fs.readdirSync(CFG.ticketDir)) {
      if (!f.endsWith(".ok")) continue;
      const p = path.join(CFG.ticketDir, f);
      const exp = parseInt(fs.readFileSync(p, "utf8").split("\n")[1] ?? "0", 10);
      if (now > exp) fs.unlinkSync(p);
    }
  } catch { /* spool aún no existe */ }
}, 60_000).unref();

// ---------------------------------------------------------------- HTTP
function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}

async function readJson(req) {
  let data = "";
  for await (const chunk of req) data += chunk;
  return data ? JSON.parse(data) : {};
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    // ------------------------------------------------ registro de cuenta (L1)
    if (req.method === "POST" && url.pathname === "/register") {
      const { address, signature } = await readJson(req);
      if (!address || !signature) return send(res, 400, { error: "address y signature requeridos" });
      if (accounts[address]) return send(res, 409, { error: "cuenta ya existe" });

      const ok = await verifyL1Signature(address, signature, REGISTER_MSG(address));
      if (!ok) return send(res, 401, { error: "firma invalida" });

      // gameAccountId: el identificador que viaja en la hoja de identidad (whitepaper §4.2)
      const gameAccountId = crypto.createHash("sha256").update(`qd:${address}`).digest("hex").slice(0, 16);
      accounts[address] = { gameAccountId, createdAt: new Date().toISOString() };
      persistAccounts();
      console.log(`[qd-auth] cuenta creada: ${address} → ${gameAccountId}`);
      return send(res, 201, { address, gameAccountId, registerMessage: REGISTER_MSG(address) });
    }

    // ------------------------------------------------ challenge de login
    if (req.method === "POST" && url.pathname === "/challenge") {
      const { address } = await readJson(req);
      if (!accounts[address]) return send(res, 404, { error: "cuenta no registrada" });
      const challenge = `QuadDamage login ${crypto.randomBytes(16).toString("hex")}`;
      challenges.set(address, { challenge, expiresAt: Date.now() + CFG.challengeTtlSec * 1000 });
      return send(res, 200, { challenge, ttlSec: CFG.challengeTtlSec });
    }

    // ------------------------------------------------ login → ticket
    if (req.method === "POST" && url.pathname === "/login") {
      const { address, challenge, signature } = await readJson(req);
      const pending = challenges.get(address);
      if (!pending || pending.challenge !== challenge || Date.now() > pending.expiresAt) {
        return send(res, 401, { error: "challenge invalido o caducado" });
      }
      const ok = await verifyL1Signature(address, signature, challenge);
      if (!ok) return send(res, 401, { error: "firma invalida" });

      challenges.delete(address); // un solo uso
      const t = issueTicket(address);
      console.log(`[qd-auth] login OK: ${address} (ticket ${t.spool})`);
      return send(res, 200, { ...t, gameAccountId: accounts[address].gameAccountId });
    }

    // ------------------------------------------------ validación server-side
    if (req.method === "GET" && url.pathname === "/validate") {
      const v = validateTicket(url.searchParams.get("ticket"));
      return v ? send(res, 200, { valid: true, ...v }) : send(res, 401, { valid: false });
    }

    if (req.method === "GET" && url.pathname === "/health") {
      const info = await e4coindRpc("getblockchaininfo").catch(() => null);
      return send(res, info ? 200 : 503, { ok: !!info, chain: info?.chain, blocks: info?.blocks });
    }

    send(res, 404, { error: "not found" });
  } catch (e) {
    console.error("[qd-auth] error:", e.message);
    send(res, 500, { error: "internal" });
  }
});

server.listen(CFG.port, () => {
  console.log(`[qd-auth] escuchando en :${CFG.port} | RPC L1: ${CFG.rpcUrl} | spool: ${CFG.ticketDir}`);
});

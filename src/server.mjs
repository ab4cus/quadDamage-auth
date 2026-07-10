// qd-auth — Servicio de cuentas y autenticación de Quad4Damage contra e4Coin L1.
//
// La CUENTA DE JUGADOR ES SU DIRECCIÓN e4Coin. Flujo:
//   1. POST /register  { address, signature }   firma del mensaje de registro
//   2. POST /challenge { address }              nonce de un solo uso
//   3. POST /login     { address, challenge, signature }
//        → verifica la firma vía RPC `verifymessage` del nodo e4coind (L1)
//        → emite ticket HMAC-SHA256 de corta vida
//        → escribe el ticket en el spool dir que lee el engine Quad4Damage
//   4. GET  /validate?ticket=...                para servicios del lado servidor
//
// Sin dependencias externas (Node >= 20). Implementación de referencia del
// sidecar de F3; la versión de producción (F4) migra a Rust junto al Oracle.
// Diseño: PLAN-UNIFICADO.md §5, whitepaper/04-identidad-gasless.md.

import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { MerkleTree, computeLeaf } from "./identity.mjs";

// ---------------------------------------------------------------- configuración
const CFG = {
  port: parseInt(process.env.QD_AUTH_PORT ?? "8777", 10),
  // RPC del nodo e4coind (L1). En regtest la cookie vive en <datadir>/regtest/.cookie
  rpcUrl: process.env.E4COIND_RPC_URL ?? "http://127.0.0.1:17839",
  rpcCookieFile: process.env.E4COIND_COOKIE ?? "",
  rpcUser: process.env.E4COIND_RPC_USER ?? "",
  rpcPass: process.env.E4COIND_RPC_PASS ?? "",
  // Spool de tickets que valida el engine (fs_homepath del servidor Quad4Damage)
  ticketDir: process.env.QD_TICKET_DIR ?? "./tickets",
  // Secreto HMAC de los tickets (generar uno estable en producción)
  secret: process.env.QD_SECRET ?? crypto.randomBytes(32).toString("hex"),
  ticketTtlSec: parseInt(process.env.QD_TICKET_TTL ?? "3600", 10),
  challengeTtlSec: 120,
  accountsFile: process.env.QD_ACCOUNTS_FILE ?? "./accounts.json",
  // --- identidad Merkle (L2) ---
  l2RpcUrl: process.env.L2_RPC_URL ?? "http://127.0.0.1:8545",
  identityRegistry: process.env.IDENTITY_REGISTRY ?? "",   // dirección del contrato
  federationPk: process.env.FEDERATION_PK ?? "",           // clave que ancla la raíz
  cast: process.env.CAST_BIN ?? "cast",
};

const REGISTER_MSG = (address) => `Quad4Damage account registration for ${address}`;

// ---------------------------------------------------------------- estado
/** address -> { gameAccountId, createdAt, country, leaf, nonce } */
let accounts = {};
try {
  accounts = JSON.parse(fs.readFileSync(CFG.accountsFile, "utf8"));
} catch { /* primer arranque */ }

/** address -> { challenge, expiresAt } */
const challenges = new Map();

// Árbol de identidad reconstruido desde las cuentas persistidas
const identityTree = new MerkleTree(
  Object.values(accounts).map((a) => a.leaf).filter(Boolean)
);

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
      const { address, signature, country } = await readJson(req);
      if (!address || !signature) return send(res, 400, { error: "address y signature requeridos" });
      if (accounts[address]) return send(res, 409, { error: "cuenta ya existe" });

      const ok = await verifyL1Signature(address, signature, REGISTER_MSG(address));
      if (!ok) return send(res, 401, { error: "firma invalida" });

      // gameAccountId: el identificador que viaja en la hoja de identidad (whitepaper §4.2)
      const gameAccountId = crypto.createHash("sha256").update(`qd:${address}`).digest("hex").slice(0, 16);
      const nonce = 0;
      // Hoja de identidad: liga clave ↔ dirección e4Coin ↔ cuenta de juego ↔ país.
      // Se añade al árbol de Merkle; la raíz se ancla en la L2 (sin gas para el usuario).
      const leaf = computeLeaf({ address, gameAccountId, country: country ?? "", nonce });
      identityTree.add(leaf);
      accounts[address] = {
        gameAccountId, nonce, leaf, country: country ?? "",
        createdAt: new Date().toISOString(),
      };
      persistAccounts();
      console.log(`[qd-auth] cuenta+identidad: ${address} → ${gameAccountId} (leaf ${leaf.slice(0, 12)}…)`);
      return send(res, 201, {
        address, gameAccountId, leaf,
        registerMessage: REGISTER_MSG(address),
        note: "identidad añadida al árbol; pide /anchor (federación) para publicarla en L2",
      });
    }

    // ------------------------------------------------ Merkle proof de identidad
    if (req.method === "GET" && url.pathname.startsWith("/proof/")) {
      const address = decodeURIComponent(url.pathname.slice("/proof/".length));
      const acc = accounts[address];
      if (!acc?.leaf) return send(res, 404, { error: "identidad no registrada" });
      return send(res, 200, {
        address, leaf: acc.leaf, gameAccountId: acc.gameAccountId,
        proof: identityTree.proof(acc.leaf), root: identityTree.root(),
      });
    }

    // ------------------------------------------------ identidad de una cuenta
    if (req.method === "GET" && url.pathname.startsWith("/identity/")) {
      const address = decodeURIComponent(url.pathname.slice("/identity/".length));
      const acc = accounts[address];
      if (!acc) return send(res, 404, { error: "cuenta no registrada" });
      return send(res, 200, {
        address, gameAccountId: acc.gameAccountId, country: acc.country,
        leaf: acc.leaf, nonce: acc.nonce,
      });
    }

    // ------------------------------------------------ raíz vigente del árbol
    if (req.method === "GET" && url.pathname === "/root") {
      return send(res, 200, { root: identityTree.root(), leaves: identityTree.leaves.length });
    }

    // ------------------------------------------------ anclar raíz en L2 (federación)
    if (req.method === "POST" && url.pathname === "/anchor") {
      if (!CFG.identityRegistry || !CFG.federationPk) {
        return send(res, 503, { error: "IDENTITY_REGISTRY / FEDERATION_PK no configurados" });
      }
      const root = identityTree.root();
      try {
        execFileSync(CFG.cast, [
          "send", CFG.identityRegistry, "anchorRoot(bytes32)", root,
          "--private-key", CFG.federationPk, "--rpc-url", CFG.l2RpcUrl,
        ], { encoding: "utf8" });
        const epoch = execFileSync(CFG.cast, [
          "call", CFG.identityRegistry, "epoch()(uint64)", "--rpc-url", CFG.l2RpcUrl,
        ], { encoding: "utf8" }).trim().split(/\s+/)[0];
        console.log(`[qd-auth] raíz anclada en L2: ${root} (epoch ${epoch})`);
        return send(res, 200, { anchored: true, root, epoch });
      } catch (e) {
        return send(res, 500, { error: "anchor fallo", detail: e.message });
      }
    }

    // ------------------------------------------------ challenge de login
    if (req.method === "POST" && url.pathname === "/challenge") {
      const { address } = await readJson(req);
      if (!accounts[address]) return send(res, 404, { error: "cuenta no registrada" });
      const challenge = `Quad4Damage login ${crypto.randomBytes(16).toString("hex")}`;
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

// Test end-to-end de qd-auth contra e4coind en regtest.
// Requiere e4coind corriendo (lo arranca el script run-e2e.sh) y las env:
//   E4COIND_COOKIE, E4COIND_RPC_URL, QD_TICKET_DIR
// Flujo probado: crear wallet L1 → firmar registro → cuenta → challenge →
// firmar login → ticket → validar ticket → verificar spool del engine.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert";

const CLI = process.env.E4COIN_CLI; // ruta a e4coin-cli con -regtest -datadir
const DATADIR = process.env.E4COIN_DATADIR;
const AUTH = "http://127.0.0.1:8777";
const TICKET_DIR = process.env.QD_TICKET_DIR ?? "./tickets";

function cli(...args) {
  return execFileSync(CLI, [`-regtest`, `-datadir=${DATADIR}`, ...args], { encoding: "utf8" }).trim();
}

async function api(method, pathName, body) {
  const res = await fetch(AUTH + pathName, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: await res.json() };
}

// 1. Wallet y dirección en la L1
try { cli("createwallet", "qdtest"); } catch { /* ya existe */ }
const address = cli("getnewaddress");
console.log("dirección e4Coin (cuenta):", address);
assert.ok(address.startsWith("y"), "regtest usa prefijo y");

// 2. Registro de cuenta: firmar el mensaje de registro con la clave L1
const regMsg = `Quad4Damage account registration for ${address}`;
const regSig = cli("signmessage", address, regMsg);
let r = await api("POST", "/register", { address, signature: regSig });
console.log("register:", r.status, r.body);
assert.equal(r.status, 201);
const { gameAccountId } = r.body;

// 2b. Registro duplicado debe fallar
r = await api("POST", "/register", { address, signature: regSig });
assert.equal(r.status, 409);

// 3. Challenge
r = await api("POST", "/challenge", { address });
assert.equal(r.status, 200);
const challenge = r.body.challenge;
console.log("challenge:", challenge);

// 4. Login con firma del challenge
const loginSig = cli("signmessage", address, challenge);
r = await api("POST", "/login", { address, challenge, signature: loginSig });
console.log("login:", r.status, { spool: r.body.spool, gameAccountId: r.body.gameAccountId });
assert.equal(r.status, 200);
assert.equal(r.body.gameAccountId, gameAccountId);
const { ticket, spool } = r.body;

// 5. Ticket válido según el servicio
r = await api("GET", `/validate?ticket=${encodeURIComponent(ticket)}`);
assert.equal(r.status, 200);
assert.equal(r.body.address, address);

// 6. El spool que valida el engine existe y contiene la dirección
const spoolFile = path.join(TICKET_DIR, `${spool}.ok`);
const content = fs.readFileSync(spoolFile, "utf8");
assert.ok(content.startsWith(address), "spool contiene la dirección");
console.log("spool del engine:", spoolFile, "OK");

// 7. Firma inválida debe rechazarse
r = await api("POST", "/challenge", { address });
const badSig = cli("signmessage", address, "otro mensaje distinto");
r = await api("POST", "/login", { address, challenge: r.body.challenge, signature: badSig });
assert.equal(r.status, 401);
console.log("firma inválida rechazada: OK");

console.log("\nE2E_OK — cuenta y auth ligadas a la L1 verificadas");

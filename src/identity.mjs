// qd-auth/identity — árbol de Merkle de identidades sin gas.
//
// Cada jugador registrado produce una HOJA que compromete: su clave (pubkeyHash),
// su dirección e4Coin (Hash160 de 20 bytes), su gameAccountId, un nonce y metadata
// (país). La raíz del árbol se ancla en IdentityRegistry.sol (L2). El usuario NUNCA
// paga gas: firma off-chain y verifica su pertenencia con una Merkle proof.
//
// Formato de hoja y verificación compatibles con IdentityRegistry.sol:
//   leaf = keccak256(abi.encode(bytes32 pubkeyHash, address e4coinAddr,
//                               bytes32 gameAccountId, uint64 nonce, bytes32 meta))
//   árbol: pares ordenados + keccak256 (OpenZeppelin MerkleProof.verify)
//
// Hashing y abi-encode vía `cast` (Foundry), como qd-oracle. Sin dependencias npm.

import { execFileSync } from "node:child_process";

const CAST = process.env.CAST_BIN ?? "cast";

function cast(...args) {
  return execFileSync(CAST, args, { encoding: "utf8" }).trim();
}

// ---------------------------------------------------------------- base58 → Hash160
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Decodifica una dirección e4Coin base58check y devuelve el Hash160 (20 bytes hex). */
export function addressToHash160(addr) {
  let n = 0n;
  for (const c of addr) {
    const idx = B58.indexOf(c);
    if (idx < 0) throw new Error(`base58 invalido: ${c}`);
    n = n * 58n + BigInt(idx);
  }
  let bytes = [];
  while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  // padding de ceros iniciales ('1' en base58)
  for (const c of addr) { if (c === "1") bytes.unshift(0); else break; }
  // [version(1) | hash160(20) | checksum(4)]
  const h160 = bytes.slice(1, bytes.length - 4);
  if (h160.length !== 20) throw new Error(`hash160 longitud ${h160.length}`);
  return "0x" + h160.map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** bytes32 desde un string ASCII corto (right-padded), estilo bytes32("MX"). */
function toBytes32Ascii(s) {
  const hex = Buffer.from(s ?? "", "utf8").toString("hex").slice(0, 64);
  return "0x" + hex.padEnd(64, "0");
}

/** gameAccountId (hex de 16 bytes) → bytes32 (right-padded). */
function gameAccountToBytes32(gameAccountId) {
  return "0x" + String(gameAccountId).replace(/^0x/, "").padEnd(64, "0");
}

/** keccak256 de datos hex (delegado a cast). */
function keccak(hex) {
  return cast("keccak", hex);
}

/** Calcula la hoja de identidad (idéntica a IdentityRegistry.computeLeaf). */
export function computeLeaf({ address, gameAccountId, country = "", nonce = 0 }) {
  const pubkeyHash = keccak(Buffer.from(address, "utf8").toString("hex").replace(/^/, "0x"));
  const e4coinAddr = addressToHash160(address);
  const gid = gameAccountToBytes32(gameAccountId);
  const meta = toBytes32Ascii(country);
  const encoded = cast(
    "abi-encode",
    "f(bytes32,address,bytes32,uint64,bytes32)",
    pubkeyHash, e4coinAddr, gid, String(nonce), meta
  );
  return keccak(encoded);
}

// ---------------------------------------------------------------- árbol de Merkle
/** Hash de un par ordenado (OpenZeppelin: keccak de la concatenación ordenada). */
function hashPair(a, b) {
  const [x, y] = a.toLowerCase() < b.toLowerCase() ? [a, b] : [b, a];
  return keccak("0x" + x.replace(/^0x/, "") + y.replace(/^0x/, ""));
}

/**
 * Árbol de Merkle sobre un conjunto de hojas. Compatible con MerkleProof.verify.
 * Mantiene el orden de inserción para pruebas estables por índice de hoja.
 */
export class MerkleTree {
  constructor(leaves = []) {
    this.leaves = [...leaves];
  }

  add(leaf) {
    if (!this.leaves.includes(leaf)) this.leaves.push(leaf);
    return this;
  }

  _layers() {
    if (this.leaves.length === 0) return [[]];
    const layers = [[...this.leaves]];
    while (layers[layers.length - 1].length > 1) {
      const prev = layers[layers.length - 1];
      const next = [];
      for (let i = 0; i < prev.length; i += 2) {
        if (i + 1 === prev.length) next.push(prev[i]); // nodo impar sube tal cual
        else next.push(hashPair(prev[i], prev[i + 1]));
      }
      layers.push(next);
    }
    return layers;
  }

  root() {
    const layers = this._layers();
    const top = layers[layers.length - 1];
    return top.length ? top[0] : "0x" + "0".repeat(64);
  }

  /** Merkle proof (array de hashes hermanos) para una hoja dada. */
  proof(leaf) {
    const layers = this._layers();
    let idx = layers[0].indexOf(leaf);
    if (idx < 0) throw new Error("hoja no encontrada");
    const proof = [];
    for (let l = 0; l < layers.length - 1; l++) {
      const layer = layers[l];
      const pairIdx = idx ^ 1;
      if (pairIdx < layer.length) proof.push(layer[pairIdx]);
      idx = Math.floor(idx / 2);
    }
    return proof;
  }
}

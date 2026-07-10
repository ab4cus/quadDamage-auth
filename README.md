# quad4Damage-auth — login e identidad e4Coin para Quad4Damage

> Repo: github.com/ab4cus/quad4Damage-auth (antes «qd-auth»).

Sidecar que liga las **cuentas de jugador de Quad4Damage a direcciones e4Coin**. La
verificación criptográfica (firma con la clave e4Coin) se hace aquí, consultando al nodo
`e4coind` — **fuera** del binario del motor (GPL), que solo consume un token de capacidad.

> Fase 3 del [PLAN-UNIFICADO](../docs/PLAN-UNIFICADO.md). Implementación de referencia en Node
> (sin dependencias). En Fase 4 se reescribe en Rust junto al Oracle y se sustituye el
> spool por un socket local que además reenvía los eventos económicos.

## La cuenta ES la dirección e4Coin

```
Jugador (wallet e4Coin)                qd-auth                    e4coind (L1)         Quad4Damage server
      │                                   │                            │                      │
      │ 1. signmessage(regMsg) ──────────►│                            │                      │
      │                                   │ 2. verifymessage ─────────►│                      │
      │                                   │◄──────────── true ─────────│                      │
      │◄──── cuenta creada (gameAccountId)│                            │                      │
      │                                   │                            │                      │
      │ 3. POST /challenge ──────────────►│ (nonce de un solo uso)     │                      │
      │ 4. signmessage(challenge) ───────►│ verifymessage ────────────►│                      │
      │◄──── ticket + spoolid ────────────│ escribe spool/<id>.ok      │                      │
      │                                   │                            │                      │
      │ 5. connect  userinfo\e4cticket\<spoolid> ───────────────────────────────────────────►│
      │                                   │              6. SV_E4CAuth_Check lee/consume spool│
      │◄──────────────────────── conectado como e4caddr=<direccion> ───────────────────────── │
```

## Endpoints

| Método | Ruta | Descripción |
|---|---|---|
| POST | `/register` | `{address, signature}` — crea cuenta; firma de `"Quad4Damage account registration for <addr>"` |
| POST | `/challenge` | `{address}` — devuelve un nonce de un solo uso (TTL 120 s) |
| POST | `/login` | `{address, challenge, signature}` — verifica y emite `{ticket, spoolid, gameAccountId}` |
| GET | `/validate?ticket=` | valida un ticket (uso server-side) |
| GET | `/health` | estado del nodo e4coind |

## Ejecutar

```bash
E4COIND_RPC_URL=http://127.0.0.1:7832 \
E4COIND_COOKIE=~/.e4coincore/.cookie \
QD_TICKET_DIR=/ruta/al/fs_homepath/tickets \
QD_SECRET=$(openssl rand -hex 32) \
node src/server.mjs
```

El servidor Quad4Damage debe apuntar `sv_e4cauthDir` al mismo `QD_TICKET_DIR` y activar
`sv_e4cauth 1`.

## Test end-to-end

```bash
bash test/run-e2e.sh   # arranca e4coind regtest + qd-auth + prueba el flujo completo
```

Verifica: creación de cuenta con firma L1, rechazo de duplicados, challenge/login, emisión
de ticket, escritura del spool que consume el engine, y rechazo de firmas inválidas.

## Seguridad

- La firma se valida contra el nodo e4coind (`verifymessage`): **la clave privada nunca
  sale del wallet del jugador**.
- Los challenges y los tickets son de un solo uso (anti-replay) y de corta vida.
- El `spoolid` es `sha256(ticket)` con entropía HMAC: infalsificable por el cliente.
- El engine (GPL) no hace crypto ni red: solo comprueba y consume un fichero local escrito
  por este sidecar de confianza. Aislamiento de licencia y de latencia.

## Licencia

GNU General Public License v2.0 or later (GPL-2.0-or-later) — ver [LICENSE](LICENSE).

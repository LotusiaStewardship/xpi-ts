# Context map

This repository is the Lotus (XPI) wallet SDK: Bitcore-compatible transaction
primitives adapted for Lotus, a signing stack including MuSig2, the LOKAD
protocol layer, and a lotusd RPC client. Four bounded contexts are in use.

## Contexts

| Context    | Responsibility                                                                                                                | Owns                                                                                                                                        |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `bitcore`  | Bitcore-compatible primitives adapted for Lotus: transactions, scripts and the interpreter, addresses, keys, encoding, blocks | `lib/bitcore/` except `crypto/`, `musig2/`, `taproot/musig2.ts`, `transaction/sighash.ts`, `chain.ts`                                       |
| `signing`  | Signatures and signing: ECDSA, Schnorr, MuSig2, and the sighash rules that commit the chain fork id                           | `lib/bitcore/crypto/`, `lib/bitcore/musig2/`, `lib/bitcore/taproot/musig2.ts`, `lib/bitcore/transaction/sighash.ts`, `lib/bitcore/chain.ts` |
| `protocol` | Lotus protocol layers over scripts: LOKAD chunk parsing, RANK transactions and backend data, taproot NFTs                     | `lib/lokad.ts`, `lib/rank/`, `lib/nft.ts`                                                                                                   |
| `client`   | lotusd JSON-RPC client and public utilities                                                                                   | `lib/rpc.ts`, `utils/`, `index.ts`                                                                                                          |

## Relationships

- `signing` depends on `bitcore`: the keys, points, hashes, and scripts it
  signs and verifies.
- `protocol` depends on `bitcore` for script and transaction primitives and on
  `signing` for taproot commitments and hashes.
- `client` is independent of the other contexts; `utils/constants.ts` is a
  shared kernel consumed by `protocol`.

## Open questions

- Whether the four import cycles recorded in `REPO.md` are ever broken
  (address/script, hdprivatekey/hdpublickey, interpreter/transaction,
  rank/constants). Ruled record-only for now.

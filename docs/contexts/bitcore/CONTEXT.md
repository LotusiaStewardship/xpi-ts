# bitcore context contract

## Responsibility

Bitcoin-like transaction primitives adapted for Lotus: transactions, scripts
and their interpreter, addresses, keys, HD wallets, encodings, blocks, and
network parameters. This is the layer every other context builds on.

## Owns

- `lib/bitcore/` except `crypto/`, `musig2/`, `taproot/musig2.ts`,
  `transaction/sighash.ts`, and `chain.ts`

## Invariants

- Serialization round-trips: `X.fromBuffer(X.toBuffer())` preserves state for
  transactions, scripts, and blocks.
- XAddress type 0 carries the full scriptPubKey; bare-hash forms are invalid
  on the network.
- The interpreter enforces Lotus script rules. Consensus semantics are never
  loosened in a refactor.

## Contracts

- Exposes `Transaction`, `Script`, `Interpreter`, address and key classes, and
  encodings through `lib/bitcore/index.ts`.
- Requires `Buffer` from the `buffer/` package as the byte container; public
  APIs take and return `Buffer`.

## Open questions

- The import cycles recorded in `REPO.md` inside this context (address/script,
  hdprivatekey/hdpublickey, interpreter/transaction). Ruled record-only.

# signing context contract

## Responsibility

Key handling and signature production and verification: ECDSA, Schnorr, MuSig2
sessions, and the sighash rules that commit the Lotus chain fork id. This is
the money-path core; a wrong signature rule is a consensus break and a loss of
funds.

## Owns

- `lib/bitcore/crypto/` (ecdsa, schnorr, hash, point, bn, signature, sigtype)
- `lib/bitcore/musig2/` (session, signer) and `lib/bitcore/taproot/musig2.ts`
- `lib/bitcore/transaction/sighash.ts` and `lib/bitcore/chain.ts`

## Invariants

- `CHAIN_FORK_ID` (`0x4c4f54`) is committed by BIP143, `SIGHASH_LOTUS`, and
  taproot signing, with automatic switch at the 2nd Kings boundary and an
  explicit override for regtest and tests.
- MuSig2 is the Lotus adaptation of BIP327: 33-byte compressed public keys and
  challenge hash `Hash(R.x || compressed(Q) || m)`. Every message gets fresh
  nonces; nonce reuse reveals private keys.
- Signature rules are tested against lotusd vectors. Never adjust a rule to
  make a local test pass.

## Contracts

- Consumes keys, points, hashes, and scripts from `bitcore`.
- Exposes signing and verification to `protocol` (taproot commitments and
  hashes) and to wallet consumers through `lib/bitcore/index.ts`.

## Open questions

- None recorded.

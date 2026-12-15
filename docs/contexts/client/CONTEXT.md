# client context contract

## Responsibility

The lotusd JSON-RPC client and the public utility surface: network and
protocol constants, environment handling, string helpers, and wallet helpers.
This is the integration layer wallet applications import first.

## Owns

- `lib/rpc.ts` — lotusd JSON-RPC client (network, block, transaction, mining,
  mempool)
- `utils/` — constants, env, string, wallet
- `index.ts` — the package entry point wiring `rpc`, `Bitcore`, `LOKAD`, and
  utils

## Invariants

- The package entry point resolves through the `exports` map. Node consumes
  the CommonJS build for both `import` and `require`; entry-point changes must
  keep the `node` condition working.
- `utils/constants.ts` protocol constants (OP_RETURN limits, burn minimums,
  BIP44 coin type 10605) are the single source for `protocol` and examples.

## Contracts

- The RPC client consumes `utils/string.ts` helpers; the context is otherwise
  independent of the other contexts.
- Exposes `rpc`, `Bitcore`, `LOKAD`, and utilities to consumers.

## Open questions

- None recorded.

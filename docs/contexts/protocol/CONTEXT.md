# protocol context contract

## Responsibility

The Lotus protocol layers built on script primitives: LOKAD chunk parsing for
RANK, RNKC, and RNKE OP_RETURN payloads, RANK transaction building and backend
indexer data, and taproot NFTs with on-chain metadata commitments.

## Owns

- `lib/lokad.ts` — LOKAD prefix maps and OP_RETURN chunk parsing
- `lib/rank/` — RANK/RNKC opcodes, scripts, transactions, and backend data
- `lib/nft.ts` — taproot NFT creation, transfer, and verification

## Invariants

- A RANK payload is `OP_RETURN <RANK> <sentiment> <profileId> [<postId>
<postHash> [<instanceId>]]`; an RNKC payload is `OP_RETURN <RNKC> <platform>
<profileId> <postId>`.
- OP_RETURN payloads respect `MAX_OP_RETURN_DATA` (220 bytes) and output
  limits; RANK and RNKC burn minimums come from `utils/constants.ts`.
- NFT state is the 32-byte taproot state parameter carrying a SHA256 metadata
  commitment; all NFTs validate metadata through script-path spending.

## Contracts

- Consumes script, transaction, and taproot primitives from `bitcore` and
  hashes and commitments from `signing`.
- Exposes RANK and RNKC structures to the RANK backend indexer data types.

## Open questions

- None recorded.

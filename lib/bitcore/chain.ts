/**
 * Chain identity constants for Lotus
 *
 * Lotus commits every signature to a chain-specific fork id once replay
 * protection is active. The value is implicit in the signature — it is not
 * carried in the transaction — so a signer has to choose the same value the
 * verifying node derives from its script flags.
 *
 * Reference: lotusd/src/script/sighashtype.h (CHAIN_FORK_ID)
 * Reference: lotusd/src/validation.cpp (IsReplayProtectionEnabled)
 */

/**
 * The Lotus chain's fork id, committed by every signature while replay
 * protection is active.
 *
 * A signature made for this value is invalid on any chain using a different
 * fork id, including Napoleon running the stock `0xffdead` transform, and a
 * signature made for another chain is invalid here.
 *
 * Do not change this value without a coordinated hard fork.
 */
export const CHAIN_FORK_ID = 0x4c4f54 // "LOT"

/** `CHAIN_FORK_ID` in hex, for messages and documentation. */
export const CHAIN_FORK_ID_HEX = `0x${CHAIN_FORK_ID.toString(16)}`

/**
 * Mainnet replay-protection activation: the median-time-past threshold at the
 * 2nd Kings boundary, 2026-12-21 20:50 UTC.
 *
 * Reference: lotusd/src/chainparams.cpp (secondKingsActivationTime)
 */
export const REPLAY_PROTECTION_ACTIVATION_TIME = 1797886200

/**
 * Testnet activation, 21 days ahead of mainnet so wallets and nodes can
 * rehearse the boundary.
 */
export const TESTNET_REPLAY_PROTECTION_ACTIVATION_TIME =
  REPLAY_PROTECTION_ACTIVATION_TIME - 21 * 24 * 60 * 60

/**
 * Mainnet split-marker activation: the median-time-past threshold at which
 * lotusd begins requiring the ADR 004 chain anchor in every signature
 * preimage. It rides the same 2nd Kings boundary as replay protection, so
 * the value coincides with {@link REPLAY_PROTECTION_ACTIVATION_TIME}, but
 * the two rules are distinct: a signature can need the fork id while the
 * anchor is not yet required on networks where the instants differ.
 *
 * Reference: lotusd/src/chainparams.cpp (splitMarkerActivationTime)
 */
export const SPLIT_MARKER_ACTIVATION_TIME = 1797886200

/**
 * Testnet split-marker activation, ahead of mainnet so wallets can rehearse
 * the chain-anchor boundary. Note it is NOT the testnet replay-protection
 * instant: testnet activates the fork id 21 days ahead of mainnet but the
 * chain anchor only 12 days ahead, so between the two thresholds testnet
 * signatures must pin the fork id yet stay unanchored.
 */
export const TESTNET_SPLIT_MARKER_ACTIVATION_TIME = 1796849400

/**
 * How long past the activation timestamp the automatic policy waits before
 * signing with the chain fork id.
 *
 * Replay protection switches on when the previous block's median time past
 * reaches the activation timestamp. MTP is the median of the last 11 block
 * timestamps, so on Lotus's 2-minute block spacing it trails wall clock by
 * roughly 12 minutes, and block-production jitter stretches that further.
 * Signing with the new fork id before MTP crosses produces transactions the
 * network rejects; this margin keeps the default policy on the safe side.
 */
export const REPLAY_PROTECTION_ACTIVATION_MARGIN = 30 * 60

/**
 * The only fork ids a Lotus signature can commit to.
 *
 * `0` is the pre-activation value every chain accepts; `CHAIN_FORK_ID` is the
 * post-activation value only Lotus accepts. Any other value verifies on
 * neither side of the split.
 */
export type ForkId = 0 | typeof CHAIN_FORK_ID

/**
 * How a signer chooses its fork id.
 *
 * `'auto'` follows the mainnet activation. A number pins the value, which
 * tests, regtest nodes, testnet callers and anyone who knows the chain's
 * median time past should use; `'auto'` does not know about testnet's earlier
 * activation.
 */
export type ForkIdPolicy = 'auto' | ForkId

/**
 * The fork id implied by a wall-clock time under the automatic policy.
 *
 * @param unixSeconds - Time to evaluate, in seconds since the epoch
 * @param activationTime - MTP activation threshold for the network
 * @returns `CHAIN_FORK_ID` once the activation and safety margin have passed,
 *   otherwise `0`
 */
export function chainForkIdAt(
  unixSeconds: number = Math.floor(Date.now() / 1000),
  activationTime: number = REPLAY_PROTECTION_ACTIVATION_TIME,
): ForkId {
  return unixSeconds >= activationTime + REPLAY_PROTECTION_ACTIVATION_MARGIN
    ? CHAIN_FORK_ID
    : 0
}

/**
 * Resolve a fork id policy to the value a signature must commit to.
 *
 * @param policy - Policy to resolve; `undefined` is treated as `'auto'`
 * @param unixSeconds - Time used by the automatic policy
 * @returns The resolved fork id
 * @throws Error if the policy is a fork id this chain cannot verify
 */
export function resolveForkId(
  policy: ForkIdPolicy | undefined,
  unixSeconds?: number,
): ForkId {
  if (policy === undefined || policy === 'auto') {
    return chainForkIdAt(unixSeconds)
  }

  if (policy === 0 || policy === CHAIN_FORK_ID) {
    return policy
  }

  // Unreachable for typed callers; JavaScript callers can pass any number.
  const invalid = policy as unknown as number
  throw new Error(
    `Invalid Lotus fork id 0x${invalid.toString(16)}: only 0 (pre-activation) ` +
      `and ${CHAIN_FORK_ID_HEX} (${CHAIN_FORK_ID}) verify on this chain`,
  )
}

/**
 * The block height of the ADR 004 chain anchor on mainnet.
 *
 * Reference: lotusd/src/chainparams.cpp (consensus.chainAnchorHeight)
 */
export const MAINNET_CHAIN_ANCHOR_HEIGHT = 1428771

/**
 * The Lotusia mainnet chain anchor (ADR 004, rule 2): the block hash at
 * {@link MAINNET_CHAIN_ANCHOR_HEIGHT}, in display (RPC) order.
 *
 * While the ADR 004 rules are active every signature preimage ends with this
 * hash's 32 raw bytes in internal byte order (the reverse of this display
 * form). Signers hold the anchor as a network constant exactly like the fork
 * id: it is observed from the chain, never guessed from the wall clock, and
 * an offline library cannot know it without being told.
 *
 * Reference: lotusd/src/consensus/chain_anchor.h
 */
export const MAINNET_CHAIN_ANCHOR_HEX =
  '00000000004111e12901565a58cf742179df60679dba1c47696ba0cff0f6927c'

/**
 * The block height of the ADR 004 chain anchor on testnet.
 *
 * Height 1,428,771 does not exist on testnet, so the chain anchor is
 * testnet's genesis block, exactly as the node resolves it from the block
 * index.
 *
 * Reference: lotusd/src/chainparams.cpp (CChainParams::CChainParams,
 * testnet consensus.chainAnchorHeight)
 */
export const TESTNET_CHAIN_ANCHOR_HEIGHT = 0

/**
 * The Lotusia testnet chain anchor (ADR 004, rule 2): the block hash at
 * {@link TESTNET_CHAIN_ANCHOR_HEIGHT} — the testnet genesis block — in
 * display (RPC) order.
 *
 * Reference: lotusd/src/chainparams.cpp (testnet consensus.hashGenesisBlock)
 */
export const TESTNET_CHAIN_ANCHOR_HEX =
  '00000000080a6c9633aae9d24b9acda10d7e6b028e7aa714069798d18ca7bad1'

/**
 * The block height of the ADR 004 chain anchor on regtest.
 *
 * Height 1,428,771 does not exist on regtest either, so the chain anchor is
 * regtest's genesis block, exactly as the node resolves it from the block
 * index.
 *
 * Reference: lotusd/src/chainparams.cpp (regtest consensus.chainAnchorHeight)
 */
export const REGTEST_CHAIN_ANCHOR_HEIGHT = 0

/**
 * The Lotusia regtest chain anchor (ADR 004, rule 2): the block hash at
 * {@link REGTEST_CHAIN_ANCHOR_HEIGHT} — the regtest genesis block — in
 * display (RPC) order.
 *
 * Reference: lotusd/src/chainparams.cpp (regtest consensus.hashGenesisBlock)
 */
export const REGTEST_CHAIN_ANCHOR_HEX =
  '106050de32db2a668422cc34aa0f96d739d4189b8e5d6e763deeca527bba9c9f'

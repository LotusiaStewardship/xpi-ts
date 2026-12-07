/**
 * Main exports for lotus-lib
 * All modules migrated from bitcore-lib-xpi with ESM and BigInt support
 */

// Chain identity and the replay-protection fork id
export {
  CHAIN_FORK_ID,
  CHAIN_FORK_ID_HEX,
  REPLAY_PROTECTION_ACTIVATION_TIME,
  TESTNET_REPLAY_PROTECTION_ACTIVATION_TIME,
  SPLIT_MARKER_ACTIVATION_TIME,
  TESTNET_SPLIT_MARKER_ACTIVATION_TIME,
  REPLAY_PROTECTION_ACTIVATION_MARGIN,
  chainForkIdAt,
  resolveForkId,
  MAINNET_CHAIN_ANCHOR_HEIGHT,
  MAINNET_CHAIN_ANCHOR_HEX,
  TESTNET_CHAIN_ANCHOR_HEIGHT,
  TESTNET_CHAIN_ANCHOR_HEX,
  REGTEST_CHAIN_ANCHOR_HEIGHT,
  REGTEST_CHAIN_ANCHOR_HEX,
  type ForkId,
  type ForkIdPolicy,
} from './chain.js'

// Crypto modules
export { Hash } from './crypto/hash.js'
export { Random } from './crypto/random.js'
export { Point } from './crypto/point.js'
export { Signature } from './crypto/signature.js'
export { ECDSA } from './crypto/ecdsa.js'
export { Schnorr } from './crypto/schnorr.js'
export { BN } from './crypto/bn.js'

// MuSig2 module
export {
  muSig2KeyAgg,
  muSig2NonceGen,
  muSig2NonceAgg,
  muSig2PartialSign,
  muSig2PartialSigVerify,
  muSig2SigAgg,
  muSig2TaggedHash,
  type MuSig2KeyAggContext,
  type MuSig2Nonce,
  type MuSig2AggregatedNonce,
} from './crypto/musig2.js'

// MuSig2 session management
export {
  MuSigSessionManager,
  MuSigSessionPhase,
  type MuSigSession,
} from './musig2/session.js'

// MuSig2 high-level wrapper (simplified API)
export {
  MuSig2Signer,
  createMuSig2Signer,
  type MuSig2SignerConfig,
  type MuSig2PrepareResult,
  type MuSig2SignResult,
  type MuSig2TaprootSignResult,
} from './musig2/signer.js'

// Taproot + MuSig2 integration
export {
  buildMuSig2TaprootKey,
  buildMuSig2TaprootKeyWithScripts,
  signTaprootKeyPathWithMuSig2,
  verifyTaprootKeyPathMuSigPartial,
  isMuSigTaprootOutput,
  createMuSigTaprootAddress,
  type MuSig2TaprootKeyResult,
} from './taproot/musig2.js'

// Sigtype utility functions
export {
  isSchnorrSignature,
  isECDSASignature,
  getSignatureType,
  isValidSignatureLength,
} from './crypto/sigtype.js'

// Key modules
export { PrivateKey } from './privatekey.js'
export { PublicKey } from './publickey.js'
export { HDPrivateKey } from './hdprivatekey.js'
export { HDPublicKey } from './hdpublickey.js'

// Utility modules
export { JSUtil } from './util/js.js'
export { Preconditions } from './util/preconditions.js'
export { Base32 } from './util/base32.js'
export { convertBits } from './util/convertBits.js'
export { BufferUtil, NULL_HASH, EMPTY_BUFFER } from './util/buffer.js'

// Error handling
export { BitcoreError } from './errors.js'

// Encoding modules
export { Base58 } from './encoding/base58.js'
export { Base58Check } from './encoding/base58check.js'
export { BufferReader } from './encoding/bufferreader.js'
export { BufferWriter } from './encoding/bufferwriter.js'
export { Varint } from './encoding/varint.js'

// Network modules
export {
  Network,
  livenet,
  testnet,
  regtest,
  networks,
  defaultNetwork,
  get as getNetwork,
  add as addNetwork,
  remove as removeNetwork,
  Networks,
  type NetworkName,
} from './networks.js'

// Address modules
export { Address } from './address.js'
export { XAddress } from './xaddress.js'

// Script modules
export { Script, ScriptTypes, type ScriptType } from './script.js'
export { Opcode } from './opcode.js'
export { Interpreter } from './script/interpreter/interpreter.js'
export { Chunk } from './script/chunk.js'

// Unit module
export { Unit } from './unit.js'

// Message module
export { Message } from './message.js'

// URI module
export { URI } from './uri.js'

// Transaction components
export {
  Input,
  MultisigInput,
  MultisigScriptHashInput,
  PublicKeyInput,
  PublicKeyHashInput,
  TaprootInput,
  MuSig2TaprootInput,
  Output,
  UnspentOutput,
  sighash,
  sign,
  verify,
  TransactionSignature,
  Transaction,
} from './transaction/index.js'

// Sighash constants
export {
  DEFAULT_SIGN_FLAGS,
  SIGHASH_SINGLE_BUG,
  BITS_64_ON,
  CHAIN_ANCHOR_SIGHASH_REFUSAL,
  chainAnchorRuleRefusesSigHash,
  chainAnchorToInternal,
} from './transaction/sighash.js'

// Split marker constants (ADR 004, rule 1)
export {
  SPLIT_MARKER_SATOSHIS,
  SPLIT_MARKER_SCRIPT_HEX,
  isSplitMarkerScriptBuffer,
} from './transaction/output.js'

// Taproot modules
export {
  // functions
  applyTweakToPublicKey,
  buildKeyPathTaproot,
  buildPayToTaproot,
  buildScriptPathTaproot,
  buildTapTree,
  calculateTapBranch,
  calculateTapLeaf,
  calculateTapTweak,
  createControlBlock,
  extractTaprootCommitment,
  extractTaprootState,
  isTapLeafNode,
  isTapBranchNode,
  taggedHash,
  tweakPublicKey,
  tweakPrivateKey,
  verifyTaprootCommitment,
  verifyTaprootScriptPath,
  verifyTaprootScriptPathFromControlBlock,
  verifyTaprootSpend,
  // constants
  TAPROOT_LEAF_MASK,
  TAPROOT_LEAF_TAPSCRIPT,
  TAPROOT_CONTROL_BASE_SIZE,
  TAPROOT_CONTROL_NODE_SIZE,
  TAPROOT_CONTROL_MAX_NODE_COUNT,
  TAPROOT_CONTROL_MAX_SIZE,
  TAPROOT_SCRIPTTYPE,
  TAPROOT_INTRO_SIZE,
  TAPROOT_SIGHASH_TYPE,
  TAPROOT_SIZE_WITHOUT_STATE,
  TAPROOT_SIZE_WITH_STATE,
  TAPROOT_ANNEX_TAG,
  // types
  type TapLeafNode,
  type TapBranchNode,
  type TapNode,
  type TapLeaf,
  type TapTreeBuildResult,
  type TaprootVerifyResult,
} from './script/taproot.js'

// Block components
export { Block, BlockHeader, MerkleBlock } from './block/index.js'

// Mnemonic components
export {
  type MnemonicInput,
  Mnemonic,
  MnemonicError,
  pbkdf2,
  Words,
} from './mnemonic/index.js'

// TypeScript type exports
export type {
  InputData,
  InputObject,
  OutputData,
  OutputObject,
  UnspentOutputData,
  UnspentOutputObject,
  TransactionSignatureData,
  TransactionSignatureObject,
  TransactionData,
  TransactionObject,
  CoinbaseData,
  CoinbaseScriptSigData,
} from './transaction/index.js'

export type {
  BlockData,
  BlockObject,
  BlockHeaderData,
  BlockHeaderObject,
  MerkleBlockData,
  MerkleBlockObject,
} from './block'

// Additional interface exports for commonly used types
export type { NetworkConfig } from './networks.js'

export type {
  PrivateKeyData,
  PrivateKeyObject,
  PrivateKeySerialized,
} from './privatekey.js'

export type {
  PublicKeyData,
  PublicKeyExtra,
  PublicKeyObject,
  PublicKeySerialized,
} from './publickey.js'

export type {
  HDPrivateKeyData,
  HDPrivateKeyObject,
  HDPrivateKeyBuffers,
  HDPrivateKeyInput,
} from './hdprivatekey.js'

export type {
  HDPublicKeyData,
  HDPublicKeyObject,
  HDPublicKeyBuffers,
  HDPublicKeyInput,
} from './hdpublickey.js'

export type {
  AddressData,
  AddressObject,
  CashAddressDecoding,
} from './address.js'

export type { XAddressData, XAddressObject } from './xaddress.js'

export type { ScriptData } from './script.js'

export type { URIParams } from './uri.js'

export type { UnitData } from './unit.js'

export type {
  LotusExecutionData,
  TransactionLike,
} from './transaction/sighash.js'

export type { SignOptions } from './transaction/transaction.js'

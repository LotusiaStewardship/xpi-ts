/**
 * Transaction implementation for Lotus
 *
 * Signature Handling:
 * Lotus supports both ECDSA and Schnorr signatures, automatically detected by length:
 * - 64 bytes = Schnorr signature
 * - Other lengths (typically 70-72 bytes) = ECDSA signature (DER-encoded)
 *
 * The signing method can be specified when calling transaction.sign():
 * - signingMethod: 'ecdsa' (default) or 'schnorr'
 *
 * Reference: lotusd/src/script/interpreter.cpp lines 1900-1908
 */

import { Preconditions } from '../util/preconditions'
import { JSUtil } from '../util/js'
import { BufferReader } from '../encoding/bufferreader'
import { BufferWriter } from '../encoding/bufferwriter'
import { Hash } from '../crypto/hash'
import { Signature, SignatureSigningMethod } from '../crypto/signature'
import { verify, TransactionLike } from './sighash'
import {
  DEFAULT_SIGN_FLAGS,
  signFlagsForForkId,
  sighash as computeSighash,
  chainAnchorToInternal,
  type LotusExecutionData,
} from './sighash'
import { BitcoreError } from '../errors'
import { Address } from '../address'
import { UnspentOutput, UnspentOutputData } from './unspentoutput'
import {
  Input,
  InputObject,
  MultisigInput,
  MultisigScriptHashInput,
  PublicKeyInput,
  PublicKeyHashInput,
  TaprootInput,
  MuSig2TaprootInput,
} from './input'
import { Output, OutputObject, SPLIT_MARKER_SCRIPT_HEX } from './output'
import { Script } from '../script'
import { ScriptNum } from '../script/interpreter/script-num'
import { PrivateKey } from '../privatekey'
import { PublicKey } from '../publickey'
import { BN } from '../crypto/bn'
import { TransactionSignature } from './signature'
import type { Point } from '../crypto/point'
import { Interpreter } from '../script/interpreter'
import { BufferUtil } from '../util'
import { resolveForkId, type ForkId, type ForkIdPolicy } from '../chain'
import type { Buffer } from 'buffer/'

export interface TransactionData {
  version?: number
  inputs?: InputObject[]
  outputs?: OutputObject[]
  nLockTime?: number
  changeScript?: Script | string
  changeAsm?: string
  changeIndex?: number
  fee?: number
}

/**
 * Options for signing the whole transaction.
 *
 * `chainAnchor` opts every signature this call produces into the ADR 004
 * split marker rules: the anchor's 32 raw bytes end every signature
 * preimage and SIGHASH_NONE / SIGHASH_SINGLE are refused. Omit it — the
 * default — for ADR 003 preimages.
 */
export interface SignOptions {
  /** ADR 004 chain anchor: display-order hex string or internal-order buffer */
  chainAnchor?: Buffer | string | null
}

export interface TransactionObject {
  txid: string
  hash: string
  version: number
  inputs: InputObject[]
  outputs: OutputObject[]
  nLockTime: number
  changeScript?: string
  changeAsm?: string
  changeIndex?: number
  fee?: number
}

/**
 * Parsed coinbase scriptSig data.
 */
export interface CoinbaseScriptSigData {
  /** Raw scriptSig bytes */
  raw: Buffer
  /** Extra nonce (from CScriptNum at start, if present) */
  extraNonce?: number
  /** ASCII/UTF-8 strings found (e.g., "/EB13800.0/", pool names) */
  asciiStrings: string[]
  /** Best-guess pool/miner identifier */
  poolTag?: string
  /** Parsed as Script (for opcode-level access) */
  script: Script
}

/**
 * Complete coinbase transaction data.
 */
export interface CoinbaseData {
  /** Parsed scriptSig data */
  scriptSig: CoinbaseScriptSigData
  /** COINBASE_PREFIX from first output (e.g., [0x6c, 0x6f, 0x67, 0x6f, 0x73]) */
  prefix?: Buffer
  /** Block height if encoded in first output */
  height?: number
  /** Miner's reward output (typically vout[1]) */
  minerOutput?: Output
  /** Additional OP_RETURN outputs (if any) */
  dataOutputs: Output[]
}

// Constants
const CURRENT_VERSION = 2
const DEFAULT_NLOCKTIME = 0
const MAX_BLOCK_SIZE = 32_000_000

// Minimum amount for an output for it not to be considered a dust output
const DUST_AMOUNT = 546

// Margin of error to allow fees in the vecinity of the expected value but doesn't allow a big difference
const FEE_SECURITY_MARGIN = 150

// MAX_MONEY = 2,100,000,000,000,000 satoshis (2,100,000,000 XPI)
// see lotusd/src/amount.h
const MAX_MONEY = 2_100_000_000_000_000

// nlocktime limit to be considered block height rather than a timestamp
const NLOCKTIME_BLOCKHEIGHT_LIMIT = 5e8

// Max value for an unsigned 32 bit value
const NLOCKTIME_MAX_VALUE = 4294967295

// Value used for fee estimation (satoshis per kilobyte)
const FEE_PER_KB = 1_000

// Safe upper bound for change address script size in bytes
const CHANGE_OUTPUT_MAX_SIZE = 20 + 4 + 34 + 4
const MAXIMUM_EXTRA_SIZE = 4 + 9 + 9 + 4

const NULL_HASH = BufferUtil.from(
  '0000000000000000000000000000000000000000000000000000000000000000',
  'hex',
)

/**
 * Represents a transaction, a set of inputs and outputs to change ownership of tokens
 */
export class Transaction {
  // Static constants
  static readonly DUST_AMOUNT = DUST_AMOUNT
  static readonly FEE_SECURITY_MARGIN = FEE_SECURITY_MARGIN
  //static readonly MAX_MONEY = MAX_MONEY
  static readonly NLOCKTIME_BLOCKHEIGHT_LIMIT = NLOCKTIME_BLOCKHEIGHT_LIMIT
  static readonly NLOCKTIME_MAX_VALUE = NLOCKTIME_MAX_VALUE
  static readonly FEE_PER_KB = FEE_PER_KB
  static readonly CHANGE_OUTPUT_MAX_SIZE = CHANGE_OUTPUT_MAX_SIZE
  static readonly MAXIMUM_EXTRA_SIZE = MAXIMUM_EXTRA_SIZE
  static readonly NULL_HASH = NULL_HASH

  // Instance subclasses
  /* static Output: typeof Output
  static Input: typeof Input */

  // Instance properties
  inputs: Input[] = []
  outputs: Output[] = []
  _version: number = CURRENT_VERSION
  nLockTime: number = DEFAULT_NLOCKTIME

  /**
   * Fork id policy for signatures this transaction produces.
   *
   * - `'auto'` (default) signs with fork id 0 until the mainnet replay
   *   protection activation passes, then with `CHAIN_FORK_ID`.
   * - `0` forces pre-activation signatures (regtest, unit tests).
   * - `CHAIN_FORK_ID` forces post-activation signatures (post-boundary
   *   wallets, callers that know the chain's median time past).
   *
   * The fork id is implicit in the signature, so it is never serialized with
   * the transaction.
   */
  forkId: ForkIdPolicy = 'auto'

  private _inputAmount?: number
  private _outputAmount?: number
  private _changeScript?: Script
  private _changeIndex?: number
  private _fee?: number
  private _feePerKb?: number
  private _feePerByte?: number
  private _hash?: string
  private _txid?: string
  private _chainAnchor?: Buffer | null

  /**
   * The ADR 004 chain anchor this transaction's signatures commit to, or
   * null while the rules are not active (the default; ADR 003 preimages).
   *
   * Like the fork id, the anchor is signing policy, not transaction data:
   * it is implicit in every signature and never serialized with the
   * transaction. Set it with {@link chainAnchor}.
   */
  getChainAnchor(): Buffer | null {
    return this._chainAnchor ?? null
  }

  /**
   * Set the ADR 004 chain anchor (rule 2): while set, every signature
   * preimage this transaction produces ends with the anchor's 32 raw bytes
   * in internal byte order, and SIGHASH_NONE / SIGHASH_SINGLE are refused
   * at sign time (rule 3).
   *
   * @param anchor - Display-order hex string (as from RPC `getblockhash` or
   *   `MAINNET_CHAIN_ANCHOR_HEX`), a 32-byte buffer in internal byte order,
   *   or null to return to ADR 003 preimages
   * @returns this transaction (for chaining)
   * @throws Error if the anchor is not 32 bytes
   */
  chainAnchor(anchor: Buffer | string | null): Transaction {
    this._chainAnchor = chainAnchorToInternal(anchor)
    return this
  }

  /**
   * Get spent outputs for all inputs (required for SIGHASH_LOTUS)
   *
   * Returns an array of Output objects being spent by each input.
   * This is required for SIGHASH_LOTUS signature algorithm.
   *
   * @returns Array of outputs, or undefined if any input is missing output info
   */
  get spentOutputs(): Output[] | undefined {
    // Check if all inputs have output information
    if (!this.inputs.every(input => input.output)) {
      return undefined
    }
    return this.inputs.map(input => input.output!)
  }

  constructor(serialized?: TransactionData | Transaction | Buffer | string) {
    if (serialized instanceof Transaction) {
      return Transaction.shallowCopy(serialized)
    } else if (typeof serialized === 'string' && JSUtil.isHexa(serialized)) {
      this.fromString(serialized)
    } else if (BufferUtil.isBuffer(serialized)) {
      this.fromBuffer(serialized)
    } else if (serialized && typeof serialized === 'object') {
      this.fromObject(serialized)
    } else {
      this._newTransaction()
    }
  }

  // Factory function to allow calling Transaction() without 'new'
  static create(
    serialized?: TransactionData | Transaction | Buffer | string,
  ): Transaction {
    return new Transaction(serialized)
  }

  /**
   * Create a 'shallow' copy of the transaction, by serializing and deserializing
   * it dropping any additional information that inputs and outputs may have hold
   */
  static shallowCopy(transaction: Transaction): Transaction {
    const copy = new Transaction(transaction.toBuffer())
    // The fork id is signing policy, not transaction data, but a copy that
    // silently reverted to 'auto' would change what its signatures commit to.
    copy.forkId = transaction.forkId
    // The chain anchor is signing policy the same way: a copy that dropped
    // it would sign ADR 003 preimages while the rules are active.
    copy._chainAnchor = transaction._chainAnchor
    return copy
  }

  /**
   * Create from buffer
   */
  static fromBuffer(buffer: Buffer): Transaction {
    return new Transaction(buffer)
  }

  /**
   * Create from buffer reader
   */
  static fromBufferReader(reader: BufferReader): Transaction {
    return new Transaction().fromBufferReader(reader)
  }

  /**
   * Create from object
   */
  static fromObject(arg: TransactionData | Transaction): Transaction {
    return new Transaction(arg)
  }

  /**
   * Create from string
   */
  static fromString(str: string): Transaction {
    return new Transaction(str)
  }

  /**
   * Get the estimated transaction size in bytes.
   * @returns {number} - The size of the transaction in bytes.
   */
  get estimatedSize(): number {
    return this._estimateSize()
  }

  /**
   * Get the transaction hash (little endian)
   */
  get hash(): string {
    if (!this._hash) {
      const hashBuffer = this._getHash()
      const reader = new BufferReader(hashBuffer)
      this._hash = reader.readReverse(32).toString('hex')
    }
    return this._hash
  }

  get hashBuffer(): Buffer {
    return this._getHash()
  }

  /**
   * Get the transaction ID (little endian)
   */
  get id(): string {
    return this.txid
  }

  /**
   * Get the transaction ID (little endian)
   */
  get txid(): string {
    if (!this._txid) {
      const txidBuffer = this._getTxid()
      const reader = new BufferReader(txidBuffer)
      this._txid = reader.readReverse(32).toString('hex')
    }
    return this._txid
  }

  get txidBuffer(): Buffer {
    return this._getTxid()
  }

  /**
   * Get the total input amount
   */
  get inputAmount(): number {
    return this._getInputAmount()
  }

  /**
   * Get the total output amount
   */
  get outputAmount(): number {
    return this._getOutputAmount()
  }

  get version(): number {
    return this._version
  }

  /** Satoshi-per-byte ratio for transaction fee calculation */
  feePerByte(feePerByte: number) {
    this._feePerByte = feePerByte
    this._updateChangeOutput()
  }

  /**
   * Set fee
   */
  fee(amount: number) {
    this._fee = amount
    this._updateChangeOutput()
  }

  /**
   * Set fee per KB
   */
  feePerKb(amount: number) {
    this._feePerKb = amount
    this._updateChangeOutput()
  }

  /**
   * Set version
   */
  set version(version: number) {
    this._version = version
  }

  /**
   * Retrieve the little endian hash of the transaction (used for serialization)
   */
  private _getHash(): Buffer {
    return Hash.sha256sha256(this.toBuffer())
  }

  /**
   * Get transaction ID hash
   */
  private _getTxid(): Buffer {
    const writer = new BufferWriter()
    writer.writeInt32LE(this.version)

    const inputHashes = this._getTxInputHashes()
    const outputHashes = this._getTxOutputHashes()
    const inputMerkleRootAndHeight = this._computeMerkleRoot(inputHashes)
    const outputMerkleRootAndHeight = this._computeMerkleRoot(outputHashes)

    writer.write(inputMerkleRootAndHeight.root)
    writer.writeUInt8(inputMerkleRootAndHeight.height)

    writer.write(outputMerkleRootAndHeight.root)
    writer.writeUInt8(outputMerkleRootAndHeight.height)

    writer.writeUInt32LE(this.nLockTime)

    return Hash.sha256sha256(writer.toBuffer())
  }

  /**
   * Iterate through each input in the transaction and return an array of hashes
   */
  private _getTxInputHashes(): Buffer[] {
    const hashes: Buffer[] = []

    if (this.inputs.length === 0) {
      return [Transaction.NULL_HASH]
    }

    for (let i = 0; i < this.inputs.length; i++) {
      const input = this.inputs[i]
      const writer = new BufferWriter()

      // The input hash is calculated by hashing together prevTxId buffer, outputIndex, and sequence number
      writer.writeReverse(input.prevTxId)
      writer.writeUInt32LE(input.outputIndex)
      writer.writeUInt32LE(Number(input.sequenceNumber))

      const hash = Hash.sha256sha256(writer.toBuffer())
      hashes.push(hash)
    }

    return hashes
  }

  /**
   * Iterate through each output in the transaction and return an array of hashes
   */
  private _getTxOutputHashes(): Buffer[] {
    const hashes: Buffer[] = []

    if (this.outputs.length === 0) {
      return [Transaction.NULL_HASH]
    }

    for (let i = 0; i < this.outputs.length; i++) {
      const output = this.outputs[i]
      // The output hash is calculated by hashing the serialized output;
      // Output serialization carries the split marker's -2 value as
      // two's-complement little-endian int64 (ADR 004, rule 1).
      const hash = Hash.sha256sha256(output.toBuffer())
      hashes.push(hash)
    }

    return hashes
  }

  /**
   * Compute the merkle root and return the merkle root and the height of the merkle tree
   */
  private _computeMerkleRoot(hashes: Buffer[]): {
    root: Buffer
    height: number
  } {
    if (hashes.length === 0) {
      return {
        root: Transaction.NULL_HASH,
        height: 0,
      }
    }

    let j = 0
    let height = 1

    for (let size = hashes.length; size > 1; size = Math.floor(size / 2)) {
      height += 1
      if (size % 2 === 1) {
        hashes.push(Transaction.NULL_HASH)
        size += 1
      }
      for (let i = 0; i < size; i += 2) {
        const buf = BufferUtil.concat([hashes[j + i], hashes[j + i + 1]])
        hashes.push(Hash.sha256sha256(buf))
      }
      j += size
    }

    return {
      root: hashes[hashes.length - 1],
      height: height,
    }
  }

  /**
   * Get the total input amount
   */
  private _getInputAmount(): number {
    if (this._inputAmount !== undefined) {
      return this._inputAmount
    }

    let total = 0
    for (const input of this.inputs) {
      if (input.output && input.output.satoshis) {
        total += input.output.satoshis
      }
    }
    this._inputAmount = total
    return total
  }

  /**
   * Get the total output amount
   *
   * The split marker (ADR 004, rule 1) is excluded: it is never a coin, so
   * fee math and value totals skip it, matching lotusd's GetValueOut.
   */
  private _getOutputAmount(): number {
    if (this._outputAmount !== undefined) {
      return this._outputAmount
    }

    let total = 0
    for (const output of this.outputs) {
      if (!output.isSplitMarker()) {
        total += output.satoshis
      }
    }
    this._outputAmount = total
    return total
  }

  /**
   * Initialize a new transaction
   */
  private _newTransaction(): void {
    this.version = CURRENT_VERSION
    this.nLockTime = DEFAULT_NLOCKTIME
  }

  /**
   * Serialize transaction to hex string
   */
  serialize(unsafe?: boolean | { disableAll?: boolean }): string {
    if (unsafe === true || (unsafe && unsafe.disableAll)) {
      return this.uncheckedSerialize()
    } else {
      return this.checkedSerialize(
        unsafe as {
          disableAll?: boolean
          disableDustOutputs?: boolean
          disableIsFullySigned?: boolean
        },
      )
    }
  }

  /**
   * Unchecked serialization (no validation)
   */
  uncheckedSerialize(): string {
    return this.toBuffer().toString('hex')
  }

  /**
   * Checked serialization (with validation)
   */
  checkedSerialize(opts?: {
    disableAll?: boolean
    disableDustOutputs?: boolean
    disableIsFullySigned?: boolean
  }): string {
    const serializationError = this.getSerializationError(opts)
    if (serializationError) {
      serializationError.message +=
        ' - For more information please see: ' +
        'https://bitcore.io/api/lib/transaction#serialization-checks'
      throw serializationError
    }
    return this.uncheckedSerialize()
  }

  /**
   * Get serialization error if any
   */
  getSerializationError(opts?: {
    disableAll?: boolean
    disableDustOutputs?: boolean
    disableIsFullySigned?: boolean
  }): Error | null {
    // Check for dust outputs
    const dustError = this._hasDustOutputs(opts)
    if (dustError) return dustError

    // Check for missing signatures
    const sigError = this._isMissingSignatures(opts)
    if (sigError) return sigError

    // Check for invalid satoshis
    if (this._hasInvalidSatoshis()) {
      return new BitcoreError('Invalid satoshis in outputs')
    }

    // Check the split marker shape (ADR 004, rule 1)
    try {
      this._checkSplitMarkerShape()
    } catch (e) {
      return e instanceof Error ? e : new BitcoreError(String(e))
    }

    return null
  }

  /**
   * Check for dust outputs
   *
   * The split marker is not a spendable output, so its value (-2) is not
   * dust.
   */
  private _hasDustOutputs(opts?: {
    disableDustOutputs?: boolean
  }): Error | null {
    if (opts && opts.disableDustOutputs) {
      return null
    }

    for (const output of this.outputs) {
      if (output.isSplitMarker()) {
        continue
      }
      if (output.satoshis < Transaction.DUST_AMOUNT && !output.isOpReturn()) {
        return new BitcoreError('Dust outputs not allowed')
      }
    }

    return null
  }

  /**
   * Check for missing signatures
   */
  private _isMissingSignatures(opts?: {
    disableIsFullySigned?: boolean
  }): Error | null {
    if (opts && opts.disableIsFullySigned) {
      return null
    }

    if (!this.isFullySigned()) {
      return new BitcoreError('Transaction is not fully signed')
    }

    return null
  }

  /**
   * Check if transaction has invalid satoshis
   *
   * The split marker (-2, ADR 004 rule 1) is not invalid.
   */
  private _hasInvalidSatoshis(): boolean {
    for (const output of this.outputs) {
      if (output.invalidSatoshis()) {
        return true
      }
    }
    return false
  }

  /**
   * Enforce the split marker shape rules (ADR 004, rule 1), the client-side
   * mirror of lotusd's CheckTransactionCommon:
   *
   * - the marker script may appear only as the LAST output of the
   *   transaction, carrying exactly -2 satoshis
   * - every other output must carry a non-negative value
   *
   * The shape rules hold at every height, so a marker transaction built here
   * is valid whether or not the receiving node has the rules active.
   *
   * @throws Error naming the violated rule
   */
  _checkSplitMarkerShape(): void {
    for (let i = 0; i < this.outputs.length; i++) {
      const output = this.outputs[i]
      if (output.isSplitMarkerScript()) {
        if (i + 1 !== this.outputs.length || !output.isSplitMarker()) {
          throw new Error(
            'bad-txns-split-marker: the split marker script may appear ' +
              'only as the last output of the transaction, carrying ' +
              'exactly -2 satoshis (ADR 004, rule 1)',
          )
        }
        continue
      }
      if (output.satoshis < 0) {
        throw new Error(
          'bad-txns-vout-negative: only the split marker output (ADR 004, ' +
            'rule 1) may carry a negative value',
        )
      }
    }
  }

  /**
   * Append the split marker output (ADR 004, rule 1) to the transaction.
   *
   * The marker is always the LAST output (lotusd's vout.back()): call this
   * after every other output, including change, is in place. It carries
   * exactly -2 satoshis on the split marker script, is excluded from value
   * sums and fee math, and is never a coin.
   *
   * @returns this transaction (for chaining)
   * @throws Error if a marker output already exists (it would no longer be
   *   last)
   */
  addSplitMarker(): Transaction {
    const existing = this.outputs.findIndex(output =>
      output.isSplitMarkerScript(),
    )
    if (existing !== -1) {
      throw new Error(
        'Transaction already carries a split marker output: it must be ' +
          'the last output (ADR 004, rule 1)',
      )
    }
    this._addOutput(
      new Output({
        satoshis: -2,
        script: BufferUtil.from(SPLIT_MARKER_SCRIPT_HEX, 'hex'),
      }),
    )
    return this
  }

  /**
   * Check if transaction is fully signed
   */
  isFullySigned(): boolean {
    for (const input of this.inputs) {
      // For now, assume inputs are fully signed if they have a script
      if (!input.script || input.script.chunks.length === 0) {
        return false
      }
    }
    return true
  }

  /**
   * Convert to Buffer
   */
  toBuffer(): Buffer {
    const writer = new BufferWriter()
    return this.toBufferWriter(writer).toBuffer()
  }

  /**
   * Write to BufferWriter
   */
  toBufferWriter(writer?: BufferWriter): BufferWriter {
    if (!writer) {
      writer = new BufferWriter()
    }
    writer.writeInt32LE(this.version)
    writer.writeVarintNum(this.inputs.length)
    for (const input of this.inputs) {
      input.toBufferWriter(writer)
    }
    writer.writeVarintNum(this.outputs.length)
    for (const output of this.outputs) {
      // Output serialization carries the split marker's -2 value as
      // two's-complement little-endian int64 (ADR 004, rule 1).
      output.toBufferWriter(writer)
    }
    writer.writeUInt32LE(this.nLockTime)
    return writer
  }

  /**
   * Deserialize from Buffer
   */
  fromBuffer(buffer: Buffer): Transaction {
    const reader = new BufferReader(buffer)
    return this.fromBufferReader(reader)
  }

  /**
   * Deserialize from BufferReader
   */
  fromBufferReader(reader: BufferReader): Transaction {
    Preconditions.checkArgument(
      !reader.finished(),
      'No transaction data received',
    )

    this.version = reader.readInt32LE()
    const sizeTxIns = reader.readVarintNum()

    for (let i = 0; i < sizeTxIns; i++) {
      const input = Input.fromBufferReader(reader)
      this.inputs.push(input)
    }

    const sizeTxOuts = reader.readVarintNum()
    for (let i = 0; i < sizeTxOuts; i++) {
      const output = Output.fromBufferReader(reader)
      this.outputs.push(output)
    }

    this.nLockTime = reader.readUInt32LE()

    // Enforce the split marker shape rules on everything we decode (ADR
    // 004, rule 1): the marker script only as the last output with exactly
    // -2 satoshis, and no other negative values.
    this._checkSplitMarkerShape()

    return this
  }

  /**
   * Deserialize from hex string
   */
  fromString(str: string): Transaction {
    return this.fromBuffer(BufferUtil.from(str, 'hex'))
  }

  /**
   * Convert to object
   */
  toObject(): TransactionObject {
    const inputs = this.inputs.map(input => input.toObject())

    const outputs = this.outputs.map(output => output.toObject())

    const obj: TransactionObject = {
      txid: this.txid,
      hash: this.hash,
      version: this.version,
      inputs: inputs,
      outputs: outputs,
      nLockTime: this.nLockTime,
    }

    if (this._changeScript) {
      obj.changeScript = this._changeScript.toString()
      obj.changeAsm = this._changeScript.toASM()
    }
    if (this._changeIndex !== undefined) {
      obj.changeIndex = this._changeIndex
    }
    if (this._fee !== undefined) {
      obj.fee = this._fee
    }

    return obj
  }

  /**
   * Convert to JSON
   */
  toJSON = this.toObject

  /**
   * Deserialize from object
   */
  fromObject(arg: TransactionData | Transaction): Transaction {
    Preconditions.checkArgument(
      typeof arg === 'object' && arg !== null,
      'Must provide an object to deserialize a transaction',
    )

    let transaction: TransactionData
    if (arg instanceof Transaction) {
      const obj = arg.toObject()
      transaction = {
        version: obj.version,
        nLockTime: obj.nLockTime,
        inputs: obj.inputs,
        outputs: obj.outputs,
        changeScript: obj.changeScript,
        changeIndex: obj.changeIndex,
        fee: obj.fee,
      }
    } else {
      transaction = arg
    }

    // Clear existing data
    this.inputs = []
    this.outputs = []

    // Set version and locktime
    this.version = transaction.version || CURRENT_VERSION
    this.nLockTime = transaction.nLockTime || DEFAULT_NLOCKTIME

    // Add inputs
    if (transaction.inputs) {
      for (const inputData of transaction.inputs) {
        const input = new Input({
          prevTxId: inputData.prevTxId,
          outputIndex: inputData.outputIndex,
          sequenceNumber: inputData.sequenceNumber,
          script: inputData.script || undefined,
          scriptBuffer: inputData.scriptBuffer,
          output: inputData.output,
        })
        this.inputs.push(input)
      }
    }

    // Add outputs
    if (transaction.outputs) {
      for (const outputData of transaction.outputs) {
        const output = new Output({
          satoshis: outputData.satoshis,
          script: outputData.script,
        })
        this.outputs.push(output)
      }
    }

    // Set change script and index
    if (transaction.changeScript) {
      this._changeScript =
        typeof transaction.changeScript === 'string'
          ? Script.fromString(transaction.changeScript)
          : transaction.changeScript
    }
    if (transaction.changeIndex !== undefined) {
      this._changeIndex = transaction.changeIndex
    }
    if (transaction.fee !== undefined) {
      this._fee = transaction.fee
    }

    return this
  }

  /**
   * Add an input to the transaction
   */
  addInput(input: Input): Transaction {
    this.inputs.push(input)
    this._inputAmount = undefined // Reset cached amount
    return this
  }

  /**
   * Add an output to the transaction
   *
   * Refuses outputs that would violate the split marker shape rules (ADR
   * 004, rule 1): a marker script anywhere but last with exactly -2, or a
   * negative value anywhere but the marker. Appending further outputs after
   * a marker is refused for the same reason — call addSplitMarker() last.
   */
  addOutput(output: Output): Transaction {
    this._addOutput(output)
    try {
      this._checkSplitMarkerShape()
    } catch (e) {
      this._removeOutput(this.outputs.length - 1)
      throw e
    }
    this._updateChangeOutput()
    return this
  }

  /**
   * Clone this transaction
   */
  clone(): Transaction {
    return Transaction.shallowCopy(this)
  }

  /**
   * String representation
   */
  toString(): string {
    return this.uncheckedSerialize()
  }

  /**
   * Inspect representation
   */
  inspect(): string {
    return '<Transaction: ' + this.uncheckedSerialize() + '>'
  }

  /**
   * Add inputs from UTXOs
   */
  from(
    utxos:
      | UnspentOutput[]
      | UnspentOutputData[]
      | UnspentOutput
      | UnspentOutputData,
    pubkeys?: PublicKey[],
    threshold?: number,
    opts?: { noSorting?: boolean },
  ): Transaction {
    if (Array.isArray(utxos)) {
      for (const utxo of utxos) {
        this.from(utxo, pubkeys, threshold, opts)
      }
      return this
    }

    const exists = this.inputs.some(
      input =>
        input.prevTxId.toString('hex') === utxos.txId &&
        input.outputIndex === utxos.outputIndex,
    )
    if (exists) {
      return this
    }

    const utxo: UnspentOutput =
      utxos instanceof UnspentOutput ? utxos : new UnspentOutput(utxos)

    if (pubkeys && threshold) {
      this._fromMultisigUtxo(utxo, pubkeys, threshold, opts)
    } else {
      this._fromNonP2SH(utxo)
    }
    return this
  }

  /**
   * Set change address
   */
  change(address: Address | string): Transaction {
    this._changeScript = Script.fromAddress(address)
    this._updateChangeOutput()
    return this
  }

  /**
   * Add output to transaction
   */
  to(
    address:
      | Address
      | string
      | Array<{ address: Address | string; satoshis: number }>,
    amount: number | string | bigint,
  ): Transaction {
    if (Array.isArray(address)) {
      for (const to of address) {
        this.to(to.address, to.satoshis)
      }
      return this
    }

    Preconditions.checkArgument(
      JSUtil.isNaturalNumber(amount),
      'Amount is expected to be a positive integer',
    )
    this.addOutput(
      new Output({
        script: Script.fromAddress(new Address(address)),
        satoshis: amount,
      }),
    )
    return this
  }

  /**
   * The fork id this transaction's signatures commit to.
   *
   * Applies the {@link forkId} policy; `'auto'` follows the mainnet
   * replay-protection activation.
   *
   * @param unixSeconds - Time used by the automatic policy (defaults to now)
   * @returns The resolved fork id
   */
  getForkId(unixSeconds?: number): ForkId {
    return resolveForkId(this.forkId, unixSeconds)
  }

  /**
   * Script flags that carry this transaction's fork id.
   *
   * @param baseFlags - Script flags required by the signature algorithm
   * @returns Script flags for signing and verification
   */
  signFlags(baseFlags: number = DEFAULT_SIGN_FLAGS): number {
    return signFlagsForForkId(this.getForkId(), baseFlags)
  }

  /**
   * Sign transaction
   *
   * Signs all inputs that can be signed with the provided private key(s).
   * Supports multiple signature hash types including SIGHASH_LOTUS.
   *
   * Signatures commit to the fork id selected by {@link forkId}; the default
   * `'auto'` policy follows the 2nd Kings replay-protection activation.
   *
   * Sighash Types:
   * - SIGHASH_ALL | SIGHASH_FORKID (default): Signs all inputs and outputs
   * - SIGHASH_ALL | SIGHASH_LOTUS | SIGHASH_FORKID: Uses Lotus merkle tree algorithm
   * - Other combinations: SINGLE, ANYONECANPAY, etc.
   *
   * SIGHASH_LOTUS Requirements:
   * - All inputs must have output information attached
   * - Use transaction.from(utxo) to automatically attach output info
   * - SIGHASH_LOTUS provides better scaling and validation efficiency
   *
   * @param privateKey - Private key(s) to sign with
   * @param sigtype - Signature hash type (default: SIGHASH_ALL | SIGHASH_FORKID)
   * @param signingMethod - 'ecdsa' or 'schnorr' (default: 'ecdsa')
   * @param options - Signing options; `options.chainAnchor` opts the
   *   signatures into the ADR 004 split marker rules (anchor in every
   *   preimage, NONE/SINGLE refused)
   * @returns this transaction (for chaining)
   * @throws Error if SIGHASH_LOTUS is used but inputs are missing output info
   * @throws Error if the chain anchor rule is active and sigtype is
   *   SIGHASH_NONE or SIGHASH_SINGLE
   *
   * @example
   * ```typescript
   * // Standard signing with SIGHASH_FORKID
   * tx.from(utxo).to(address, amount).sign(privateKey)
   *
   * // Sign with SIGHASH_LOTUS
   * tx.from(utxo)
   *   .to(address, amount)
   *   .sign(privateKey, Signature.SIGHASH_ALL | Signature.SIGHASH_LOTUS | Signature.SIGHASH_FORKID)
   *
   * // Sign with Schnorr signatures
   * tx.from(utxo).to(address, amount).sign(privateKey, null, 'schnorr')
   *
   * // Sign under the ADR 004 chain anchor rules
   * tx.from(utxo)
   *   .to(address, amount)
   *   .addSplitMarker()
   *   .sign(privateKey, Signature.SIGHASH_ALL | Signature.SIGHASH_LOTUS, 'schnorr',
   *     { chainAnchor: MAINNET_CHAIN_ANCHOR_HEX })
   * ```
   */
  sign(
    privateKey: PrivateKey | string | Array<PrivateKey | string>,
    sigtype?: number | null,
    signingMethod?: SignatureSigningMethod,
    options?: SignOptions,
  ): Transaction {
    if (options && options.chainAnchor !== undefined) {
      this.chainAnchor(options.chainAnchor)
    }
    const privKeys = Array.isArray(privateKey) ? privateKey : [privateKey]

    for (const privKey of privKeys) {
      const signatures = this.getSignatures(
        privKey,
        sigtype || undefined,
        signingMethod,
      )
      for (const signature of signatures) {
        this.applySignature(signature, signingMethod)
      }
    }
    return this
  }

  /**
   * Signs the transaction using the Schnorr signature algorithm with SIGHASH_LOTUS.
   *
   * This method is a convenience wrapper for signing Taproot and Lotus-native transactions,
   * as Taproot and SIGHASH_LOTUS require Schnorr signatures.
   *
   * - Uses SIGHASH_ALL | SIGHASH_LOTUS as the signature hash type.
   * - Applies to all inputs, signing each individually.
   * - Accepts a single private key, a WIF string, or an array of keys/WIFs.
   *
   * @param privateKey - Single private key, WIF string, or array of either.
   * @returns This Transaction instance (for chaining).
   *
   * @example
   * tx.signSchnorr(myTaprootKey)
   * tx.signSchnorr(['key1', 'key2'])
   */
  signSchnorr(
    privateKey: PrivateKey | string | Array<PrivateKey | string>,
  ): Transaction {
    return this.sign(
      privateKey,
      Signature.SIGHASH_ALL | Signature.SIGHASH_LOTUS,
      'schnorr',
    )
  }

  /**
   * Get all MuSig2 Taproot inputs in this transaction
   *
   * Returns an array of MuSigTaprootInput instances that require
   * multi-party signing coordination.
   *
   * @returns Array of MuSig2 Taproot inputs
   *
   * @example
   * ```typescript
   * const musigInputs = tx.getMuSig2Inputs()
   * for (const input of musigInputs) {
   *   // Coordinate signing for each MuSig2 input
   * }
   * ```
   */
  getMuSig2Inputs(): MuSig2TaprootInput[] {
    return this.inputs.filter(
      input => input instanceof MuSig2TaprootInput,
    ) as MuSig2TaprootInput[]
  }

  /**
   * Get sighash for a MuSig2 Taproot input
   *
   * Computes the transaction hash that needs to be signed for a specific
   * MuSig2 Taproot input using SIGHASH_ALL | SIGHASH_LOTUS.
   *
   * @param inputIndex - Index of the MuSig2 input
   * @returns 32-byte sighash buffer to be signed
   * @throws Error if input is not a MuSigTaprootInput
   *
   * @example
   * ```typescript
   * const sighash = tx.getMuSig2Sighash(0)
   * // Use this sighash to coordinate MuSig2 signing
   * ```
   */
  getMuSig2Sighash(inputIndex: number): Buffer {
    const input = this.inputs[inputIndex]
    if (!(input instanceof MuSig2TaprootInput)) {
      throw new Error(`Input ${inputIndex} is not a MuSig2TaprootInput`)
    }

    if (!input.output) {
      throw new Error(`Input ${inputIndex} is missing output information`)
    }

    const sigtype = Signature.SIGHASH_ALL | Signature.SIGHASH_LOTUS

    return computeSighash(
      this,
      sigtype,
      inputIndex,
      input.output.script,
      new BN(input.output.satoshis),
      this.signFlags(),
      // MuSig2 on taproot spends the key path, which commits no execdata.
      null,
      this.getChainAnchor(),
    )
  }

  /**
   * Add a public nonce for a MuSig2 input
   *
   * During Round 1 of MuSig2 signing, each signer generates and shares
   * their public nonces. Use this method to add received nonces to the input.
   *
   * @param inputIndex - Index of the MuSig2 input
   * @param signerIndex - Index of the signer (0-based)
   * @param nonce - Public nonce pair [R1, R2] from the signer
   * @returns this transaction (for chaining)
   * @throws Error if input is not a MuSigTaprootInput
   *
   * @example
   * ```typescript
   * // Alice adds Bob's nonce
   * tx.addMuSig2Nonce(0, 1, [bobR1, bobR2])
   * ```
   */
  addMuSig2Nonce(
    inputIndex: number,
    signerIndex: number,
    nonce: [Point, Point],
  ): Transaction {
    const input = this.inputs[inputIndex]
    if (!(input instanceof MuSig2TaprootInput)) {
      throw new Error(`Input ${inputIndex} is not a MuSig2TaprootInput`)
    }

    input.addPublicNonce(signerIndex, nonce)
    return this
  }

  /**
   * Add a partial signature for a MuSig2 input
   *
   * During Round 2 of MuSig2 signing, each signer generates and shares
   * their partial signatures. Use this method to add received partial
   * signatures to the input.
   *
   * @param inputIndex - Index of the MuSig2 input
   * @param signerIndex - Index of the signer (0-based)
   * @param partialSig - Partial signature from the signer
   * @returns this transaction (for chaining)
   * @throws Error if input is not a MuSigTaprootInput
   *
   * @example
   * ```typescript
   * // Alice adds Bob's partial signature
   * tx.addMuSig2PartialSignature(0, 1, bobPartialSig)
   * ```
   */
  addMuSig2PartialSignature(
    inputIndex: number,
    signerIndex: number,
    partialSig: BN,
  ): Transaction {
    const input = this.inputs[inputIndex]
    if (!(input instanceof MuSig2TaprootInput)) {
      throw new Error(`Input ${inputIndex} is not a MuSig2TaprootInput`)
    }

    input.addPartialSignature(signerIndex, partialSig)
    return this
  }

  /**
   * Finalize all MuSig2 inputs
   *
   * Aggregates partial signatures for all MuSig2 inputs that have received
   * all required partial signatures. This creates the final Schnorr signatures
   * and adds them to the input scripts.
   *
   * @returns this transaction (for chaining)
   * @throws Error if any MuSig2 input is missing partial signatures
   *
   * @example
   * ```typescript
   * // After all participants have shared partial signatures
   * tx.finalizeMuSig2Signatures()
   * console.log('Transaction ready to broadcast:', tx.serialize())
   * ```
   */
  finalizeMuSig2Signatures(): Transaction {
    const musigInputs = this.getMuSig2Inputs()

    for (let i = 0; i < this.inputs.length; i++) {
      const input = this.inputs[i]
      if (input instanceof MuSig2TaprootInput) {
        if (!input.hasAllPartialSignatures()) {
          throw new Error(
            `MuSig2 input ${i} is missing partial signatures. ` +
              `Has ${input.partialSignatures?.size || 0} of ${input.keyAggContext?.pubkeys.length || 0}`,
          )
        }

        const sighash = this.getMuSig2Sighash(i)
        input.finalizeMuSig2Signature(this, sighash)
      }
    }

    return this
  }

  /**
   * Get signatures for transaction
   *
   * Automatically detects input type and spending path, using appropriate sighash:
   * - Taproot key-path: SIGHASH_ALL | SIGHASH_LOTUS (0x61) required
   * - Taproot script-path: SIGHASH_ALL | SIGHASH_FORKID (0x41) default
   * - Other inputs: SIGHASH_ALL | SIGHASH_FORKID (0x41)
   */
  getSignatures(
    privKey: PrivateKey | string,
    sigtype?: number,
    signingMethod?: string,
  ): TransactionSignature[] {
    const privateKey = new PrivateKey(privKey)
    const results: TransactionSignature[] = []

    const hashData = Hash.sha256ripemd160(privateKey.publicKey.toBuffer())
    for (let index = 0; index < this.inputs.length; index++) {
      const input = this.inputs[index]

      // Determine sighash type based on input type and spending path
      // If sigtype is explicitly provided, use it
      // Otherwise, auto-detect based on input script type and spending path
      let inputSigtype = sigtype
      if (!inputSigtype) {
        // Check if this is a Taproot input
        if (input.output?.script.isTaprootOut()) {
          // Check if this is key-path or script-path spending
          const taprootInput = input as TaprootInput
          if (taprootInput.hasScriptTree()) {
            // Script-path: can use SIGHASH_FORKID
            inputSigtype = Signature.SIGHASH_ALL | Signature.SIGHASH_FORKID
          } else {
            // Key-path: MUST use SIGHASH_LOTUS
            inputSigtype = Signature.SIGHASH_ALL | Signature.SIGHASH_LOTUS
          }
        } else {
          // Other inputs use SIGHASH_FORKID
          inputSigtype = Signature.SIGHASH_ALL | Signature.SIGHASH_FORKID
        }
      }

      const signatures = input.getSignatures(
        this,
        privateKey,
        index,
        inputSigtype,
        hashData,
        signingMethod,
      )
      for (const signature of signatures) {
        results.push(signature)
      }
    }
    return results
  }

  /**
   * Apply signature to transaction
   */
  applySignature(
    signature: TransactionSignature,
    signingMethod?: SignatureSigningMethod,
  ): Transaction {
    this.inputs[signature.inputIndex].addSignature(
      this,
      signature,
      signingMethod,
    )
    return this
  }

  /**
   * Check if signature is valid
   */
  isValidSignature(sig: TransactionSignature): boolean {
    const input = this.inputs[sig.inputIndex]
    return input.isValidSignature(this, sig)
  }

  /**
   * Verify signature
   */
  verifySignature(
    sig: Signature,
    pubkey: PublicKey,
    nin: number,
    subscript: Script,
    satoshisBN: BN,
    flags?: number,
    signingMethod?: string,
    execData?: LotusExecutionData | null,
    chainAnchor?: Buffer | string | null,
  ): boolean {
    return verify(
      this as TransactionLike,
      sig,
      pubkey,
      nin,
      subscript,
      satoshisBN,
      flags === undefined ? this.signFlags() : flags,
      signingMethod as 'ecdsa' | 'schnorr' | undefined,
      execData,
      chainAnchor === undefined ? this.getChainAnchor() : chainAnchor,
    )
  }

  /**
   * Lock until date
   */
  lockUntilDate(time: Date | number): Transaction {
    Preconditions.checkArgument(!!time, 'time is required')
    if (
      typeof time === 'number' &&
      time < Transaction.NLOCKTIME_BLOCKHEIGHT_LIMIT
    ) {
      throw new Error('Lock time too early')
    }
    if (time instanceof Date) {
      time = time.getTime() / 1000
    }

    for (let i = 0; i < this.inputs.length; i++) {
      if (this.inputs[i].sequenceNumber === Input.DEFAULT_SEQNUMBER) {
        this.inputs[i].sequenceNumber = Input.DEFAULT_LOCKTIME_SEQNUMBER
      }
    }

    this.nLockTime = time as number
    return this
  }

  /**
   * Lock until block height
   */
  lockUntilBlockHeight(height: number): Transaction {
    Preconditions.checkArgument(
      typeof height === 'number',
      'height must be a number',
    )
    if (height >= Transaction.NLOCKTIME_BLOCKHEIGHT_LIMIT) {
      throw new Error('Block height too high')
    }
    if (height < 0) {
      throw new Error('NLockTime out of range')
    }

    for (let i = 0; i < this.inputs.length; i++) {
      if (this.inputs[i].sequenceNumber === Input.DEFAULT_SEQNUMBER) {
        this.inputs[i].sequenceNumber = Input.DEFAULT_LOCKTIME_SEQNUMBER
      }
    }

    this.nLockTime = height
    return this
  }

  /**
   * Get lock time
   */
  getLockTime(): Date | number | null {
    if (!this.nLockTime) {
      return null
    }
    if (this.nLockTime < Transaction.NLOCKTIME_BLOCKHEIGHT_LIMIT) {
      return this.nLockTime
    }
    return new Date(1000 * this.nLockTime)
  }

  /**
   * Check if has all UTXO info
   */
  hasAllUtxoInfo(): boolean {
    return this.inputs.every(input => !!input.output)
  }

  /**
   * Add data output
   */
  addData(value: Buffer | string): Transaction {
    this.addOutput(
      new Output({
        script: Script.buildDataOut(value),
        satoshis: 0,
      }),
    )
    return this
  }

  /**
   * Clear outputs
   */
  clearOutputs(): Transaction {
    this.outputs = []
    this._clearSignatures()
    this._outputAmount = undefined
    this._changeIndex = undefined
    this._updateChangeOutput()
    return this
  }

  /**
   * Remove output
   */
  removeOutput(index: number): void {
    this._removeOutput(index)
    this._updateChangeOutput()
  }

  // ===================================================
  // BIP69 methods
  // https://github.com/bitcoin/bips/blob/master/bip-0069.mediawiki
  // ===================================================

  /**
   * Sort transaction
   */
  sort(): Transaction {
    this.sortInputs(inputs => {
      const copy = [...inputs]
      let i = 0
      copy.forEach(x => {
        ;(x as Input & { i?: number }).i = i++
      })
      copy.sort((first, second) => {
        const prevTxIdCompare = BufferUtil.compare(
          first.prevTxId,
          second.prevTxId,
        )
        if (prevTxIdCompare !== 0) return prevTxIdCompare
        const outputIndexCompare = first.outputIndex - second.outputIndex
        if (outputIndexCompare !== 0) return outputIndexCompare
        return (
          (first as Input & { i?: number }).i! -
          (second as Input & { i?: number }).i!
        )
      })
      return copy
    })
    this.sortOutputs(outputs => {
      const copy = [...outputs]
      let i = 0
      copy.forEach(x => {
        ;(x as Output & { i?: number }).i = i++
      })
      copy.sort((first, second) => {
        const satoshisCompare = first.satoshis - second.satoshis
        if (satoshisCompare !== 0) return satoshisCompare
        const scriptCompare = BufferUtil.compare(
          first.scriptBuffer,
          second.scriptBuffer,
        )
        if (scriptCompare !== 0) return scriptCompare
        return (
          (first as Output & { i?: number }).i! -
          (second as Output & { i?: number }).i!
        )
      })
      return copy
    })
    return this
  }

  /**
   * Sort inputs
   */
  sortInputs(sortingFunction: (inputs: Input[]) => Input[]): Transaction {
    this.inputs = sortingFunction(this.inputs)
    return this
  }

  /**
   * Sort outputs
   *
   * A split marker (ADR 004, rule 1) is pinned to the end after the sort so
   * it stays the last output.
   */
  sortOutputs(sortingFunction: (outputs: Output[]) => Output[]): Transaction {
    const sortedOutputs = sortingFunction(this.outputs)
    const marker = sortedOutputs.find(output => output.isSplitMarkerScript())
    if (marker && sortedOutputs[sortedOutputs.length - 1] !== marker) {
      sortedOutputs.splice(sortedOutputs.indexOf(marker), 1)
      sortedOutputs.push(marker)
    }
    return this._newOutputOrder(sortedOutputs)
  }

  /**
   * Shuffle outputs
   */
  shuffleOutputs(): Transaction {
    return this.sortOutputs(outputs => {
      const shuffled = [...outputs]
      for (let i = shuffled.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1))
        ;[shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]]
      }
      return shuffled
    })
  }

  /**
   * Remove input
   */
  removeInput(index: number): void {
    this.inputs.splice(index, 1)
    this._inputAmount = undefined
  }

  /**
   * Get fee
   */
  getFee(): number {
    if (this.isCoinbase()) {
      return 0
    }
    if (this._fee !== undefined) {
      return this._fee
    }
    if (!this._changeScript) {
      return this._getUnspentValue()
    }
    return this._estimateFee()
  }

  /**
   * Get change output
   */
  getChangeOutput(): Output | null {
    if (this._changeIndex !== undefined) {
      return this.outputs[this._changeIndex]
    }
    return null
  }

  /**
   * Verify transaction based on Lotus consensus rules
   * Based on tx_check.cpp in lotusd
   */
  verify(): string | boolean {
    // Basic checks that don't depend on any context

    // Check if inputs are empty
    if (this.inputs.length === 0) {
      return 'transaction inputs empty'
    }

    // Check if outputs are empty
    if (this.outputs.length === 0) {
      return 'transaction outputs empty'
    }

    // Size limits - Lotus uses 32MB max block size
    if (this.toBuffer().length > MAX_BLOCK_SIZE) {
      return 'transaction over the maximum block size'
    }

    // Check for negative or overflow output values (see CVE-2010-5139)
    //
    // The split marker (ADR 004, rule 1) is the only output allowed to
    // carry a negative value: it must be the last output of the
    // transaction, with exactly -2 satoshis, and it is excluded from the
    // value sum, matching lotusd's CheckTransactionCommon.
    let totalOutput = 0
    for (let i = 0; i < this.outputs.length; i++) {
      const output = this.outputs[i]

      if (output.isSplitMarkerScript()) {
        if (i + 1 !== this.outputs.length || !output.isSplitMarker()) {
          return (
            'transaction output ' +
            i +
            ' carries the split marker script: it must be the last output ' +
            'with exactly -2 satoshis (ADR 004, rule 1)'
          )
        }
        continue
      }

      // Check if satoshis is negative
      if (output.satoshis < 0) {
        return 'transaction output ' + i + ' satoshis is negative'
      }

      // Check if individual output exceeds MAX_MONEY
      if (output.satoshis > MAX_MONEY) {
        return 'transaction output ' + i + ' greater than MAX_MONEY'
      }

      // Check total output overflow
      totalOutput += output.satoshis
      if (totalOutput > MAX_MONEY) {
        return (
          'transaction output ' + i + ' total output greater than MAX_MONEY'
        )
      }
    }

    // Handle coinbase transactions separately
    if (this.isCoinbase()) {
      // Check coinbase script size (2-100 bytes)
      const coinbaseScript = this.inputs[0].scriptBuffer
      if (
        !coinbaseScript ||
        coinbaseScript.length < 2 ||
        coinbaseScript.length > 100
      ) {
        return 'coinbase transaction script size invalid'
      }
      return true
    }

    // For regular transactions:

    // Check for missing previous output information
    if (!this.hasAllUtxoInfo()) {
      return 'Missing previous output information'
    }

    // Input amount MUST NOT be less than output amount
    if (this.inputAmount < this.outputAmount) {
      return 'transaction input amount is less than output amount'
    }

    // Enforce minimum transaction fee based on FEE_PER_KB
    const actualFee = this.inputAmount - this.outputAmount
    const txSize = this.toBuffer().length
    // Calculate minimum fee: fee rate per KB / 1000 = per byte
    const feeRatePerByte = Transaction.FEE_PER_KB / 1000
    const minRequiredFee = Math.ceil(txSize * feeRatePerByte)

    if (actualFee < minRequiredFee) {
      return `transaction fee too low: ${actualFee} < ${minRequiredFee} (minimum ${feeRatePerByte} satoshi/byte)`
    }

    // Check for duplicate inputs (see CVE-2018-17144)
    const inputSet = new Set<string>()
    for (let i = 0; i < this.inputs.length; i++) {
      const input = this.inputs[i]

      // Check for null inputs
      if (input.prevTxId.equals(Transaction.NULL_HASH)) {
        return 'transaction input ' + i + ' has null input'
      }

      // Check for duplicate inputs
      const inputId =
        input.prevTxId.toString('hex') + ':' + input.outputIndex.toString()
      if (inputSet.has(inputId)) {
        return 'transaction input ' + i + ' duplicate input'
      }
      inputSet.add(inputId)
    }

    // Verify input scripts using the Interpreter
    const scriptVerification = this._verifyScripts()
    if (!scriptVerification.success) {
      return scriptVerification.error || 'Script verification failed'
    }

    return true
  }

  /**
   * Verify all input scripts using the Interpreter
   * This validates that each scriptSig properly satisfies its corresponding scriptPubkey
   *
   * @param flags - Script verification flags (optional, defaults to standard Lotus flags)
   * @returns Object with success boolean and optional error message
   */
  private _verifyScripts(flags?: number): { success: boolean; error?: string } {
    // Skip script verification for coinbase transactions
    if (this.isCoinbase()) {
      return { success: true }
    }

    // Check that all inputs have output information
    if (!this.hasAllUtxoInfo()) {
      return {
        success: false,
        error: 'Missing UTXO (output) information for script verification',
      }
    }

    // Verify each input's script
    for (let i = 0; i < this.inputs.length; i++) {
      const input = this.inputs[i]

      // Ensure scripts are defined
      if (!input.script || !input.output?.script) {
        return {
          success: false,
          error: `Input ${i} script verification failed: missing script`,
        }
      }

      try {
        // Use standard Lotus verification flags if not provided
        const verifyFlags =
          flags !== undefined
            ? flags
            : this.signFlags(
                Interpreter.SCRIPT_ENABLE_SIGHASH_FORKID |
                  Interpreter.SCRIPT_VERIFY_CLEANSTACK |
                  Interpreter.SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS |
                  Interpreter.SCRIPT_VERIFY_INPUT_SIGCHECKS,
              )

        // Verify once and capture both result and error
        const interpreter = new Interpreter()
        const isValid = interpreter.verify(
          input.script,
          input.output.script,
          this,
          i,
          verifyFlags,
          BigInt(input.output.satoshis),
        )

        if (!isValid) {
          return {
            success: false,
            error: `Input ${i} script verification failed: ${interpreter.errstr}`,
          }
        }
      } catch (error: unknown) {
        return {
          success: false,
          error: `Input ${i} script verification error: ${error instanceof Error ? error.message : String(error)}`,
        }
      }
    }

    return { success: true }
  }

  /**
   * Check if coinbase
   */
  isCoinbase(): boolean {
    return (
      this.inputs.length === 1 &&
      this.inputs[0].prevTxId.equals(Transaction.NULL_HASH) &&
      this.inputs[0].outputIndex === 0xffffffff
    )
  }

  /**
   * Extract coinbase transaction data.
   *
   * Parses:
   * - scriptSig: Extra nonce, pool tags, and miner identification data
   * - OP_RETURN output: COINBASE_PREFIX and block height
   * - minerOutput: The reward output
   *
   * Reference: lotusd/src/miner.cpp CreateNewBlock(), IncrementExtraNonce()
   *
   * @returns CoinbaseData if this is a coinbase transaction, null otherwise
   */
  getCoinbaseData(): CoinbaseData | null {
    if (!this.isCoinbase()) {
      return null
    }

    const input = this.inputs[0]
    const scriptSigData = this._parseCoinbaseScriptSig(input.scriptBuffer)

    const result: CoinbaseData = {
      scriptSig: scriptSigData,
      dataOutputs: [],
    }

    // Parse first output (OP_RETURN with prefix + height)
    const firstOutput = this.outputs[0]
    if (firstOutput?.script.isDataOut()) {
      const chunks = firstOutput.script.chunks
      if (chunks[1]?.buf) {
        result.prefix = chunks[1].buf
      }
      if (chunks[2]?.buf) {
        // Use existing ScriptNum class — matches lotusd CScriptNum encoding
        result.height = Number(ScriptNum.fromBuffer(chunks[2].buf).value)
      }
    }

    // Miner reward output
    if (this.outputs[1]) {
      result.minerOutput = this.outputs[1]
    }

    // Additional OP_RETURN outputs
    for (let i = 2; i < this.outputs.length; i++) {
      if (this.outputs[i].script.isDataOut()) {
        result.dataOutputs.push(this.outputs[i])
      }
    }

    return result
  }

  /**
   * Add input without checking
   */
  uncheckedAddInput(input: Input): Transaction {
    Preconditions.checkArgument(
      input instanceof Input,
      'input must be an Input',
    )
    this.inputs.push(input)
    this._inputAmount = undefined
    this._updateChangeOutput()
    return this
  }

  // Private helper methods

  /**
   * Parse coinbase scriptSig.
   *
   * Handles multiple formats:
   * 1. lotusd standard: CScriptNum(extraNonce) + "/EB.../" ASCII
   * 2. Custom pools: Arbitrary data pushes (e.g., "Lotusia Pool 🪷")
   * 3. Legacy: OP_0 + padding bytes
   *
   * @param scriptSig - Raw scriptSig buffer
   */
  private _parseCoinbaseScriptSig(scriptSig: Buffer): CoinbaseScriptSigData {
    const result: CoinbaseScriptSigData = {
      raw: scriptSig,
      asciiStrings: [],
      script: Script.fromBuffer(scriptSig),
    }

    // Parse as Script to get structured chunks
    const chunks = result.script.chunks

    for (let i = 0; i < chunks.length; i++) {
      const chunk = chunks[i]
      const op = chunk.opcodenum

      // Skip OP_0 (often used as placeholder)
      if (op === 0) {
        continue
      }

      // Extract pushed data
      if (chunk.buf) {
        // Try to decode as UTF-8 string
        const str = this._tryDecodeString(chunk.buf)
        if (str) {
          result.asciiStrings.push(str)
        }

        // Try to parse as CScriptNum (for extra nonce)
        // Only consider first data push as potential extra nonce
        if (i === 0 && chunk.buf.length <= 8) {
          try {
            // Use requireMinimal=false to handle non-minimal encodings
            const scriptNum = ScriptNum.fromBuffer(chunk.buf, false)
            const num = Number(scriptNum.value)
            if (num >= 0) {
              result.extraNonce = num
            }
          } catch {
            // Not a valid ScriptNum, ignore
          }
        }
      }
    }

    // Identify pool tag
    result.poolTag = this._identifyPoolTag(result.asciiStrings)

    return result
  }

  /**
   * Try to decode buffer as string (UTF-8 or ASCII).
   *
   * @param buf - Buffer to decode
   * @returns Decoded string if mostly printable, undefined otherwise
   */
  private _tryDecodeString(buf: Buffer): string | undefined {
    if (buf.length < 2) {
      return undefined
    }

    // Try UTF-8 first (handles emoji, etc.)
    const str = buf.toString('utf8')
    // Check if mostly printable
    const printableRatio =
      [...str].filter(c => {
        const code = c.codePointAt(0) || 0
        return code >= 32 || code === 10 || code === 13
      }).length / str.length

    if (printableRatio >= 0.8) {
      return str.trim()
    }

    return undefined
  }

  /**
   * Identify pool/miner tag from ASCII strings.
   *
   * Priority:
   * 1. Excessive block size tag: "/EB.../"
   * 2. Any "/.../" formatted string
   * 3. First meaningful string (pool name)
   *
   * @param strings - Array of decoded strings
   * @returns Best-guess pool tag or undefined
   */
  private _identifyPoolTag(strings: string[]): string | undefined {
    // Priority 1: EB tag (lotusd standard)
    for (const str of strings) {
      if (str.startsWith('/EB') && str.endsWith('/')) {
        return str
      }
    }

    // Priority 2: Any slash-delimited tag
    for (const str of strings) {
      if (str.startsWith('/') && str.endsWith('/') && str.length > 2) {
        return str
      }
    }

    // Priority 3: First non-empty string
    return strings.find(s => s.length >= 2)
  }

  /**
   * Parse block height from coinbase output data.
   * Uses existing ScriptNum class for CScriptNum compatibility.
   *
   * @param buf - Height data encoded as CScriptNum
   * @returns Block height as number, or undefined if parsing fails
   */
  private _parseCoinbaseHeight(buf: Buffer): number | undefined {
    if (buf.length === 0) {
      return undefined
    }

    try {
      const scriptNum = ScriptNum.fromBuffer(buf)
      return Number(scriptNum.value)
    } catch {
      return undefined
    }
  }

  private _newOutputOrder(newOutputs: Output[]): Transaction {
    // The requested order is a permutation of the same output objects:
    // reordering is the point of sortOutputs and shuffleOutputs, so what
    // must hold is the same element set (no drop, no duplicate, no
    // substitute) — not the same order. The split marker pin (ADR 004,
    // rule 1) happens in sortOutputs before this check, so the marker stays
    // last under any ordering.
    const isInvalidSorting =
      this.outputs.length !== newOutputs.length ||
      this.outputs.some(output => !newOutputs.includes(output))

    if (isInvalidSorting) {
      throw new BitcoreError(
        'Invalid sorting: outputs must contain the same elements',
      )
    }

    if (this._changeIndex !== undefined) {
      const changeOutput = this.outputs[this._changeIndex]
      this._changeIndex = newOutputs.findIndex(
        output => output === changeOutput,
      )
    }

    this.outputs = newOutputs
    return this
  }

  private _fromNonP2SH(utxo: UnspentOutput): void {
    let clazz: typeof Input
    const unspentOutput = new UnspentOutput(utxo)

    if (unspentOutput.script.isTaprootOut()) {
      // Check if this is a MuSig2 Taproot input
      if (
        unspentOutput.keyAggContext &&
        unspentOutput.mySignerIndex !== undefined
      ) {
        // validate that we have the internalPubKey and merkleRoot
        // these are required for MuSig2 Taproot inputs
        if (!unspentOutput.internalPubKey || !unspentOutput.merkleRoot) {
          throw new BitcoreError(
            'MuSig2 Taproot input requires internalPubKey and merkleRoot',
          )
        }
        clazz = MuSig2TaprootInput
        // Create MuSig2TaprootInput with key aggregation context
        const input = new MuSig2TaprootInput({
          output: new Output({
            script: unspentOutput.script,
            satoshis: unspentOutput.satoshis,
          }),
          prevTxId: unspentOutput.txId,
          outputIndex: unspentOutput.outputIndex,
          script: new Script(),
          keyAggContext: unspentOutput.keyAggContext,
          mySignerIndex: unspentOutput.mySignerIndex,
          internalPubKey: unspentOutput.internalPubKey,
          merkleRoot: unspentOutput.merkleRoot,
        })
        this.addInput(input)
        return
      }
      // validate that we have the internalPubKey (required for Taproot inputs)
      // if there is no merkleroot provided, assume key-path spend and use zero buffer
      if (!unspentOutput.internalPubKey) {
        throw new BitcoreError('Taproot input requires internalPubKey')
      }
      clazz = TaprootInput
      // Create TaprootInput with internal key and merkle root if provided
      // If merkleRoot is not provided, default to zero (key-path only)
      const taprootInput = new TaprootInput({
        output: new Output({
          script: unspentOutput.script,
          satoshis: unspentOutput.satoshis,
        }),
        prevTxId: unspentOutput.txId,
        outputIndex: unspentOutput.outputIndex,
        script: new Script(),
        internalPubKey: unspentOutput.internalPubKey,
        merkleRoot: unspentOutput.merkleRoot || BufferUtil.alloc(32),
      })
      this.addInput(taprootInput)
      return
    } else if (unspentOutput.script.isPublicKeyHashOut()) {
      clazz = PublicKeyHashInput
    } else if (unspentOutput.script.isPublicKeyOut()) {
      clazz = PublicKeyInput
    } else {
      clazz = Input
    }

    this.addInput(
      new clazz({
        output: new Output({
          script: unspentOutput.script,
          satoshis: unspentOutput.satoshis,
        }),
        prevTxId: unspentOutput.txId,
        outputIndex: unspentOutput.outputIndex,
        script: new Script(),
      }),
    )
  }

  private _fromMultisigUtxo(
    utxo: UnspentOutput,
    pubkeys: PublicKey[],
    threshold: number,
    opts?: { noSorting?: boolean },
  ): void {
    Preconditions.checkArgument(
      threshold <= pubkeys.length,
      'Number of required signatures must be greater than the number of public keys',
    )
    const unspentOutput = new UnspentOutput(utxo)
    if (unspentOutput.script.isMultisigOut()) {
      this.addInput(
        new MultisigInput(
          new Input({
            output: new Output({
              script: unspentOutput.script,
              satoshis: unspentOutput.satoshis,
            }),
            prevTxId: unspentOutput.txId,
            outputIndex: unspentOutput.outputIndex,
            script: new Script(),
          }),
          pubkeys,
          threshold,
          undefined,
          opts,
        ),
      )
    } else if (unspentOutput.script.isScriptHashOut()) {
      this.addInput(
        new MultisigScriptHashInput(
          new Input({
            output: new Output({
              script: unspentOutput.script,
              satoshis: unspentOutput.satoshis,
            }),
            prevTxId: unspentOutput.txId,
            outputIndex: unspentOutput.outputIndex,
            script: new Script(),
          }),
          pubkeys,
          threshold,
          undefined,
          opts,
        ),
      )
    } else {
      throw new Error('Unsupported script type')
    }
  }

  private _updateChangeOutput(): void {
    if (!this._changeScript) {
      return
    }
    this._clearSignatures()
    if (this._changeIndex !== undefined) {
      this._removeOutput(this._changeIndex)
    }
    const available = this._getUnspentValue()
    const fee = this.getFee()
    const changeAmount = available - fee
    if (changeAmount >= Transaction.DUST_AMOUNT) {
      // A split marker must stay the last output (ADR 004, rule 1), so
      // change slots in before it when one is present.
      const markerIndex =
        this.outputs.length > 0 &&
        this.outputs[this.outputs.length - 1].isSplitMarkerScript()
          ? this.outputs.length - 1
          : this.outputs.length
      this._changeIndex = markerIndex
      this.outputs.splice(
        markerIndex,
        0,
        new Output({
          script: this._changeScript,
          satoshis: changeAmount,
        }),
      )
      this._outputAmount = undefined
    } else {
      this._changeIndex = undefined
    }
  }

  private _getUnspentValue(): number {
    return this._getInputAmount() - this._getOutputAmount()
  }

  private _clearSignatures(): void {
    for (const input of this.inputs) {
      input.clearSignatures()
    }
  }

  private _estimateFee(): number {
    const estimatedSize = this._estimateSize()
    const available = this._getUnspentValue()
    const feeRate =
      this._feePerByte || (this._feePerKb || Transaction.FEE_PER_KB) / 1000
    const getFee = (size: number) => size * feeRate
    const fee = Math.ceil(getFee(estimatedSize))
    const feeWithChange = Math.ceil(
      getFee(estimatedSize) + getFee(Transaction.CHANGE_OUTPUT_MAX_SIZE),
    )
    if (!this._changeScript || available <= feeWithChange) {
      return fee
    }
    return feeWithChange
  }

  /**
   * Calculate varint size for a number
   */
  private static _getVarintSize(n: number): number {
    if (n < 253) return 1
    if (n < 0x10000) return 3
    if (n < 0x100000000) return 5
    return 9
  }

  private _estimateSize(): number {
    // Version (4 bytes)
    let result = 4

    // Input count varint
    result += Transaction._getVarintSize(this.inputs.length)

    // For each input:
    for (const input of this.inputs) {
      // prevTxId: 32 bytes (already reversed)
      // outputIndex: 4 bytes
      // sequence: 4 bytes
      result += 40

      // Script length varint + script content
      const scriptSigLen = input._estimateSize()
      result += Transaction._getVarintSize(scriptSigLen)
      result += scriptSigLen
    }

    // Output count varint
    result += Transaction._getVarintSize(this.outputs.length)

    // For each output:
    for (const output of this.outputs) {
      // Use Output's getSize() method which includes:
      // - 8 bytes for value (UInt64LE)
      // - varint for script length
      // - script content
      result += output.getSize()
    }

    // LockTime: 4 bytes
    result += 4

    return result
  }

  private _removeOutput(index: number): void {
    this.outputs.splice(index, 1)
    this._outputAmount = undefined
  }

  private _addOutput(output: Output): void {
    this.outputs.push(output)
    this._outputAmount = undefined
  }
}

// Note: Transaction.Input and Transaction.Output static properties removed
// to avoid circular dependency issues. Import Input/Output directly instead.

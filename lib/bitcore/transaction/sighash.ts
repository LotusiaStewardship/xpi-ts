import { Signature } from '../crypto/signature'
import { Script } from '../script'
import { Output } from './output'
import { BufferReader } from '../encoding/bufferreader'
import { BufferWriter } from '../encoding/bufferwriter'
import { BN } from '../crypto/bn'
import { Hash } from '../crypto/hash'
import { ECDSA } from '../crypto/ecdsa'
import { Schnorr } from '../crypto/schnorr'
import { Preconditions } from '../util/preconditions'
import { BufferUtil } from '../util/buffer'
import { Interpreter } from '../script/interpreter'
import { PrivateKey } from '../privatekey'
import { PublicKey } from '../publickey'
import { Transaction } from './transaction'
import { Input } from './input'
import {
  CHAIN_FORK_ID,
  CHAIN_FORK_ID_HEX,
  type ForkId,
} from '../chain'
import type { Buffer } from 'buffer/'

export interface TransactionLike {
  /** This array is also used */
  inputs: Array<{
    prevTxId: Buffer
    outputIndex: number
    sequenceNumber: number
    script?: Script | null
  }>
  outputs: Array<{
    satoshis: number
    script?: Script
    toBufferWriter(writer: BufferWriter): void
  }>
  spentOutputs?: Output[]
  toBuffer(): Buffer
  version?: number
  nLockTime?: number
}

/**
 * Execution context committed by SIGHASH_LOTUS.
 *
 * lotusd commits this for every signature checked inside a script: the plain
 * script being executed (the scriptPubKey, or the redeem script for P2SH), or
 * the tapleaf hash for a tapscript spend. Taproot key-path spends commit no
 * execution data at all.
 *
 * When omitted, the hash of the subscript being signed is used, which is the
 * consensus form for plain and P2SH spends. Pass `null` to commit no execution
 * data (taproot key path).
 *
 * Reference: lotusd/src/script/script_exec_data.h
 */
export interface LotusExecutionData {
  /** Double SHA256 of the executed script, or the tapleaf hash. */
  executedScriptHash?: Buffer
  /**
   * Opcode position of the last executed OP_CODESEPARATOR.
   *
   * The default (0xffffffff) is correct only when the script does not execute
   * a separator. A signer for a script that does must supply the position
   * that execution reaches; local verification catches a mismatch.
   */
  codeseparatorPos?: number
}

const SIGHASH_SINGLE_BUG_CONST =
  '0000000000000000000000000000000000000000000000000000000000000001'
const BITS_64_ON_CONST = 'ffffffffffffffff'
const NULL_HASH = BufferUtil.from(
  '0000000000000000000000000000000000000000000000000000000000000000',
  'hex',
)

/**
 * The refusal signers must report for a disallowed signature hash type
 * while the chain anchor rule (ADR 004, rule 3) is active. The wording
 * matches lotusd's CHAIN_ANCHOR_SIGHASH_REFUSAL so wallet, node and library
 * errors name the same rule.
 *
 * Reference: lotusd/src/consensus/chain_anchor.h
 */
export const CHAIN_ANCHOR_SIGHASH_REFUSAL =
  'SIGHASH_NONE and SIGHASH_SINGLE are refused by the chain anchor rule ' +
  '(ADR 004): signatures must use SIGHASH_ALL while the split marker rules ' +
  'are active'

/**
 * Normalize a chain anchor to the 32 raw bytes appended to a signature
 * preimage (ADR 004, rule 2).
 *
 * Accepted forms:
 * - a hex string: the anchor block hash in display (RPC) order, as signers
 *   hold it as a network constant (`MAINNET_CHAIN_ANCHOR_HEX`); it is
 *   reversed to internal byte order here
 * - a 32-byte Buffer: the raw bytes appended to the preimage, in internal
 *   byte order (already normalized; passing the output of this function
 *   back is a no-op)
 *
 * `null`/`undefined` mean the ADR 004 rules are not active: preimages stay
 * byte-identical to ADR 003.
 *
 * Reference: lotusd/src/consensus/chain_anchor.h (GetChainAnchorBlockHash)
 */
export function chainAnchorToInternal(
  chainAnchor: Buffer | string | null | undefined,
): Buffer | null {
  if (chainAnchor === null || chainAnchor === undefined) {
    return null
  }
  let anchor: Buffer
  if (typeof chainAnchor === 'string') {
    anchor = BufferUtil.from(chainAnchor, 'hex')
  } else if (BufferUtil.isBuffer(chainAnchor)) {
    anchor = chainAnchor
  } else {
    throw new Error(
      'chainAnchor must be a 32-byte buffer or a display-order hex string',
    )
  }
  if (anchor.length !== 32) {
    throw new Error(
      `chainAnchor must be 32 bytes, got ${anchor.length}`,
    )
  }
  if (typeof chainAnchor === 'string') {
    // Display (RPC) order; the preimage carries internal byte order.
    return BufferUtil.from(anchor).reverse()
  }
  return anchor
}

/**
 * Whether a sighash type is refused while the chain anchor rule (ADR 004,
 * rule 3) is active: NONE and SINGLE, with or without ANYONECANPAY, for
 * every algorithm.
 *
 * Reference: lotusd/src/consensus/chain_anchor.h (ChainAnchorRuleRefusesSigHash)
 */
export function chainAnchorRuleRefusesSigHash(sighashType: number): boolean {
  const baseType = sighashType & 0x1f
  return (
    baseType === Signature.SIGHASH_NONE ||
    baseType === Signature.SIGHASH_SINGLE
  )
}

// Sighash algorithm mask (bits 5-6 determine the algorithm)
// From lotusd/src/script/sighashtype.h — canonical constant on Signature class
const SIGHASH_ALGORITHM_MASK = Signature.SIGHASH_ALGORITHM_MASK

// By default, we sign with sighash_forkid
const DEFAULT_SIGN_FLAGS_CONST = 1 << 16 // SCRIPT_ENABLE_SIGHASH_FORKID

/**
 * Calculate merkle root and height from an array of hashes
 *
 * Implements the Lotus merkle tree algorithm used in SIGHASH_LOTUS.
 *
 * Algorithm:
 * 1. If array is empty, return null hash and height 0
 * 2. Start with height = 1
 * 3. While more than 1 hash remains:
 *    - Increment height
 *    - If odd number of hashes, append null hash (0x00...00)
 *    - Hash pairs: hash256(hash[i] + hash[i+1])
 *    - Continue with resulting hashes
 * 4. Return final hash and height
 *
 * Reference: lotusd/src/consensus/merkle.cpp ComputeMerkleRoot()
 * Python ref: lotusd/test/functional/test_framework/messages.py get_merkle_root()
 *
 * @param hashes - Array of 32-byte hash buffers
 * @returns Object with root (32-byte Buffer) and height (number)
 */
function getMerkleRoot(hashes: Buffer[]): { root: Buffer; height: number } {
  if (hashes.length === 0) {
    return { root: NULL_HASH, height: 0 }
  }

  let currentHashes = [...hashes]
  let height = 1

  while (currentHashes.length > 1) {
    height++
    const newHashes: Buffer[] = []

    for (let i = 0; i < currentHashes.length; i += 2) {
      const left = currentHashes[i]
      const right =
        i + 1 < currentHashes.length ? currentHashes[i + 1] : NULL_HASH

      // Hash the pair
      const combined = BufferUtil.concat([left, right])
      const pairHash = Hash.sha256sha256(combined)
      newHashes.push(pairHash)
    }

    currentHashes = newHashes
  }

  return { root: currentHashes[0], height }
}

/**
 * Calculate sighash for Lotus signatures (SIGHASH_LOTUS)
 *
 * This implements the Lotus-specific sighash algorithm which provides:
 * - Merkle tree commitments for inputs and outputs
 * - Support for taproot/tapscript execution data
 * - More efficient batch validation
 * - Better scaling properties
 *
 * The algorithm differs from BIP143 by using merkle roots instead of simple hashes,
 * which allows for more efficient validation and future optimizations.
 *
 * Requirements:
 * - Must have SIGHASH_LOTUS (0x60) flag set
 * - Must have SIGHASH_FORKID (0x40) flag set (LOTUS implies FORKID)
 * - Must provide spent outputs for all inputs
 *
 * Reference: lotusd/src/script/interpreter.cpp lines 1782-1846
 * Python ref: lotusd/test/functional/test_framework/script.py lines 765-813
 *
 * @param transaction - The transaction being signed
 * @param sighashType - Signature hash type (must include SIGHASH_LOTUS | SIGHASH_FORKID)
 * @param inputNumber - Index of the input being signed
 * @param spentOutputs - Array of outputs being spent (one for each input)
 * @param executedScriptHash - Optional: hash of the script being executed (for tapscript)
 * @param codeseparatorPos - Optional: position of last OP_CODESEPARATOR (default: 0xFFFFFFFF)
 * @returns 32-byte signature hash
 * @throws Error if validation fails or required data is missing
 */
function sighashForLotus(
  transaction: TransactionLike,
  sighashType: number,
  inputNumber: number,
  spentOutputs: Output[],
  executedScriptHash?: Buffer,
  codeseparatorPos: number = 0xffffffff,
  chainAnchor?: Buffer | null,
): Buffer {
  Preconditions.checkArgument(
    spentOutputs.length === transaction.inputs.length,
    'Must provide spent output for each input',
  )
  Preconditions.checkArgument(
    inputNumber < transaction.inputs.length,
    'Input index out of range',
  )

  // Validate sighash type
  const baseType = sighashType & 0x03
  const unusedBits = sighashType & 0x1c

  if (baseType === 0 || unusedBits !== 0) {
    throw new Error('Invalid sighash type for SIGHASH_LOTUS')
  }

  const input = transaction.inputs[inputNumber]
  const writer = new BufferWriter()

  // 1. Hash type (4 bytes, little-endian)
  writer.writeUInt32LE(sighashType >>> 0)

  // 2. Hash of (spend_type, prevout, nSequence, spent_output)
  const spendType = executedScriptHash ? 2 : 0
  const inputHashWriter = new BufferWriter()

  inputHashWriter.writeUInt8(spendType)

  // Prevout (txid + output index)
  inputHashWriter.writeReverse(input.prevTxId)
  inputHashWriter.writeUInt32LE(input.outputIndex)

  // Sequence
  inputHashWriter.writeUInt32LE(input.sequenceNumber)

  // Spent output (value + script)
  const spentOutput = spentOutputs[inputNumber]
  inputHashWriter.writeUInt64LEBN(new BN(spentOutput.satoshis))
  inputHashWriter.writeVarLengthBuffer(spentOutput.scriptBuffer)

  const inputHash = Hash.sha256sha256(inputHashWriter.toBuffer())
  writer.write(inputHash)

  // 3. If execdata exists: codeseparator_pos and executed_script_hash
  if (executedScriptHash) {
    Preconditions.checkArgument(
      executedScriptHash.length === 32,
      'executed_script_hash must be 32 bytes',
    )
    writer.writeUInt32LE(codeseparatorPos)
    writer.write(executedScriptHash)
  }

  // 4. If not ANYONECANPAY: input_index, inputs_spent_outputs_merkle_root, total_input_amount
  if (!(sighashType & Signature.SIGHASH_ANYONECANPAY)) {
    writer.writeUInt32LE(inputNumber)

    // Calculate merkle root of all spent outputs
    const spentOutputHashes = spentOutputs.map(output => {
      const w = new BufferWriter()
      w.writeUInt64LEBN(new BN(output.satoshis))
      w.writeVarLengthBuffer(output.scriptBuffer)
      return Hash.sha256sha256(w.toBuffer())
    })
    const spentOutputsMerkle = getMerkleRoot(spentOutputHashes)
    writer.write(spentOutputsMerkle.root)

    // Total input amount (in satoshis, 8 bytes little-endian)
    const totalInputAmount = spentOutputs.reduce(
      (sum, output) => sum + output.satoshis,
      0,
    )
    writer.writeUInt64LEBN(new BN(totalInputAmount))
  }

  // 5. If ALL: total_output_amount (8 bytes little-endian)
  if (baseType === Signature.SIGHASH_ALL) {
    const totalOutputAmount = transaction.outputs.reduce(
      (sum, output) => sum + output.satoshis,
      0,
    )
    writer.writeUInt64LEBN(new BN(totalOutputAmount))
  }

  // 6. Version
  writer.writeUInt32LE(transaction.version || 2)

  // 7. If not ANYONECANPAY: inputs_merkle_root and inputs_merkle_height
  if (!(sighashType & Signature.SIGHASH_ANYONECANPAY)) {
    // Calculate merkle root of inputs (prevout + nSequence)
    const inputHashes = transaction.inputs.map(inp => {
      const w = new BufferWriter()
      w.writeReverse(inp.prevTxId)
      w.writeUInt32LE(inp.outputIndex)
      w.writeUInt32LE(inp.sequenceNumber)
      return Hash.sha256sha256(w.toBuffer())
    })
    const inputsMerkle = getMerkleRoot(inputHashes)
    writer.write(inputsMerkle.root)
    writer.writeUInt8(inputsMerkle.height)
  }

  // 8. If SINGLE: hash of output at input_index
  if (baseType === Signature.SIGHASH_SINGLE) {
    if (inputNumber >= transaction.outputs.length) {
      throw new Error('SIGHASH_SINGLE: no corresponding output for input')
    }
    const w = new BufferWriter()
    transaction.outputs[inputNumber].toBufferWriter(w)
    const outputHash = Hash.sha256sha256(w.toBuffer())
    writer.write(outputHash)
  }

  // 9. If ALL: outputs_merkle_root and outputs_merkle_height
  if (baseType === Signature.SIGHASH_ALL) {
    const outputHashes = transaction.outputs.map(output => {
      const w = new BufferWriter()
      output.toBufferWriter(w)
      return Hash.sha256sha256(w.toBuffer())
    })
    const outputsMerkle = getMerkleRoot(outputHashes)
    writer.write(outputsMerkle.root)
    writer.writeUInt8(outputsMerkle.height)
  }

  // 10. Locktime
  writer.writeUInt32LE(transaction.nLockTime || 0)

  // 11. ADR 004, rule 2: the preimage ends with the validating chain's
  // anchor block hash in internal byte order, taproot exec data included.
  // A null anchor leaves the ADR 003 preimage untouched.
  if (chainAnchor) {
    writer.write(chainAnchor)
  }

  // Final hash -- DO NOT REVERSE BYTES
  return Hash.sha256sha256(writer.toBuffer())
}

/**
 * Calculate sighash for ForkId signatures (BIP143)
 */
function sighashForForkId(
  transaction: TransactionLike,
  sighashType: number,
  inputNumber: number,
  subscript: Script,
  satoshisBN: BN,
  chainAnchor?: Buffer | null,
): Buffer {
  const input = transaction.inputs[inputNumber]
  Preconditions.checkArgument(
    satoshisBN instanceof BN,
    'For ForkId=0 signatures, satoshis or complete input must be provided',
  )

  let hashPrevouts = BufferUtil.emptyBuffer(32)
  let hashSequence = BufferUtil.emptyBuffer(32)
  let hashOutputs = BufferUtil.emptyBuffer(32)

  if (!(sighashType & Signature.SIGHASH_ANYONECANPAY)) {
    hashPrevouts = GetPrevoutHash(transaction)
  }

  if (
    !(sighashType & Signature.SIGHASH_ANYONECANPAY) &&
    (sighashType & 31) !== Signature.SIGHASH_SINGLE &&
    (sighashType & 31) !== Signature.SIGHASH_NONE
  ) {
    hashSequence = GetSequenceHash(transaction)
  }

  if (
    (sighashType & 31) !== Signature.SIGHASH_SINGLE &&
    (sighashType & 31) !== Signature.SIGHASH_NONE
  ) {
    hashOutputs = GetOutputsHash(transaction)
  } else if (
    (sighashType & 31) === Signature.SIGHASH_SINGLE &&
    inputNumber < transaction.outputs.length
  ) {
    hashOutputs = GetOutputsHash(transaction, inputNumber)
  }

  const writer = new BufferWriter()

  // Version
  writer.writeUInt32LE(transaction.version || 2)

  // Input prevouts/nSequence (none/all, depending on flags)
  writer.write(hashPrevouts)
  writer.write(hashSequence)

  // The input being signed (replacing the scriptSig with scriptCode + amount)
  writer.writeReverse(input.prevTxId)
  writer.writeUInt32LE(input.outputIndex)
  writer.writeVarintNum(subscript.toBuffer().length)
  writer.write(subscript.toBuffer())
  writer.writeUInt64LEBN(satoshisBN)
  writer.writeUInt32LENumber(input.sequenceNumber)

  // Outputs (none/one/all, depending on flags)
  writer.write(hashOutputs)

  // Locktime
  writer.writeUInt32LE(transaction.nLockTime || 0)

  // Sighash type
  writer.writeUInt32LE(sighashType >>> 0)

  // ADR 004, rule 2: the preimage ends with the validating chain's anchor
  // block hash in internal byte order. A null anchor leaves the ADR 003
  // preimage untouched.
  if (chainAnchor) {
    writer.write(chainAnchor)
  }

  const buf = writer.toBuffer()
  const hash = Hash.sha256sha256(buf)
  // DO NOT read these bytes in reverse
  // This will order the bytes in little-endian, but this must be big-endian
  return new BufferReader(hash).read(32)
}

/**
 * Calculate sighash for legacy signatures
 */
function sighashLegacy(
  transaction: TransactionLike,
  sighashType: number,
  inputNumber: number,
  subscript: Script,
  chainAnchor?: Buffer | null,
): Buffer {
  const input = transaction.inputs[inputNumber]

  function getHash(w: BufferWriter): Buffer {
    const buf = w.toBuffer()
    return Hash.sha256sha256(buf)
  }

  const writer = new BufferWriter()

  // Version
  writer.writeUInt32LE(2) // Assuming version 2

  // Input count
  writer.writeVarintNum(transaction.inputs.length)

  // Inputs
  for (let i = 0; i < transaction.inputs.length; i++) {
    const txInput = transaction.inputs[i]
    writer.writeReverse(txInput.prevTxId)
    writer.writeUInt32LE(txInput.outputIndex)

    if (i === inputNumber) {
      writer.writeVarLengthBuffer(subscript.toBuffer())
    } else {
      writer.writeVarintNum(0) // Empty script
    }

    writer.writeUInt32LENumber(txInput.sequenceNumber)
  }

  // Output count
  writer.writeVarintNum(transaction.outputs.length)

  // Outputs
  if (
    (sighashType & 31) !== Signature.SIGHASH_SINGLE &&
    (sighashType & 31) !== Signature.SIGHASH_NONE
  ) {
    for (const output of transaction.outputs) {
      output.toBufferWriter(writer)
    }
  } else if (
    (sighashType & 31) === Signature.SIGHASH_SINGLE &&
    inputNumber < transaction.outputs.length
  ) {
    transaction.outputs[inputNumber].toBufferWriter(writer)
  }

  // Locktime
  writer.writeUInt32LE(transaction.nLockTime || 0)

  // Sighash type
  writer.writeUInt32LE(sighashType)

  // ADR 004, rule 2: the preimage ends with the validating chain's anchor
  // block hash in internal byte order. A null anchor leaves the ADR 003
  // preimage untouched.
  if (chainAnchor) {
    writer.write(chainAnchor)
  }

  return getHash(writer)
}

/**
 * Calculate the sighash for a transaction
 *
 * This function routes to the appropriate sighash algorithm based on flags:
 * - SIGHASH_LOTUS (0x60): Lotus sighash with merkle trees
 * - SIGHASH_FORKID (0x40): BIP143 sighash
 * - Legacy (0x00): Original Bitcoin sighash
 *
 * Note: SIGHASH_LOTUS requires spent outputs for all inputs to be available
 * in the transaction.spentOutputs property.
 *
 * ADR 004: passing a `chainAnchor` opts this signature into the split
 * marker rules (rules 2 and 3): the anchor's 32 raw bytes end every
 * preimage (legacy, BIP143 and LOTUS, taproot exec-data path included),
 * and SIGHASH_NONE / SIGHASH_SINGLE are refused. Omitting it — the
 * default — leaves every preimage byte-identical to ADR 003. The anchor is
 * signing policy the caller holds as a network constant, exactly like the
 * fork id: this offline library never guesses activation from the wall
 * clock.
 *
 * Reference: lotusd/src/script/interpreter.cpp (SignatureHash)
 * Reference: lotusd/src/consensus/chain_anchor.h
 *
 * @param transaction - The transaction being signed (must have spentOutputs for LOTUS)
 * @param sighashType - Signature hash type flags
 * @param inputNumber - Index of input being signed
 * @param subscript - Script being executed/signed
 * @param satoshisBN - Value of output being spent (required for FORKID/LOTUS)
 * @param flags - Script validation flags
 * @param execData - SIGHASH_LOTUS execution context
 * @param chainAnchor - ADR 004 chain anchor: a display-order hex string or
 *   32-byte internal-order buffer; null/undefined keeps ADR 003 preimages
 * @returns 32-byte signature hash
 * @throws Error if the chain anchor rule is active and the sighash type is
 *   SIGHASH_NONE or SIGHASH_SINGLE
 */
function sighash(
  transaction: TransactionLike,
  sighashType: number,
  inputNumber: number,
  subscript: Script,
  satoshisBN?: BN,
  flags?: number,
  execData?: LotusExecutionData | null,
  chainAnchor?: Buffer | string | null,
): Buffer {
  if (flags === undefined) {
    flags = DEFAULT_SIGN_FLAGS_CONST
  }

  // ADR 004, rules 2 and 3: the anchor gate. An anchor present means the
  // rules are active: NONE and SINGLE are refused here, at the single
  // dispatch both signing and verifying go through, and every serializer
  // below ends its preimage with the anchor. Reference: lotusd
  // SignatureHash() fetches the anchor at this same point and refuses the
  // same base types.
  const anchor = chainAnchorToInternal(chainAnchor)
  if (anchor && chainAnchorRuleRefusesSigHash(sighashType)) {
    throw new Error(CHAIN_ANCHOR_SIGHASH_REFUSAL)
  }

  // Copy transaction
  const txcopy = Transaction.shallowCopy(transaction as Transaction)

  // Copy script
  subscript = new Script(subscript)

  // Handle replay protection
  if (flags & Interpreter.SCRIPT_ENABLE_REPLAY_PROTECTION) {
    // Commit the signature to the Lotus chain fork id. Signatures made for
    // another chain (including the old 0xffdead transform) are invalid here,
    // and signatures made here are invalid there.
    //
    // Reference: lotusd/src/script/interpreter.cpp SignatureHash()
    sighashType = (CHAIN_FORK_ID << 8) | (sighashType & 0xff)
  }

  // Determine which sighash algorithm to use based on algorithm bits (bits 5-6)
  const algorithmBits = sighashType & SIGHASH_ALGORITHM_MASK

  // Check for SIGHASH_LOTUS (algorithm bits == 0x60)
  if (
    algorithmBits === Signature.SIGHASH_LOTUS &&
    flags & Interpreter.SCRIPT_ENABLE_SIGHASH_FORKID
  ) {
    // SIGHASH_LOTUS requires spent outputs from transaction
    const spentOutputs = transaction.spentOutputs
    if (!spentOutputs || spentOutputs.length !== transaction.inputs.length) {
      throw new Error(
        'SIGHASH_LOTUS requires spent outputs for all inputs (ensure all inputs have output information)',
      )
    }

    // SIGHASH_LOTUS commits the executed script. Plain and P2SH spends commit
    // the script being signed; tapscript spends commit the tapleaf hash; the
    // taproot key path passes `null` and commits no execution data.
    const lotusExecData =
      execData === null
        ? undefined
        : {
            executedScriptHash:
              execData?.executedScriptHash ??
              // lotusd hashes the executed script with its CHash256, which is
              // double SHA256 in this tree.
              Hash.sha256sha256(subscript.toBuffer()),
            codeseparatorPos: execData?.codeseparatorPos ?? 0xffffffff,
          }

    return sighashForLotus(
      txcopy,
      sighashType,
      inputNumber,
      spentOutputs,
      lotusExecData?.executedScriptHash,
      lotusExecData?.codeseparatorPos,
      anchor,
    )
  }

  // Check for SIGHASH_FORKID (algorithm bits == 0x40)
  if (
    algorithmBits === Signature.SIGHASH_FORKID &&
    flags & Interpreter.SCRIPT_ENABLE_SIGHASH_FORKID
  ) {
    return sighashForForkId(
      txcopy,
      sighashType,
      inputNumber,
      subscript,
      satoshisBN!,
      anchor,
    )
  }

  // For no ForkId sighash, separators need to be removed.
  subscript.removeCodeseparators()

  // Blank signatures for other inputs
  for (let i = 0; i < txcopy.inputs.length; i++) {
    txcopy.inputs[i] = new Input({
      prevTxId: txcopy.inputs[i].prevTxId,
      outputIndex: txcopy.inputs[i].outputIndex,
      sequenceNumber: txcopy.inputs[i].sequenceNumber,
      script: Script.empty(),
    })
  }

  txcopy.inputs[inputNumber] = new Input({
    prevTxId: txcopy.inputs[inputNumber].prevTxId,
    outputIndex: txcopy.inputs[inputNumber].outputIndex,
    sequenceNumber: txcopy.inputs[inputNumber].sequenceNumber,
    script: subscript,
  })

  // Handle SIGHASH_NONE and SIGHASH_SINGLE
  if (
    (sighashType & 31) === Signature.SIGHASH_NONE ||
    (sighashType & 31) === Signature.SIGHASH_SINGLE
  ) {
    // Clear all sequence numbers except for the input being signed
    for (let i = 0; i < txcopy.inputs.length; i++) {
      if (i !== inputNumber) {
        txcopy.inputs[i].sequenceNumber = 0
      }
    }
  }

  // Handle SIGHASH_NONE
  if ((sighashType & 31) === Signature.SIGHASH_NONE) {
    txcopy.outputs = []
  } else if ((sighashType & 31) === Signature.SIGHASH_SINGLE) {
    // The SIGHASH_SINGLE bug.
    // https://bitcointalk.org/index.php?topic=260595.0
    if (inputNumber >= txcopy.outputs.length) {
      return BufferUtil.from(SIGHASH_SINGLE_BUG_CONST, 'hex')
    }

    // Truncate outputs to inputNumber + 1
    txcopy.outputs.length = inputNumber + 1

    // Set outputs before inputNumber to have max value and empty script
    for (let i = 0; i < inputNumber; i++) {
      txcopy.outputs[i] = new Output({
        satoshis: BN.fromBuffer(BufferUtil.from(BITS_64_ON_CONST, 'hex')),
        script: Script.empty(),
      })
    }
  }

  // Handle SIGHASH_ANYONECANPAY
  if (sighashType & Signature.SIGHASH_ANYONECANPAY) {
    txcopy.inputs = [txcopy.inputs[inputNumber]]
  }

  // Serialize the transaction
  const buf = new BufferWriter()
    .write(txcopy.toBuffer())
    .writeUInt32LE(sighashType >>> 0)
    .toBuffer()

  // ADR 004, rule 2: the legacy preimage ends with the anchor too.
  if (anchor) {
    const legacyWriter = new BufferWriter().write(buf).write(anchor)
    const legacyHash = Hash.sha256sha256(legacyWriter.toBuffer())
    return new BufferReader(legacyHash).readReverse(32)
  }

  const hash = Hash.sha256sha256(buf)
  // Reverse the hash bytes here because Bitcoin sighash and signature logic expect little-endian order.
  // This is a legacy convention from Satoshi's original implementation, where hashes are often displayed
  // in big-endian for humans but processed in little-endian for signing and validation.
  return new BufferReader(hash).readReverse(32)
}

/**
 * Sign a transaction input
 *
 * Generates a cryptographic signature for a transaction input using the specified
 * signing method (ECDSA or Schnorr) and sighash algorithm.
 *
 * Sighash Algorithm Selection:
 * - If SIGHASH_LOTUS flag is set: Uses Lotus sighash (requires transaction.spentOutputs)
 * - If SIGHASH_FORKID flag is set: Uses BIP143 sighash
 * - Otherwise: Uses legacy Bitcoin sighash
 *
 * @param transaction - The transaction being signed (must have spentOutputs for LOTUS)
 * @param privateKey - Private key to sign with
 * @param sighashType - Signature hash type (e.g., SIGHASH_ALL | SIGHASH_FORKID)
 * @param inputIndex - Index of the input being signed
 * @param subscript - The script being executed/signed
 * @param satoshisBN - Value of the output being spent
 * @param flags - Script validation flags
 * @param signingMethod - 'ecdsa' (default) or 'schnorr'
 * @param execData - SIGHASH_LOTUS execution context; omit for plain scripts,
 *   pass `null` for the taproot key path
 * @param chainAnchor - ADR 004 chain anchor (opts into rules 2 and 3); omit
 *   for ADR 003 preimages
 * @returns Signature object with nhashtype set
 * @throws Error if SIGHASH_LOTUS is used without transaction.spentOutputs
 * @throws Error if the chain anchor rule is active and sighashType is
 *   SIGHASH_NONE or SIGHASH_SINGLE
 */
function sign(
  transaction: TransactionLike,
  privateKey: PrivateKey,
  sighashType: number,
  inputIndex: number,
  subscript: Script,
  satoshisBN?: BN,
  flags?: number,
  signingMethod?: 'ecdsa' | 'schnorr',
  execData?: LotusExecutionData | null,
  chainAnchor?: Buffer | string | null,
): Signature {
  const hashbuf = sighash(
    transaction,
    sighashType,
    inputIndex,
    subscript,
    satoshisBN,
    flags,
    execData,
    chainAnchor,
  )

  signingMethod = signingMethod || 'ecdsa'
  let sig: Signature

  if (signingMethod === 'schnorr') {
    sig = Schnorr.sign(hashbuf, privateKey, 'big')
    sig.nhashtype = sighashType
    return sig
  } else if (signingMethod === 'ecdsa') {
    sig = ECDSA.sign(hashbuf, privateKey, 'big')
    sig.nhashtype = sighashType
    return sig
  } else {
    throw new Error('Invalid signing method. Must be "ecdsa" or "schnorr"')
  }
}

/**
 * Verify a transaction signature
 *
 * Verifies that a signature is valid for the specified transaction input.
 * Automatically uses the correct sighash algorithm based on the signature's
 * nhashtype field (LOTUS, FORKID, or legacy).
 *
 * @param transaction - The transaction being verified (must have spentOutputs for LOTUS)
 * @param signature - The signature to verify (must have nhashtype set)
 * @param publicKey - Public key to verify against
 * @param inputIndex - Index of the input being verified
 * @param subscript - The script being executed
 * @param satoshisBN - Value of the output being spent
 * @param flags - Script validation flags
 * @param signingMethod - 'ecdsa' (default) or 'schnorr'
 * @param execData - SIGHASH_LOTUS execution context; omit for plain scripts,
 *   pass `null` for the taproot key path
 * @param chainAnchor - ADR 004 chain anchor (opts into rules 2 and 3); omit
 *   for ADR 003 preimages
 * @returns true if signature is valid, false otherwise
 * @throws Error if SIGHASH_LOTUS is used without transaction.spentOutputs
 * @throws Error if the chain anchor rule is active and the signature's
 *   sighash type is SIGHASH_NONE or SIGHASH_SINGLE
 */
function verify(
  transaction: TransactionLike,
  signature: Signature,
  publicKey: PublicKey,
  inputIndex: number,
  subscript: Script,
  satoshisBN?: BN,
  flags?: number,
  signingMethod?: 'ecdsa' | 'schnorr',
  execData?: LotusExecutionData | null,
  chainAnchor?: Buffer | string | null,
): boolean {
  Preconditions.checkArgument(
    transaction !== undefined,
    'Transaction is required',
  )
  Preconditions.checkArgument(
    signature !== undefined && signature.nhashtype !== undefined,
    'Signature with nhashtype is required',
  )

  const hashbuf = sighash(
    transaction,
    signature.nhashtype!,
    inputIndex,
    subscript,
    satoshisBN,
    flags,
    execData,
    chainAnchor,
  )

  signingMethod = signingMethod || 'ecdsa'

  // Verify signature using the appropriate method
  if (signingMethod === 'schnorr') {
    return Schnorr.verify(hashbuf, signature, publicKey, 'big')
  } else if (signingMethod === 'ecdsa') {
    return ECDSA.verify(hashbuf, signature, publicKey, 'big')
  } else {
    throw new Error('Invalid signing method. Must be "ecdsa" or "schnorr"')
  }
}

/**
 * Computes the double SHA256 hash of the prevouts (txid + index) of all inputs in the transaction.
 * @param tx - The transaction-like object.
 * @returns Buffer - The double SHA256 hash of all input prevouts.
 */
function GetPrevoutHash(tx: TransactionLike): Buffer {
  const writer = new BufferWriter()

  for (const input of tx.inputs) {
    writer.writeReverse(input.prevTxId)
    writer.writeUInt32LE(input.outputIndex)
  }

  const buf = writer.toBuffer()
  return Hash.sha256sha256(buf)
}

/**
 * Computes the double SHA256 hash of the sequence numbers of all inputs in the transaction.
 * @param tx - The transaction-like object.
 * @returns Buffer - The double SHA256 hash of all input sequence numbers.
 */
function GetSequenceHash(tx: TransactionLike): Buffer {
  const writer = new BufferWriter()

  for (const input of tx.inputs) {
    writer.writeUInt32LENumber(input.sequenceNumber)
  }

  const buf = writer.toBuffer()
  return Hash.sha256sha256(buf)
}

/**
 * Computes the double SHA256 hash of the serialized outputs in the transaction.
 * If n is provided, only that output is hashed.
 * @param tx - The transaction-like object.
 * @param n - Optional output index to hash a single output.
 * @returns Buffer - The double SHA256 hash of outputs.
 */
function GetOutputsHash(tx: TransactionLike, n?: number): Buffer {
  const writer = new BufferWriter()

  if (n === undefined) {
    for (const output of tx.outputs) {
      output.toBufferWriter(writer)
    }
  } else {
    tx.outputs[n].toBufferWriter(writer)
  }

  const buf = writer.toBuffer()
  return Hash.sha256sha256(buf)
}

/**
 * Default sign flags
 */
export const DEFAULT_SIGN_FLAGS = DEFAULT_SIGN_FLAGS_CONST

/**
 * Add the replay-protection flag that commits a signature to a fork id.
 *
 * Signing selects the fork id through the same script flag lotusd derives on
 * verification, so a signature produced for one side of the activation
 * boundary cannot verify on the other.
 *
 * @param forkId - Fork id the signature must commit to
 * @param baseFlags - Script flags required by the signature algorithm
 * @returns Script flags carrying the fork id
 * @throws Error if the fork id cannot verify on this chain
 */
export function signFlagsForForkId(
  forkId: ForkId,
  baseFlags: number = DEFAULT_SIGN_FLAGS_CONST,
): number {
  if (forkId === 0) {
    return baseFlags
  }

  if (forkId !== CHAIN_FORK_ID) {
    // Unreachable for typed callers; JavaScript callers can pass any number.
    const invalid = forkId as unknown as number
    throw new Error(
      `Invalid Lotus fork id 0x${invalid.toString(16)}: only 0 and ` +
        `${CHAIN_FORK_ID_HEX} verify on this chain`,
    )
  }

  return baseFlags | Interpreter.SCRIPT_ENABLE_REPLAY_PROTECTION
}

/**
 * Constants
 */
export const SIGHASH_SINGLE_BUG = SIGHASH_SINGLE_BUG_CONST
export const BITS_64_ON = BITS_64_ON_CONST

/**
 * @namespace Signing
 */
export { sighash, sign, verify }

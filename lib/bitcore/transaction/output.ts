import type { Buffer } from 'buffer/'
import { BN } from '../crypto/bn.js'
import { Preconditions } from '../util/preconditions.js'
import { BitcoreError } from '../errors.js'
import { BufferWriter } from '../encoding/bufferwriter.js'
import { BufferReader } from '../encoding/bufferreader.js'
import { BufferUtil } from '../util/buffer.js'
import { JSUtil } from '../util/js.js'
import { Script } from '../script.js'
import { Opcode } from '../opcode.js'

const MAX_SAFE_INTEGER = 0x1fffffffffffff

/**
 * The split marker value (ADR 004, rule 1): the only negative value an
 * output may carry, chosen because `CTxOut::SetNull()` uses -1.
 *
 * Reference: lotusd/src/consensus/split_marker.h (SPLIT_MARKER_VALUE)
 */
export const SPLIT_MARKER_SATOSHIS = -2

/**
 * The split marker scriptPubKey (ADR 004, rule 1): P2PKH of
 * HASH160("the chain's split block marker string"), hex encoded.
 *
 * Reference: lotusd/src/consensus/split_marker.h (SplitMarkerScript)
 */
export const SPLIT_MARKER_SCRIPT_HEX =
  '76a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac'

/**
 * The marker value as it serializes: -2 in two's-complement little-endian
 * int64 — the least significant byte (0xfe) first, then seven 0xff bytes.
 */
const SPLIT_MARKER_VALUE_BYTES = BufferUtil.from(
  'feffffffffffffff',
  'hex',
)

/**
 * Whether a script buffer is exactly the split marker scriptPubKey.
 *
 * Reference: lotusd/src/consensus/split_marker.h (IsSplitMarkerScript)
 */
export function isSplitMarkerScriptBuffer(scriptBuffer: Buffer): boolean {
  return (
    scriptBuffer.length === SPLIT_MARKER_SCRIPT_HEX.length / 2 &&
    scriptBuffer.toString('hex') === SPLIT_MARKER_SCRIPT_HEX
  )
}

export interface OutputData {
  satoshis?: number | bigint | BN | string
  script?: Script | Buffer | string
  scriptBuffer?: Buffer
}

export interface OutputObject {
  satoshis: number
  script: string
  asm: string
}

/**
 * Represents a transaction output
 */
export class Output {
  // Instance properties
  satoshis!: number
  private _satoshisBN!: BN
  private _scriptBuffer!: Buffer
  private _script?: Script

  constructor(args: OutputData) {
    if (typeof args === 'object' && args !== null) {
      // Resolve the script first: whether -2 satoshis is legal depends on
      // the output carrying the split marker script (ADR 004, rule 1).
      if (BufferUtil.isBuffer(args.script)) {
        this._scriptBuffer = args.script
      } else if (args.scriptBuffer !== undefined) {
        this._scriptBuffer = args.scriptBuffer
      } else if (args.script !== undefined) {
        this.setScript(args.script)
      } else {
        this._scriptBuffer = BufferUtil.alloc(0)
      }

      // Handle satoshis
      if (args.satoshis !== undefined) {
        this.satoshis = this._parseSatoshis(args.satoshis)
      } else {
        this.satoshis = 0
        this._satoshisBN = new BN(0)
      }
    } else {
      throw new TypeError('Unrecognized argument for Output')
    }
  }

  // Factory function to allow calling Output() without 'new'
  static create(args: OutputData): Output {
    return new Output(args)
  }

  /**
   * Parse satoshis from various input types
   *
   * The split marker (ADR 004, rule 1) is the only negative value allowed:
   * exactly -2 satoshis on the exact marker script. Every other negative
   * value is refused, marker script or not.
   */
  private _parseSatoshis(value: number | bigint | BN | string): number {
    if (value instanceof BN) {
      if (value.isNeg()) {
        return this._parseMarkerSatoshis(value.toNumber(), value)
      }
      this._satoshisBN = value
      return value.toNumber()
    } else if (typeof value === 'string') {
      const num = parseInt(value)
      this._checkSatoshisOrMarker(num)
      this._satoshisBN = new BN(num)
      return num
    } else if (typeof value === 'bigint') {
      const num = Number(value)
      this._checkSatoshisOrMarker(num)
      this._satoshisBN = new BN(num)
      return num
    } else {
      this._checkSatoshisOrMarker(value)
      this._satoshisBN = new BN(value)
      return value
    }
  }

  /**
   * Check a numeric satoshi value, admitting the split marker (-2 on the
   * marker script) and refusing every other negative value.
   */
  private _checkSatoshisOrMarker(num: number): void {
    if (num < 0) {
      this._parseMarkerSatoshis(num)
      return
    }
    Preconditions.checkArgument(
      JSUtil.isNaturalNumber(num),
      'Output satoshis is not a natural number',
    )
  }

  /**
   * Accept a negative satoshi value only when it is the split marker: -2
   * satoshis on the exact marker script.
   *
   * Reference: lotusd/src/consensus/tx_check.cpp (CheckTransactionCommon)
   */
  private _parseMarkerSatoshis(num: number, bn?: BN): number {
    if (
      num === SPLIT_MARKER_SATOSHIS &&
      isSplitMarkerScriptBuffer(this._scriptBuffer)
    ) {
      this._satoshisBN = bn ?? new BN(num)
      return num
    }
    throw new Error(
      'Output satoshis is not a natural number: the split marker (ADR 004) ' +
        'is the only negative value an output may carry, and it must be ' +
        'exactly -2 satoshis on the split marker script',
    )
  }

  /**
   * Get the BN representation of satoshis
   */
  get satoshisBN(): BN {
    return this._satoshisBN
  }

  /**
   * Set the BN representation of satoshis
   */
  set satoshisBN(value: BN) {
    if (value.isNeg()) {
      this.satoshis = this._parseMarkerSatoshis(value.toNumber(), value)
      return
    }
    this._satoshisBN = value
    this.satoshis = value.toNumber()
    Preconditions.checkState(
      JSUtil.isNaturalNumber(this.satoshis),
      'Output satoshis is not a natural number',
    )
  }

  /**
   * Get the script for this output
   */
  get script(): Script {
    if (this._script) {
      return this._script
    } else {
      this.setScriptFromBuffer(this._scriptBuffer)
      return this._script!
    }
  }

  /**
   * Get the script buffer
   */
  get scriptBuffer(): Buffer {
    return this._scriptBuffer
  }

  /**
   * Set the script from a buffer
   */
  setScriptFromBuffer(buffer: Buffer): void {
    this._scriptBuffer = buffer
    try {
      this._script = Script.fromBuffer(this._scriptBuffer)
      ;(this._script as Script & { _isOutput?: boolean })._isOutput = true
    } catch (e) {
      if (e instanceof BitcoreError.Script.InvalidBuffer) {
        this._script = undefined
      } else {
        throw e
      }
    }
  }

  /**
   * Set the script for this output
   */
  setScript(script: Script | Buffer | string): Output {
    if (script instanceof Script) {
      this._scriptBuffer = script.toBuffer()
      this._script = script
      ;(this._script as Script & { _isOutput?: boolean })._isOutput = true
    } else if (typeof script === 'string') {
      this._script = Script.fromString(script)
      this._scriptBuffer = this._script.toBuffer()
      ;(this._script as Script & { _isOutput?: boolean })._isOutput = true
    } else if (BufferUtil.isBuffer(script)) {
      this.setScriptFromBuffer(script)
    } else {
      throw new TypeError('Invalid argument type: script')
    }
    return this
  }

  /**
   * Get the amount in XPI
   */
  getXPI(): number {
    return this.satoshis / 1000000
  }

  /**
   * Set the amount from XPI
   */
  setXPI(xpi: number): Output {
    this.satoshis = Math.round(xpi * 1000000)
    this._satoshisBN = new BN(this.satoshis)
    return this
  }

  /**
   * Check if this output is a split marker output (ADR 004, rule 1): the
   * exact marker script carrying exactly -2 satoshis.
   *
   * The transaction layer owns the remaining shape rules: the marker may
   * only be the last output of a transaction, and it is excluded from value
   * sums.
   *
   * Reference: lotusd/src/consensus/split_marker.h (IsSplitMarkerOutput)
   */
  isSplitMarker(): boolean {
    return (
      this.satoshis === SPLIT_MARKER_SATOSHIS &&
      isSplitMarkerScriptBuffer(this._scriptBuffer)
    )
  }

  /**
   * Check if this output carries the split marker scriptPubKey, whatever
   * its value (the value must still be -2 for the output to be a marker).
   */
  isSplitMarkerScript(): boolean {
    return isSplitMarkerScriptBuffer(this._scriptBuffer)
  }

  /**
   * Check if this output is valid
   */
  isValid(): boolean {
    return (
      (this.isSplitMarker() ||
        (this.satoshis >= 0 &&
          this.satoshis <= 21000000 * 1000000)) && // Max 21M XPI per output
      this._scriptBuffer.length > 0
    )
  }

  /**
   * Check if this output is dust (too small to be economical)
   */
  isDust(dustThreshold: number = 546): boolean {
    return this.satoshis < dustThreshold
  }

  /**
   * Check if satoshis are invalid
   *
   * The split marker (-2 satoshis on the marker script, ADR 004 rule 1) is
   * the only negative value that is not invalid.
   */
  invalidSatoshis(): string | false {
    if (this.satoshis > MAX_SAFE_INTEGER) {
      return 'transaction txout satoshis greater than max safe integer'
    }
    if (this.satoshis !== this._satoshisBN.toNumber()) {
      return 'transaction txout satoshis has corrupted value'
    }
    if (this.satoshis < 0 && !this.isSplitMarker()) {
      return 'transaction txout negative'
    }
    return false
  }

  /**
   * Check if this is an OP_RETURN output
   */
  isOpReturn(): boolean {
    if (!this._script) {
      this.setScriptFromBuffer(this._scriptBuffer)
    }
    // Check if the first opcode is OP_RETURN (0x6a)
    return !!(
      this._script &&
      this._script.chunks.length > 0 &&
      this._script.chunks[0].opcodenum === Opcode.OP_RETURN
    )
  }

  /**
   * Convert to object representation
   */
  toObject(): OutputObject {
    return {
      satoshis: this.satoshis,
      script: this._scriptBuffer.toString('hex'),
      asm: this.script.toASM(),
    }
  }

  /**
   * Convert to JSON
   *
   * @alias Output.toObject
   */
  toJSON = this.toObject

  /**
   * Debug representation
   */
  inspect(): string {
    let scriptStr: string
    if (this.script) {
      scriptStr = this.script.inspect()
    } else {
      scriptStr = this._scriptBuffer.toString('hex')
    }
    return '<Output (' + this.satoshis + ' sats) ' + scriptStr + '>'
  }

  /**
   * Create from buffer reader
   *
   * Values are int64 little-endian two's complement. A negative value is
   * accepted only when it is the split marker: the bytes must be -2 and the
   * script must be the exact marker script; every other negative value is
   * refused here, as lotusd's CheckTransactionCommon refuses it.
   */
  static fromBufferReader(br: BufferReader): Output {
    const valueBytes = br.read(8)
    const negative = (valueBytes[7] & 0x80) !== 0
    const size = br.readVarintNum()
    const scriptBuffer =
      size !== 0 ? br.read(size) : BufferUtil.from([])

    if (!negative) {
      return new Output({
        satoshis: new BN(BufferUtil.from(valueBytes), 'le'),
        scriptBuffer,
      })
    }

    if (
      !valueBytes.equals(SPLIT_MARKER_VALUE_BYTES) ||
      !isSplitMarkerScriptBuffer(scriptBuffer)
    ) {
      throw new Error(
        'transaction txout negative: the split marker (ADR 004) is the ' +
          'only negative value an output may carry, and it must be exactly ' +
          '-2 satoshis on the split marker script',
      )
    }
    return new Output({
      satoshis: new BN(-2),
      scriptBuffer,
    })
  }

  /**
   * Serialize to buffer
   */
  toBuffer(): Buffer {
    const bw = new BufferWriter()
    this._writeValueBytes(bw)
    bw.writeVarintNum(this._scriptBuffer.length)
    bw.write(this._scriptBuffer)
    return bw.concat()
  }

  /**
   * Serialize to buffer writer
   */
  toBufferWriter(writer?: BufferWriter): BufferWriter {
    if (!writer) {
      writer = new BufferWriter()
    }
    this._writeValueBytes(writer)
    const script = this._scriptBuffer
    writer.writeVarintNum(script.length)
    writer.write(script)
    return writer
  }

  /**
   * Write the 8-byte value: the marker serializes as -2 in two's-complement
   * little-endian int64 (`fffffffffffffffe`); everything else is an unsigned
   * 64-bit little-endian amount.
   */
  private _writeValueBytes(writer: BufferWriter): void {
    if (this.isSplitMarker()) {
      writer.write(SPLIT_MARKER_VALUE_BYTES)
    } else {
      writer.writeUInt64LEBN(this._satoshisBN)
    }
  }

  /**
   * Get the size of this output in bytes
   */
  getSize(): number {
    return (
      8 + // satoshis
      BufferWriter.varintBufNum(this._scriptBuffer.length).length +
      this._scriptBuffer.length // script
    )
  }

  /**
   * Clone this output
   */
  clone(): Output {
    return new Output({
      satoshis: this.satoshis,
      script: this.script.clone(),
    })
  }

  /**
   * Create from object
   */
  static fromObject(data: OutputData): Output {
    return new Output(data)
  }

  /**
   * Check if this output is a Pay-to-Public-Key-Hash output
   */
  isPayToPublicKeyHash(): boolean {
    return this.script.isPublicKeyHashOut()
  }

  /**
   * Check if this output is a Pay-to-Script-Hash output
   */
  isPayToScriptHash(): boolean {
    return this.script.isScriptHashOut()
  }

  /**
   * Check if this output is a Pay-to-Taproot output
   */
  isPayToTaproot(): boolean {
    return this.script.isTaprootOut()
  }

  /**
   * Get the address for this output (if applicable)
   */
  getAddress(): string | null {
    try {
      const addressInfo = this.script.getAddressInfo()
      return addressInfo ? addressInfo.toString() : null
    } catch (e) {
      return null
    }
  }
}

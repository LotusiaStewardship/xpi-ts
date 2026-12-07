/**
 * The ADR 004 chain anchor, the SIGHASH_ALL rule and the split marker
 *
 * Covers:
 * - the DEV-451 digest vectors, byte for byte, for the legacy, BIP143 and
 *   LOTUS serializers, with and without the anchor (the without-anchor
 *   digests are the ADR 003 digests for the same fixture)
 * - the SIGHASH_NONE / SIGHASH_SINGLE refusal at sign time when the anchor
 *   rule is active (rule 3), with and without ANYONECANPAY
 * - the split marker output (rule 1): -2 satoshis on the marker script as
 *   the last output, two's-complement little-endian serialization, decode,
 *   exclusion from value sums and fee math, and every refusal
 * - signing under the anchor end to end: local verification with the
 *   anchor, failure without it
 *
 * Reference: lotusd/src/script/interpreter.cpp (SignatureHash)
 * Reference: lotusd/src/consensus/chain_anchor.h, split_marker.h
 * Reference: lotusd/src/consensus/tx_check.cpp (CheckTransactionCommon)
 * Vectors: lotusd src/test/chain_anchor_tests.cpp (DEV-451)
 */

import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import assert from 'node:assert'
import {
  Address,
  BN,
  BufferReader,
  Input,
  MAINNET_CHAIN_ANCHOR_HEX,
  MuSig2Signer,
  REGTEST_CHAIN_ANCHOR_HEIGHT,
  REGTEST_CHAIN_ANCHOR_HEX,
  TESTNET_CHAIN_ANCHOR_HEIGHT,
  TESTNET_CHAIN_ANCHOR_HEX,
  Output,
  PrivateKey,
  SIGHASH_SINGLE_BUG,
  Signature,
  Script,
  SPLIT_MARKER_SATOSHIS,
  SPLIT_MARKER_SCRIPT_HEX,
  Transaction,
  buildMuSig2TaprootKey,
  isSplitMarkerScriptBuffer,
  chainAnchorRuleRefusesSigHash,
  chainAnchorToInternal,
} from '../../lib/bitcore/index.js'
import { sighash } from '../../lib/bitcore/transaction/sighash.js'
import { muSig2NonceGen } from '../../lib/bitcore/crypto/musig2.js'
import { ScriptFlags } from '../../lib/bitcore/script/interpreter/types.js'

const REPLAY_FLAGS =
  ScriptFlags.ENABLE_SIGHASH_FORKID | ScriptFlags.ENABLE_REPLAY_PROTECTION
const ADR003_FLAGS = REPLAY_FLAGS
const CHAIN_ANCHOR_TEST_FLAGS = REPLAY_FLAGS | ScriptFlags.ENABLE_CHAIN_ANCHOR

// ─── The DEV-451 digest-vector fixture ────────────────────────────

const ANCHOR_HEX = MAINNET_CHAIN_ANCHOR_HEX

const PREV_TXID_HEX =
  '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20'
const INPUT_AMOUNT = 100000000
const PREVOUT_SCRIPT = Script.fromBuffer(
  Buffer.from('76a914010101010101010101010101010101010101010188ac', 'hex'),
)

function p2pkh(payload: number[]): Script {
  const script = new Script()
  script.add(118) // OP_DUP
  script.add(169) // OP_HASH160
  script.add(Buffer.from(payload))
  script.add(136) // OP_EQUALVERIFY
  script.add(172) // OP_CHECKSIG
  return script
}

/** The vector fixture: one P2PKH input, two outputs, the marker last. */
function buildVectorTx(): Transaction {
  const tx = new Transaction()
  tx.version = 2
  tx.nLockTime = 0
  tx.addInput(
    new Input({
      prevTxId: Buffer.from(PREV_TXID_HEX, 'hex'),
      outputIndex: 0,
      sequenceNumber: 0xffffffff,
      script: Script.empty(),
    }),
  )
  tx.addOutput(
    new Output({ satoshis: 50000000, script: p2pkh(Array(20).fill(0x02)) }),
  )
  tx.addOutput(
    new Output({ satoshis: 40000000, script: p2pkh(Array(20).fill(0x03)) }),
  )
  tx.addOutput(
    new Output({
      satoshis: SPLIT_MARKER_SATOSHIS,
      script: Buffer.from(SPLIT_MARKER_SCRIPT_HEX, 'hex'),
    }),
  )
  tx.inputs[0].output = new Output({
    satoshis: INPUT_AMOUNT,
    script: PREVOUT_SCRIPT,
  })
  return tx
}

/**
 * Compare a returned digest with a vector, pinning the serializer's exact
 * byte order.
 *
 * The DEV-451 vectors are published in display (RPC) order. The legacy
 * serializer keeps the Bitcoin convention of returning the reversed hash,
 * so its buffer equals the display form byte for byte (`order: 'legacy'`).
 * The BIP143 and LOTUS serializers return the raw double-SHA256 output in
 * internal (preimage) order, so their buffer must equal the display form
 * REVERSED (`order: 'preimage'`). Exactly one form is accepted per
 * serializer: accepting both would hide a serializer that flipped its
 * byte order.
 */
function assertDigest(
  actual: Buffer,
  expectedDisplayHex: string,
  label: string,
  order: 'legacy' | 'preimage',
) {
  const raw = actual.toString('hex')
  const expected =
    order === 'legacy'
      ? expectedDisplayHex
      : Buffer.from(expectedDisplayHex, 'hex').reverse().toString('hex')
  assert.equal(
    raw,
    expected,
    `${label}: expected ${order === 'legacy' ? 'display' : 'internal'}-order ${expected}, got ${raw}`,
  )
}

// ─── Digest vectors (DEV-451) ─────────────────────────────────────

describe('ADR 004 digest vectors (DEV-451)', () => {
  const ALL = Signature.SIGHASH_ALL
  const FORKID = Signature.SIGHASH_FORKID
  const LOTUS = Signature.SIGHASH_LOTUS
  const ACP = Signature.SIGHASH_ANYONECANPAY
  const satoshisBN = new BN(INPUT_AMOUNT)

  it('reproduces the BIP143 vectors with and without the anchor', () => {
    const tx = buildVectorTx()

    assertDigest(
      sighash(tx, ALL | FORKID, 0, PREVOUT_SCRIPT, satoshisBN, ADR003_FLAGS),
      'd6393db8a867e934da37aa56bb5bc587f6e83c704ecec8f756ef70447f014de6',
      'BIP143 ALL|FORKID without anchor',
      'preimage',
    )
    assertDigest(
      sighash(
        tx,
        ALL | FORKID,
        0,
        PREVOUT_SCRIPT,
        satoshisBN,
        CHAIN_ANCHOR_TEST_FLAGS,
        undefined,
        ANCHOR_HEX,
      ),
      '78344d898c9ea04c5ca6d7f6bd5d97578cc648cb47d43632e36ad6236944396c',
      'BIP143 ALL|FORKID with anchor',
      'preimage',
    )

    assertDigest(
      sighash(
        tx,
        ALL | FORKID | ACP,
        0,
        PREVOUT_SCRIPT,
        satoshisBN,
        ADR003_FLAGS,
      ),
      '311438a003b3a4755667226cd1768e60385ee6be9a0013b1fb729564d630839b',
      'BIP143 ALL|FORKID|ACP without anchor',
      'preimage',
    )
    assertDigest(
      sighash(
        tx,
        ALL | FORKID | ACP,
        0,
        PREVOUT_SCRIPT,
        satoshisBN,
        CHAIN_ANCHOR_TEST_FLAGS,
        undefined,
        ANCHOR_HEX,
      ),
      '0234c1b52c522fb1d6de324265b1eae89352c4e64f925c7702feae15d0cb9bca',
      'BIP143 ALL|FORKID|ACP with anchor',
      'preimage',
    )
  })

  it('reproduces the LOTUS vectors with and without the anchor', () => {
    const tx = buildVectorTx()

    assertDigest(
      sighash(tx, ALL | LOTUS, 0, PREVOUT_SCRIPT, satoshisBN, ADR003_FLAGS, null),
      '85274f3a10316a3f5437ce5a54a55052bd36adb09ed8323c255d7b3cb03daff6',
      'LOTUS ALL|LOTUS without anchor',
      'preimage',
    )
    assertDigest(
      sighash(
        tx,
        ALL | LOTUS,
        0,
        PREVOUT_SCRIPT,
        satoshisBN,
        CHAIN_ANCHOR_TEST_FLAGS,
        null,
        ANCHOR_HEX,
      ),
      'dd46aecfa890c7cbdcbcef1922df9a7de29ade408acd7a06d942d6082b30dd73',
      'LOTUS ALL|LOTUS with anchor',
      'preimage',
    )

    assertDigest(
      sighash(
        tx,
        ALL | LOTUS | ACP,
        0,
        PREVOUT_SCRIPT,
        satoshisBN,
        ADR003_FLAGS,
        null,
      ),
      'd6148f5dcfbde21db0f23b7bb8f89b4116642ec8abdb612be51864203185268d',
      'LOTUS ALL|LOTUS|ACP without anchor',
      'preimage',
    )
    assertDigest(
      sighash(
        tx,
        ALL | LOTUS | ACP,
        0,
        PREVOUT_SCRIPT,
        satoshisBN,
        CHAIN_ANCHOR_TEST_FLAGS,
        null,
        ANCHOR_HEX,
      ),
      'f2c0e3456e0c51e366185a697f4efea6dd65e1b72582b0e3b32975a3ea55fda8',
      'LOTUS ALL|LOTUS|ACP with anchor',
      'preimage',
    )
  })

  it('reproduces the LOTUS taproot exec-data vectors', () => {
    const tx = buildVectorTx()
    const execData = {
      executedScriptHash: Buffer.from('aa'.repeat(32), 'hex'),
      codeseparatorPos: 0xffffffff,
    }

    assertDigest(
      sighash(
        tx,
        ALL | LOTUS,
        0,
        PREVOUT_SCRIPT,
        satoshisBN,
        ADR003_FLAGS,
        execData,
      ),
      '150ea352acf278672f1339e21da57b9f0b61d62d656aa787dd1ffebeb817303a',
      'LOTUS exec-data without anchor',
      'preimage',
    )
    assertDigest(
      sighash(
        tx,
        ALL | LOTUS,
        0,
        PREVOUT_SCRIPT,
        satoshisBN,
        CHAIN_ANCHOR_TEST_FLAGS,
        execData,
        ANCHOR_HEX,
      ),
      'd412879cfe0d1d6d6c2906b50ce5e780b3add847d380f25f459844d2e86bd8f8',
      'LOTUS exec-data with anchor',
      'preimage',
    )
  })

  it('reproduces the legacy vectors (offline verifiers only)', () => {
    // On-chain a legacy hash type cannot verify (MUST_USE_FORKID), but the
    // legacy serializer carries the anchor too, so an offline verifier that
    // keeps legacy support needs these.
    const tx = buildVectorTx()

    assertDigest(
      sighash(tx, ALL, 0, PREVOUT_SCRIPT, undefined, ADR003_FLAGS),
      'd7c9e838fb228236b72d683fc1e6d3d2d40ce77aad7a8edc422e01d85b7ffa99',
      'Legacy ALL without anchor',
      'legacy',
    )
    assertDigest(
      sighash(
        tx,
        ALL,
        0,
        PREVOUT_SCRIPT,
        undefined,
        CHAIN_ANCHOR_TEST_FLAGS,
        undefined,
        ANCHOR_HEX,
      ),
      '459b36965876c23fb2b5df95be70d207e7e24114b96a699a403f71d420a2451a',
      'Legacy ALL with anchor',
      'legacy',
    )
  })

  it('accepts the anchor as a display-order hex string or an internal-order buffer', () => {
    const tx = buildVectorTx()
    const fromHex = sighash(
      tx,
      ALL | FORKID,
      0,
      PREVOUT_SCRIPT,
      satoshisBN,
      CHAIN_ANCHOR_TEST_FLAGS,
      undefined,
      ANCHOR_HEX,
    )
    const fromBuffer = sighash(
      tx,
      ALL | FORKID,
      0,
      PREVOUT_SCRIPT,
      satoshisBN,
      CHAIN_ANCHOR_TEST_FLAGS,
      undefined,
      chainAnchorToInternal(ANCHOR_HEX),
    )
    assert.deepEqual(fromBuffer, fromHex)
    assert.equal(
      chainAnchorToInternal(ANCHOR_HEX).toString('hex'),
      Buffer.from(ANCHOR_HEX, 'hex').reverse().toString('hex'),
    )
  })

  it('refuses a chain anchor that is not 32 bytes', () => {
    assert.throws(() => chainAnchorToInternal('abcd'), /32 bytes/)
    assert.throws(
      () => chainAnchorToInternal(Buffer.alloc(31)),
      /32 bytes/,
    )
  })

  it('leaves the ADR 003 preimages byte-identical when no anchor is passed', () => {
    const tx = buildVectorTx()
    const withoutOption = sighash(
      tx,
      ALL | FORKID,
      0,
      PREVOUT_SCRIPT,
      satoshisBN,
      ADR003_FLAGS,
    )
    const withNull = sighash(
      tx,
      ALL | FORKID,
      0,
      PREVOUT_SCRIPT,
      satoshisBN,
      ADR003_FLAGS,
      undefined,
      null,
    )
    assert.deepEqual(withNull, withoutOption)
  })
})

// ─── The SIGHASH_ALL rule (ADR 004, rule 3) ───────────────────────

describe('SIGHASH_ALL rule under the anchor', () => {
  const ALL = Signature.SIGHASH_ALL
  const NONE = Signature.SIGHASH_NONE
  const SINGLE = Signature.SIGHASH_SINGLE
  const FORKID = Signature.SIGHASH_FORKID
  const LOTUS = Signature.SIGHASH_LOTUS
  const ACP = Signature.SIGHASH_ANYONECANPAY
  const satoshisBN = new BN(INPUT_AMOUNT)

  it('refuses NONE and SINGLE for every algorithm, with and without ACP', () => {
    const tx = buildVectorTx()
    const types = [
      NONE,
      SINGLE,
      NONE | FORKID,
      SINGLE | FORKID,
      NONE | LOTUS,
      SINGLE | LOTUS,
      NONE | ACP,
      SINGLE | ACP | FORKID,
      NONE | ACP | LOTUS,
    ]
    for (const sighashType of types) {
      assert.throws(
        () =>
          sighash(
            tx,
            sighashType,
            0,
            PREVOUT_SCRIPT,
            satoshisBN,
            CHAIN_ANCHOR_TEST_FLAGS,
            null,
            ANCHOR_HEX,
          ),
        /chain anchor rule.*ADR 004.*SIGHASH_ALL/,
        `sighash type ${sighashType} should be refused`,
      )
    }
  })

  it('still refuses NONE and SINGLE through sign()', () => {
    const key = new PrivateKey(Buffer.from('22'.repeat(32), 'hex'), 'regtest')
    const tx = new Transaction()
    tx.version = 2
    tx.addInput(
      new Input({
        prevTxId: Buffer.from(PREV_TXID_HEX, 'hex'),
        outputIndex: 0,
        sequenceNumber: 0xffffffff,
        script: Script.empty(),
        output: new Output({
          satoshis: INPUT_AMOUNT,
          script: Script.fromAddress(
            Address.fromPublicKey(key.publicKey, 'regtest'),
          ),
        }),
      }),
    )
    tx.to(key.toAddress('regtest'), 90000000)
    tx.addSplitMarker()
    tx.chainAnchor(ANCHOR_HEX)

    assert.throws(
      () => tx.sign(key, ALL | NONE | FORKID),
      /chain anchor rule/,
    )
    assert.throws(
      () => tx.sign(key, ALL | SINGLE | FORKID),
      /chain anchor rule/,
    )
    assert.throws(
      () => tx.sign(key, NONE | ACP | FORKID),
      /chain anchor rule/,
    )
    // Without the anchor the pre-gate behavior is unchanged.
    tx.chainAnchor(null)
    assert.doesNotThrow(() => tx.sign(key, ALL | SINGLE | FORKID))
  })

  it('keeps ALL, ALL|ACP and both gated algorithms working', () => {
    const tx = buildVectorTx()
    const accepted = [
      ALL,
      ALL | ACP,
      ALL | FORKID,
      ALL | FORKID | ACP,
      ALL | LOTUS,
      ALL | LOTUS | ACP,
    ]
    for (const sighashType of accepted) {
      const execData =
        (sighashType & 0x60) === LOTUS ? null : undefined
      assert.doesNotThrow(
        () =>
          sighash(
            tx,
            sighashType,
            0,
            PREVOUT_SCRIPT,
            satoshisBN,
            CHAIN_ANCHOR_TEST_FLAGS,
            execData,
            ANCHOR_HEX,
          ),
        `sighash type ${sighashType} should be accepted`,
      )
    }
  })

  it('classifies sighash types like the lotusd refusal helper', () => {
    assert.ok(chainAnchorRuleRefusesSigHash(NONE))
    assert.ok(chainAnchorRuleRefusesSigHash(SINGLE | ACP))
    assert.ok(!chainAnchorRuleRefusesSigHash(ALL | FORKID))
    assert.ok(!chainAnchorRuleRefusesSigHash(ALL | LOTUS | ACP))
  })
})

// ─── The split marker (ADR 004, rule 1) ───────────────────────────

describe('split marker output', () => {
  const MARKER_SCRIPT = () => Buffer.from(SPLIT_MARKER_SCRIPT_HEX, 'hex')

  it('serializes -2 as two-complement little-endian int64', () => {
    const output = new Output({
      satoshis: SPLIT_MARKER_SATOSHIS,
      script: MARKER_SCRIPT(),
    })
    const bytes = output.toBuffer()
    assert.equal(bytes.slice(0, 8).toString('hex'), 'feffffffffffffff')
    // varint length 25 + the exact marker script
    assert.equal(bytes.slice(8).toString('hex'), '19' + SPLIT_MARKER_SCRIPT_HEX)
  })

  it('accepts -2 only on the exact marker script', () => {
    assert.doesNotThrow(
      () => new Output({ satoshis: -2, script: MARKER_SCRIPT() }),
    )
    assert.throws(() => new Output({ satoshis: -2, script: Script.empty() }))
    assert.throws(
      () =>
        new Output({
          satoshis: -2,
          script: p2pkh(Array(20).fill(0x01)),
        }),
    )
    assert.throws(
      () => new Output({ satoshis: -3, script: MARKER_SCRIPT() }),
    )
    // The string form of the marker value is accepted like the number.
    assert.doesNotThrow(
      () => new Output({ satoshis: '-2', script: MARKER_SCRIPT() }),
    )
    assert.ok(new Output({ satoshis: -2, script: MARKER_SCRIPT() }).isSplitMarker())
    // Any other negative value is refused at construction, marker script or not.
    assert.throws(() => new Output({ satoshis: -1, script: MARKER_SCRIPT() }))
  })

  it('round-trips a marker transaction through serialization and decode', () => {
    const tx = buildVectorTx()
    const decoded = new Transaction(tx.toBuffer())

    assert.equal(decoded.outputs.length, 3)
    assert.equal(decoded.outputs[2].satoshis, -2)
    assert.ok(decoded.outputs[2].isSplitMarker())
    assert.equal(
      decoded.toBuffer().toString('hex'),
      tx.toBuffer().toString('hex'),
    )
    // The serialized marker value bytes.
    assert.ok(
      decoded
        .toBuffer()
        .toString('hex')
        .includes('feffffffffffffff1976a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac'),
    )
  })

  it('refuses every other negative value at decode', () => {
    const body =
      '0200000001201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a0908070605040302010000000000ffffffff'
    // One output, value -1 (ff*8), marker script.
    const bad =
      body +
      '01' +
      'ffffffffffffffff' +
      '19' +
      SPLIT_MARKER_SCRIPT_HEX +
      '00000000'
    assert.throws(() => new Transaction(Buffer.from(bad, 'hex')), /negative/)
    // Value -2 but the marker script in a non-marker P2PKH: refused too.
    const bad2 =
      body +
      '01' +
      'feffffffffffffff' +
      '19' +
      '76a914010101010101010101010101010101010101010188ac' +
      '00000000'
    assert.throws(
      () => new Transaction(Buffer.from(bad2, 'hex')),
      /split marker/,
    )
  })

  it('refuses -2 on a non-marker script through Output.fromBufferReader', () => {
    // The output decoder itself must refuse -2 satoshis on any other
    // script, before any transaction shape check runs — the same rule
    // lotusd's CheckTransactionCommon enforces on the raw bytes.
    const nonMarker =
      'feffffffffffffff' +
      '19' +
      '76a914010101010101010101010101010101010101010188ac'
    assert.throws(
      () =>
        Output.fromBufferReader(
          new BufferReader(Buffer.from(nonMarker, 'hex')),
        ),
      /split marker/,
    )
    // Every other negative value on the marker script is refused here too.
    const negativeOne =
      'ffffffffffffffff' + '19' + SPLIT_MARKER_SCRIPT_HEX
    assert.throws(
      () =>
        Output.fromBufferReader(
          new BufferReader(Buffer.from(negativeOne, 'hex')),
        ),
      /negative/,
    )
    // And the marker itself decodes through the same reader.
    const marker = 'feffffffffffffff' + '19' + SPLIT_MARKER_SCRIPT_HEX
    const output = Output.fromBufferReader(
      new BufferReader(Buffer.from(marker, 'hex')),
    )
    assert.equal(output.satoshis, -2)
    assert.ok(output.isSplitMarker())
  })

  it('rolls back a refused addOutput after the marker, byte for byte', () => {
    const key = new PrivateKey(Buffer.from('66'.repeat(32), 'hex'), 'regtest')
    const tx = new Transaction()
    tx.version = 2
    tx.addInput(
      new Input({
        prevTxId: Buffer.from(PREV_TXID_HEX, 'hex'),
        outputIndex: 0,
        sequenceNumber: 0xffffffff,
        script: Script.empty(),
        output: new Output({
          satoshis: INPUT_AMOUNT,
          script: PREVOUT_SCRIPT,
        }),
      }),
    )
    tx.to(key.toAddress('regtest'), 90000000)
    tx.addSplitMarker()

    const before = tx.toBuffer().toString('hex')
    assert.throws(
      () =>
        tx.addOutput(
          new Output({ satoshis: 1000, script: p2pkh(Array(20).fill(0x04)) }),
        ),
      /bad-txns-split-marker/,
    )
    // The refused output is removed again: same output count, same
    // serialization bytes — nothing half-applied.
    assert.equal(tx.outputs.length, 2)
    assert.ok(tx.outputs[1].isSplitMarker())
    assert.equal(tx.toBuffer().toString('hex'), before)
  })

  it('rolls back a refused second addSplitMarker, byte for byte', () => {
    const key = new PrivateKey(Buffer.from('67'.repeat(32), 'hex'), 'regtest')
    const tx = new Transaction()
    tx.version = 2
    tx.addInput(
      new Input({
        prevTxId: Buffer.from(PREV_TXID_HEX, 'hex'),
        outputIndex: 0,
        sequenceNumber: 0xffffffff,
        script: Script.empty(),
        output: new Output({
          satoshis: INPUT_AMOUNT,
          script: PREVOUT_SCRIPT,
        }),
      }),
    )
    tx.to(key.toAddress('regtest'), 90000000)
    tx.addSplitMarker()

    const before = tx.toBuffer().toString('hex')
    assert.throws(
      () => tx.addSplitMarker(),
      /already carries a split marker/,
    )
    // The second call leaves the transaction untouched.
    assert.equal(tx.outputs.length, 2)
    assert.equal(tx.toBuffer().toString('hex'), before)
  })

  it('refuses a marker script anywhere but the last position', () => {
    const tx = buildVectorTx()
    const decoded = new Transaction(tx.toBuffer())
    // Move the marker to the front by hand.
    decoded.outputs.unshift(decoded.outputs.pop()!)
    assert.throws(() => decoded._checkSplitMarkerShape(), /bad-txns-split-marker/)
  })

  it('excludes the marker from value sums and fee math', () => {
    const tx = buildVectorTx()
    assert.equal(tx.outputAmount, 90000000)
    // Without change script, the fee is the unspent value: marker excluded.
    assert.equal(tx.getFee(), 100000000 - 90000000)
  })

  it('appends the marker last with addSplitMarker and refuses a second one', () => {
    const key = new PrivateKey(Buffer.from('33'.repeat(32), 'hex'), 'regtest')
    const tx = new Transaction()
    tx.addInput(
      new Input({
        prevTxId: Buffer.from(PREV_TXID_HEX, 'hex'),
        outputIndex: 0,
        sequenceNumber: 0xffffffff,
        script: Script.empty(),
        output: new Output({
          satoshis: INPUT_AMOUNT,
          script: PREVOUT_SCRIPT,
        }),
      }),
    )
    tx.to(key.toAddress('regtest'), 50000000)
    tx.addSplitMarker()

    assert.equal(tx.outputs.length, 2)
    assert.ok(tx.outputs[1].isSplitMarker())
    assert.throws(
      () => tx.addSplitMarker(),
      /must be the last output/,
    )
    // Appending anything after a marker is refused.
    assert.throws(
      () => tx.to(key.toAddress('regtest'), 1000),
      /bad-txns-split-marker/,
    )
  })

  it('passes serialization checks with a marker and no dust error', () => {
    const tx = buildVectorTx()
    assert.equal(tx.getSerializationError({ disableIsFullySigned: true }), null)
  })

  it('applies a requested sortOutputs ordering with the marker pinned last', () => {
    // sortOutputs must APPLY a requested ordering (a genuine reorder used
    // to throw 'Invalid sorting' from _newOutputOrder) while the split
    // marker stays vout's last element under any ordering.
    const tx = buildVectorTx()
    // A real reorder: [50M, 40M, marker] -> [40M, 50M, marker].
    tx.sortOutputs(outputs => {
      const copy = [...outputs]
      copy.sort(
        (first, second) =>
          (first.satoshis ?? 0) - (second.satoshis ?? 0),
      )
      return copy
    })
    assert.deepEqual(
      tx.outputs.map(output => output.satoshis),
      [40000000, 50000000, -2],
    )
    assert.ok(tx.outputs[tx.outputs.length - 1].isSplitMarker())
    // The reordered transaction serializes with the marker last.
    const decoded = new Transaction(tx.toBuffer())
    assert.deepEqual(
      decoded.outputs.map(output => output.satoshis),
      [40000000, 50000000, -2],
    )
    assert.ok(decoded.outputs[decoded.outputs.length - 1].isSplitMarker())
  })

  it('sorts a marker transaction in BIP69 order without throwing (tx.sort)', () => {
    // BIP69: one input, so tx.sort() is a pure output sort; the marker
    // stays last and the sort of a marker transaction must not throw.
    const tx = buildVectorTx()
    tx.sort()
    assert.deepEqual(
      tx.outputs.map(output => output.satoshis),
      [40000000, 50000000, -2],
    )
    assert.ok(tx.outputs[tx.outputs.length - 1].isSplitMarker())
    const decoded = new Transaction(tx.toBuffer())
    assert.ok(decoded.outputs[decoded.outputs.length - 1].isSplitMarker())
  })

  it('shuffleOutputs keeps the marker last and the same outputs', () => {
    const tx = buildVectorTx()
    const before = tx.outputs.map(output => output.satoshis)
    const sortedBefore = [...before].sort((a, b) => a - b)
    for (let round = 0; round < 10; round++) {
      tx.shuffleOutputs()
      const after = tx.outputs.map(output => output.satoshis)
      assert.equal(after.length, before.length)
      // The same three outputs, in whatever order the shuffle chose.
      assert.deepEqual(
        [...after].sort((a, b) => a - b),
        sortedBefore,
      )
      // The marker is vout's last element under any shuffle.
      assert.equal(after[after.length - 1], -2)
      assert.ok(tx.outputs[tx.outputs.length - 1].isSplitMarker())
    }
  })

  it('keeps the same-elements guard: dropping an output still throws', () => {
    const tx = buildVectorTx()
    assert.throws(
      () => tx.sortOutputs(outputs => outputs.slice(0, outputs.length - 1)),
      /Invalid sorting/,
    )
  })

  it('exposes the marker constants', () => {
    assert.equal(SPLIT_MARKER_SATOSHIS, -2)
    assert.equal(SPLIT_MARKER_SCRIPT_HEX.length, 50)
    assert.ok(isSplitMarkerScriptBuffer(Buffer.from(SPLIT_MARKER_SCRIPT_HEX, 'hex')))
    assert.ok(!isSplitMarkerScriptBuffer(Buffer.alloc(25)))
  })

  it('computes the txid of a marker transaction like the node', () => {
    // Golden from lotusd regtest (DEV-457 acceptance): a signed transaction
    // spending a coinbase, carrying the marker last, accepted by a node
    // with the rules active. The chain's txid excludes scriptSigs, so the
    // value pins only the merkle scheme and the marker's value bytes.
    const goldenRaw =
      '0200000001d23649b4fcaf89ba70b1d922cab290e90e7c1a783d4ed796e14ffecbbf13c0d4' +
      '010000006b483045022100ffafebd79e30464d068bb1f77a7e8f4c2b8e6fc8552c50859b72' +
      '74a4e514e2e8022035524ef4b3a670bc02aef4f045e8258444e36881794c9dabf67cfe00f3' +
      'e49f5341210381aaadc8a5e83f4576df823cf22a5b1969cf704a0d5f6f68bd757410c9917a' +
      'acffffffff0340420f00000000001976a914fdf02ed2fb703ed7530b18350b0472a07f3cdb' +
      '6488acb0df6f0f000000001976a914fdf02ed2fb703ed7530b18350b0472a07f3cdb6488ac' +
      'feffffffffffffff1976a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac00000000'
    const tx = new Transaction(Buffer.from(goldenRaw, 'hex'))
    assert.equal(
      tx.txid,
      'c8b60aad4bc42889b0532e5976a9fef43605633a8881a20f4ec71b2924ae34ab',
    )
    // And the vector fixture decodes with the marker last.
    const decoded = new Transaction(tx.toBuffer())
    assert.ok(decoded.outputs[decoded.outputs.length - 1].isSplitMarker())
    assert.equal(decoded.txid, tx.txid)
  })

  it('does not treat the SIGHASH_SINGLE bug constant as a marker escape', () => {
    // The legacy SIGHASH_SINGLE out-of-range digest is unrelated to the
    // marker; a sanity check that negative-value refusals do not touch it.
    assert.equal(SIGHASH_SINGLE_BUG.length, 64)
  })
})

// ─── Signing under the anchor end to end ──────────────────────────

describe('signing under the chain anchor', () => {
  const ALL = Signature.SIGHASH_ALL
  const FORKID = Signature.SIGHASH_FORKID
  const LOTUS = Signature.SIGHASH_LOTUS

  function makeSpend() {
    const key = new PrivateKey(Buffer.from('44'.repeat(32), 'hex'), 'regtest')
    const prevScript = Script.fromAddress(
      Address.fromPublicKey(key.publicKey, 'regtest'),
    )
    const tx = new Transaction()
    tx.version = 2
    tx.addInput(
      new Input({
        prevTxId: Buffer.from(PREV_TXID_HEX, 'hex'),
        outputIndex: 0,
        sequenceNumber: 0xffffffff,
        script: Script.empty(),
        output: new Output({
          satoshis: INPUT_AMOUNT,
          script: prevScript,
        }),
      }),
    )
    tx.to(key.toAddress('regtest'), 90000000)
    tx.addSplitMarker()
    return { key, tx, prevScript }
  }

  it('produces a signature that verifies under the anchor and not without it', () => {
    const { key, tx, prevScript } = makeSpend()
    tx.sign(key, ALL | FORKID, 'ecdsa', { chainAnchor: ANCHOR_HEX })

    const signature = Signature.fromTxFormat(
      Buffer.from(tx.inputs[0].script.chunks[0].buf!),
    )
    assert.equal(signature.nhashtype, ALL | FORKID)

    // Anchored verification succeeds.
    assert.ok(
      tx.verifySignature(
        signature,
        key.publicKey,
        0,
        prevScript,
        new BN(INPUT_AMOUNT),
      ),
    )
    // The same signature over an ADR 003 digest fails: the anchor is
    // inside the committed digest.
    const { key: key2, tx: txAnchorless } = makeSpend()
    assert.equal(key2.publicKey.toString(), key.publicKey.toString())
    txAnchorless.sign(key2, ALL | FORKID, 'ecdsa')
    const anchorless = Signature.fromTxFormat(
      Buffer.from(txAnchorless.inputs[0].script.chunks[0].buf!),
    )
    assert.ok(
      !tx.verifySignature(
        anchorless,
        key.publicKey,
        0,
        prevScript,
        new BN(INPUT_AMOUNT),
      ),
    )
  })

  it('signs a LOTUS spend under the anchor', () => {
    const { key, tx, prevScript } = makeSpend()
    tx.sign(key, ALL | LOTUS | FORKID, 'schnorr', {
      chainAnchor: ANCHOR_HEX,
    })
    const signature = Signature.fromTxFormat(
      Buffer.from(tx.inputs[0].script.chunks[0].buf!),
    )
    assert.ok(
      tx.verifySignature(
        signature,
        key.publicKey,
        0,
        prevScript,
        new BN(INPUT_AMOUNT),
        undefined,
        'schnorr',
      ),
    )
  })

  it('verifies an anchored spend through tx.verify() (Interpreter)', () => {
    const { key, tx } = makeSpend()
    tx.sign(key, ALL | FORKID, 'ecdsa', { chainAnchor: ANCHOR_HEX })
    // The Interpreter folds the transaction's own chain anchor into the
    // digest, exactly like the node's script verification.
    assert.equal(tx.verify(), true)
    // Overwriting the state with a different anchor breaks the
    // signatures, so the same tx fails verification.
    tx.chainAnchor(TESTNET_CHAIN_ANCHOR_HEX)
    assert.notEqual(tx.verify(), true)
  })

  it('keeps getChainAnchor unset by default and copyable', () => {
    const { tx } = makeSpend()
    assert.equal(tx.getChainAnchor(), null)
    tx.chainAnchor(ANCHOR_HEX)
    const copy = Transaction.shallowCopy(tx)
    assert.deepEqual(copy.getChainAnchor(), chainAnchorToInternal(ANCHOR_HEX))
  })
})

// ─── Per-network anchor constants ─────────────────────────────────

describe('per-network chain anchor constants', () => {
  it('pins the testnet anchor to the testnet genesis block', () => {
    // lotusd/src/chainparams.cpp, testnet consensus.hashGenesisBlock assert.
    assert.equal(TESTNET_CHAIN_ANCHOR_HEIGHT, 0)
    assert.equal(TESTNET_CHAIN_ANCHOR_HEX,
      '00000000080a6c9633aae9d24b9acda10d7e6b028e7aa714069798d18ca7bad1')
  })

  it('pins the regtest anchor to the regtest genesis block', () => {
    // lotusd/src/chainparams.cpp, regtest consensus.hashGenesisBlock assert.
    assert.equal(REGTEST_CHAIN_ANCHOR_HEIGHT, 0)
    assert.equal(REGTEST_CHAIN_ANCHOR_HEX,
      '106050de32db2a668422cc34aa0f96d739d4189b8e5d6e763deeca527bba9c9f')
  })

  it('pins the mainnet anchor to its exact internal-order preimage bytes', () => {
    // The 32 bytes every active ADR 004 preimage ends with on mainnet: the
    // display-order anchor hash reversed. Pinned directly so a byte-order
    // flip in chainAnchorToInternal cannot pass unnoticed.
    assert.equal(
      chainAnchorToInternal(MAINNET_CHAIN_ANCHOR_HEX).toString('hex'),
      '7c92f6f0cfa06b69471cba9d6760df792174cf585a560129e111410000000000',
    )
  })

  it('signs end to end under the regtest anchor to a different digest', () => {
    const ALL = Signature.SIGHASH_ALL
    const FORKID = Signature.SIGHASH_FORKID
    const satoshisBN = new BN(INPUT_AMOUNT)

    // Per-network constants flow into the preimage: the vector fixture
    // digested under the regtest anchor differs both from the pinned
    // mainnet-anchored vector and from the anchorless ADR 003 digest.
    const regtestDigest = sighash(
      buildVectorTx(),
      ALL | FORKID,
      0,
      PREVOUT_SCRIPT,
      satoshisBN,
      CHAIN_ANCHOR_TEST_FLAGS,
      undefined,
      REGTEST_CHAIN_ANCHOR_HEX,
    )
    const regtestDisplay = Buffer.from(regtestDigest).reverse().toString('hex')
    assert.notEqual(
      regtestDisplay,
      '78344d898c9ea04c5ca6d7f6bd5d97578cc648cb47d43632e36ad6236944396c',
      'regtest anchor must not reproduce the mainnet-anchored digest',
    )
    assert.notEqual(
      regtestDisplay,
      'd6393db8a867e934da37aa56bb5bc587f6e83c704ecec8f756ef70447f014de6',
      'regtest anchor must not reproduce the anchorless ADR 003 digest',
    )
    // Deterministic: the same inputs give the same digest again.
    assert.deepEqual(
      sighash(
        buildVectorTx(),
        ALL | FORKID,
        0,
        PREVOUT_SCRIPT,
        satoshisBN,
        CHAIN_ANCHOR_TEST_FLAGS,
        undefined,
        REGTEST_CHAIN_ANCHOR_HEX,
      ),
      regtestDigest,
    )

    // And a signature made under the regtest anchor verifies against it.
    const key = new PrivateKey(Buffer.from('77'.repeat(32), 'hex'), 'regtest')
    const prevScript = Script.fromAddress(
      Address.fromPublicKey(key.publicKey, 'regtest'),
    )
    const tx = new Transaction()
    tx.version = 2
    tx.addInput(
      new Input({
        prevTxId: Buffer.from(PREV_TXID_HEX, 'hex'),
        outputIndex: 0,
        sequenceNumber: 0xffffffff,
        script: Script.empty(),
        output: new Output({
          satoshis: INPUT_AMOUNT,
          script: prevScript,
        }),
      }),
    )
    tx.to(key.toAddress('regtest'), 90000000)
    tx.addSplitMarker()
    tx.sign(key, ALL | FORKID, 'ecdsa', {
      chainAnchor: REGTEST_CHAIN_ANCHOR_HEX,
    })
    assert.ok(
      tx.verifySignature(
        Signature.fromTxFormat(
          Buffer.from(tx.inputs[0].script.chunks[0].buf!),
        ),
        key.publicKey,
        0,
        prevScript,
        satoshisBN,
      ),
    )
  })

  it('keeps each network anchor distinct and 32 bytes', () => {
    const anchors = [
      MAINNET_CHAIN_ANCHOR_HEX,
      TESTNET_CHAIN_ANCHOR_HEX,
      REGTEST_CHAIN_ANCHOR_HEX,
    ]
    assert.equal(new Set(anchors).size, 3)
    for (const anchor of anchors) {
      assert.equal(Buffer.from(anchor, 'hex').length, 32)
      // Display-order hex accepted by chainAnchorToInternal end to end.
      assert.equal(
        chainAnchorToInternal(anchor).toString('hex'),
        Buffer.from(anchor, 'hex').reverse().toString('hex'),
      )
    }
  })

  it('signs and verifies end to end under the testnet anchor', () => {
    const key = new PrivateKey(Buffer.from('55'.repeat(32), 'hex'), 'regtest')
    const prevScript = Script.fromAddress(
      Address.fromPublicKey(key.publicKey, 'regtest'),
    )
    const tx = new Transaction()
    tx.version = 2
    tx.addInput(
      new Input({
        prevTxId: Buffer.from(PREV_TXID_HEX, 'hex'),
        outputIndex: 0,
        sequenceNumber: 0xffffffff,
        script: Script.empty(),
        output: new Output({
          satoshis: INPUT_AMOUNT,
          script: prevScript,
        }),
      }),
    )
    tx.to(key.toAddress('regtest'), 90000000)
    tx.addSplitMarker()
    tx.sign(key, Signature.SIGHASH_ALL | Signature.SIGHASH_FORKID, 'ecdsa', {
      chainAnchor: TESTNET_CHAIN_ANCHOR_HEX,
    })
    assert.ok(
      tx.verifySignature(
        Signature.fromTxFormat(
          Buffer.from(tx.inputs[0].script.chunks[0].buf!),
        ),
        key.publicKey,
        0,
        prevScript,
        new BN(INPUT_AMOUNT),
      ),
    )
  })
})

// ─── MuSig2 session under the chain anchor ────────────────────────

describe('MuSig2 session under the chain anchor', () => {
  const ALL = Signature.SIGHASH_ALL
  const LOTUS = Signature.SIGHASH_LOTUS

  /** A 2-of-2 MuSig2 taproot key path over a marker transaction. */
  function makeTaprootFixture() {
    const keyA = new PrivateKey(Buffer.from('61'.repeat(32), 'hex'), 'regtest')
    const keyB = new PrivateKey(Buffer.from('62'.repeat(32), 'hex'), 'regtest')
    const signers = [keyA.publicKey, keyB.publicKey]
    const prepare = buildMuSig2TaprootKey(signers)
    const makeTx = () => {
      const tx = new Transaction()
      tx.version = 2
      tx.addInput(
        new Input({
          prevTxId: Buffer.from(PREV_TXID_HEX, 'hex'),
          outputIndex: 0,
          sequenceNumber: 0xffffffff,
          script: Script.empty(),
          output: new Output({
            satoshis: INPUT_AMOUNT,
            script: prepare.script,
          }),
        }),
      )
      tx.to(keyA.toAddress('regtest'), 90000000)
      tx.addSplitMarker()
      return tx
    }
    return { keyA, keyB, signers, prepare, makeTx }
  }

  it('changes the session sighash when getChainAnchor is present vs absent', () => {
    const { keyA, keyB, signers, prepare, makeTx } = makeTaprootFixture()
    const anchored = makeTx()
    anchored.chainAnchor(ANCHOR_HEX)
    const anchorless = makeTx()
    anchorless.chainAnchor(null)

    const sighashType = ALL | LOTUS
    const satoshisBN = new BN(INPUT_AMOUNT)

    // The session sighash, built exactly the way MuSig2Signer threads it:
    // transaction.getChainAnchor() feeds the last argument of sighash().
    const anchoredDigest = sighash(
      anchored,
      sighashType,
      0,
      prepare.script,
      satoshisBN,
      anchored.signFlags(),
      null,
      anchored.getChainAnchor(),
    )
    const anchorlessDigest = sighash(
      anchorless,
      sighashType,
      0,
      prepare.script,
      satoshisBN,
      anchorless.signFlags(),
      null,
      anchorless.getChainAnchor(),
    )
    assert.notDeepEqual(
      anchoredDigest,
      anchorlessDigest,
      'the session sighash must commit the transaction anchor',
    )
    // The anchorless digest is the plain ADR 003 session sighash.
    assert.deepEqual(
      anchorlessDigest,
      sighash(
        anchorless,
        sighashType,
        0,
        prepare.script,
        satoshisBN,
        anchorless.signFlags(),
        null,
        null,
      ),
    )

    // End to end: a deterministic session over the same keys and the same
    // external nonces produces different partial signatures for the
    // anchored and the anchorless transaction, because MuSig2Signer
    // carries transaction.getChainAnchor() into the digest.
    const signer = new MuSig2Signer({
      signers,
      myPrivateKey: keyA,
      extraInput: Buffer.alloc(32, 7),
    })
    const nonces = [
      muSig2NonceGen(
        keyA,
        prepare.aggregatedPubKey,
        Buffer.alloc(32, 1),
        Buffer.alloc(32, 1),
      ).publicNonces,
      muSig2NonceGen(
        keyB,
        prepare.aggregatedPubKey,
        Buffer.alloc(32, 2),
        Buffer.alloc(32, 2),
      ).publicNonces,
    ]
    const partialAnchored = signer.signTaprootInput(
      prepare,
      nonces,
      anchored,
      0,
      INPUT_AMOUNT,
      sighashType,
    )
    const partialAnchorless = signer.signTaprootInput(
      prepare,
      nonces,
      anchorless,
      0,
      INPUT_AMOUNT,
      sighashType,
    )
    assert.ok(
      !partialAnchored.eq(partialAnchorless),
      'the same session must sign differently once the anchor is set',
    )
  })
})

// ─── Vendored conformance vector file ─────────────────────────────

describe('vendored conformance vector file', () => {
  // Vendored verbatim from the canonical copy in the private monorepo
  // (docs/conformance/split-marker-chain-anchor-vectors.json). The SHA-256
  // below is the monorepo-published hash; any change to the canonical file
  // must be re-vendored and re-pinned here.
  const VECTORS_PATH = new URL(
    '../vectors/split-marker-chain-anchor-vectors.json',
    import.meta.url,
  )
  const VECTORS_SHA256 =
    'ed230402df4ea48cbda891b64ce7c98a77cff8f01f66e44330a03469d848b575'

  const fileBytes = readFileSync(VECTORS_PATH)
  const vectors = JSON.parse(fileBytes.toString('utf8'))

  it('matches the monorepo-published SHA-256 byte for byte', () => {
    const hash = createHash('sha256').update(fileBytes).digest('hex')
    assert.equal(hash, VECTORS_SHA256)
  })

  it('pins the same fixture the digest-vector tests use', () => {
    const fixture = vectors.fixture
    assert.equal(fixture.version, 2)
    assert.equal(fixture.inputs.length, 1)
    assert.equal(fixture.inputs[0].prevout_txid, PREV_TXID_HEX)
    assert.equal(fixture.inputs[0].prevout_index, 0)
    assert.equal(
      fixture.inputs[0].prevout_script_hex,
      PREVOUT_SCRIPT.toBuffer().toString('hex'),
    )
    assert.equal(fixture.inputs[0].amount_sats, INPUT_AMOUNT)
    assert.equal(fixture.inputs[0].sequence, '0xffffffff')
    assert.deepEqual(
      fixture.outputs.map((output: { value_sats: number }) => output.value_sats),
      [50000000, 40000000, -2],
    )
    assert.equal(fixture.outputs[2].script_hex, SPLIT_MARKER_SCRIPT_HEX)
    assert.equal(fixture.locktime, 0)
  })

  it('carries every digest pinned by the digest-vector tests (constants cross-check)', () => {
    // The twelve DEV-451 digests, exactly as asserted inline above.
    const pinned: Record<string, string> = {
      'bip143-all-forkid-without-anchor':
        'd6393db8a867e934da37aa56bb5bc587f6e83c704ecec8f756ef70447f014de6',
      'bip143-all-forkid-with-anchor':
        '78344d898c9ea04c5ca6d7f6bd5d97578cc648cb47d43632e36ad6236944396c',
      'bip143-all-forkid-acp-without-anchor':
        '311438a003b3a4755667226cd1768e60385ee6be9a0013b1fb729564d630839b',
      'bip143-all-forkid-acp-with-anchor':
        '0234c1b52c522fb1d6de324265b1eae89352c4e64f925c7702feae15d0cb9bca',
      'lotus-all-without-anchor':
        '85274f3a10316a3f5437ce5a54a55052bd36adb09ed8323c255d7b3cb03daff6',
      'lotus-all-with-anchor':
        'dd46aecfa890c7cbdcbcef1922df9a7de29ade408acd7a06d942d6082b30dd73',
      'lotus-all-acp-without-anchor':
        'd6148f5dcfbde21db0f23b7bb8f89b4116642ec8abdb612be51864203185268d',
      'lotus-all-acp-with-anchor':
        'f2c0e3456e0c51e366185a697f4efea6dd65e1b72582b0e3b32975a3ea55fda8',
      'lotus-taproot-all-without-anchor':
        '150ea352acf278672f1339e21da57b9f0b61d62d656aa787dd1ffebeb817303a',
      'lotus-taproot-all-with-anchor':
        'd412879cfe0d1d6d6c2906b50ce5e780b3add847d380f25f459844d2e86bd8f8',
      'legacy-all-without-anchor':
        'd7c9e838fb228236b72d683fc1e6d3d2d40ce77aad7a8edc422e01d85b7ffa99',
      'legacy-all-with-anchor':
        '459b36965876c23fb2b5df95be70d207e7e24114b96a699a403f71d420a2451a',
    }
    assert.equal(vectors.vectors.length, Object.keys(pinned).length)
    for (const vector of vectors.vectors) {
      assert.equal(
        vector.digest_display,
        pinned[vector.id],
        `vector ${vector.id} disagrees with the pinned constant`,
      )
    }
  })

  it('reproduces every vector by recomputing the digest from the file', () => {
    // The full conformance check: the file's own sighash-type encodings,
    // anchors and exec data feed this SDK's sighash over the same fixture,
    // and each digest must come out equal to digest_display. Legacy returns
    // its digest already in display order; the BIP143 and LOTUS serializers
    // return internal order, so their buffers must equal the display form
    // reversed.
    const types = vectors.sighash_types
    const anchorHex = vectors.anchors.mainnet.hex_display
    assert.equal(anchorHex, ANCHOR_HEX)

    const encodedType = (vector: {
      algorithm: string
      anyonecanpay: boolean
    }): number => {
      let encoding: string
      if (vector.algorithm === 'legacy') {
        encoding = types.legacy_all
      } else if (vector.algorithm === 'bip143') {
        encoding = vector.anyonecanpay ? types.all_forkid_acp : types.all_forkid
      } else {
        encoding = vector.anyonecanpay ? types.all_lotus_acp : types.all_lotus
      }
      return parseInt(encoding, 16)
    }

    for (const vector of vectors.vectors) {
      const execData =
        vector.algorithm === 'lotus_taproot'
          ? {
              executedScriptHash: Buffer.from(
                vector.exec_data.executed_script_hex,
                'hex',
              ),
              codeseparatorPos: parseInt(
                vector.exec_data.codeseparator_pos,
                16,
              ),
            }
          : vector.algorithm === 'lotus'
            ? null
            : undefined
      const digest = sighash(
        buildVectorTx(),
        encodedType(vector),
        0,
        PREVOUT_SCRIPT,
        new BN(INPUT_AMOUNT),
        CHAIN_ANCHOR_TEST_FLAGS,
        execData,
        vector.gate === 'with_anchor' ? anchorHex : null,
      )
      const display =
        vector.algorithm === 'legacy'
          ? digest.toString('hex')
          : Buffer.from(digest).reverse().toString('hex')
      assert.equal(
        display,
        vector.digest_display,
        `vector ${vector.id} does not reproduce`,
      )
    }
  })
})

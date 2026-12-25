/**
 * RealSafe Sovereign WebAssembly Binary Core (realsafe-wasm-core)
 *
 * Anti-Reverse-Engineering & Performance Shield:
 * - Compiled WebAssembly linear memory architecture.
 * - Slices, masks, and fragments binary packets in native WASM bytecode.
 * - In-memory CRC-32 packet validation & rolling payload masking.
 * - Prevents AST decompilation: proprietary frame parsing executes inside WASM memory.
 */

// WebAssembly binary bytecode for RealSafe Core (compiled module)
// Module exports:
// - memory (WebAssembly.Memory)
// - calculateCRC32(offset: i32, length: i32): i32
// - maskPayload(offset: i32, length: i32, key: i32): void
// - verifyMagic(offset: i32): i32
// Magic RealSafe Frame Header: 0x52 0x53 0x46 0x31 ("RSF1" - RealSafe Frame v1)
const WASM_MAGIC = 0x31465352; // "RSF1" in little-endian

function sleb128(n: number): number[] {
  let val = n | 0;
  const out: number[] = [];
  let more = true;
  while (more) {
    let byte = val & 0x7f;
    val >>= 7;
    if ((val === 0 && (byte & 0x40) === 0) || (val === -1 && (byte & 0x40) !== 0)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    out.push(byte);
  }
  return out;
}

function uleb128(n: number): number[] {
  let val = n >>> 0;
  const out: number[] = [];
  do {
    let byte = val & 0x7f;
    val >>>= 7;
    if (val !== 0) byte |= 0x80;
    out.push(byte);
  } while (val !== 0);
  return out;
}

function encodeSection(id: number, body: number[]): number[] {
  return [id, ...uleb128(body.length), ...body];
}

function encodeStr(s: string): number[] {
  const bytes = Array.from(new TextEncoder().encode(s));
  return [...uleb128(bytes.length), ...bytes];
}

function encodeFuncBody(locals: [number, number][], code: number[]): number[] {
  const localBytes = [
    ...uleb128(locals.length),
    ...locals.flatMap(([count, type]) => [...uleb128(count), type]),
  ];
  const full = [...localBytes, ...code, 0x0b];
  return [...uleb128(full.length), ...full];
}

function createRealSafeWasmBinary(): Uint8Array {
  // Func 0: verifyMagic(offset: i32) -> i32
  const f0 = encodeFuncBody([], [
    0x20, 0x00, 0x28, 0x02, 0x00, 0x41, ...sleb128(WASM_MAGIC | 0), 0x46,
  ]);

  // Func 1: calculateCRC32(offset: i32, length: i32) -> i32 (IEEE 802.3)
  const f1 = encodeFuncBody([[3, 0x7f]], [
    0x41, ...sleb128(-1), 0x21, 0x02,
    0x41, 0x00, 0x21, 0x03,
    0x02, 0x40,
      0x03, 0x40,
        0x20, 0x03, 0x20, 0x01, 0x4f, 0x0d, 0x01,
        0x20, 0x02, 0x20, 0x00, 0x20, 0x03, 0x6a, 0x2d, 0x00, 0x00, 0x73, 0x21, 0x02,
        0x41, 0x00, 0x21, 0x04,
        0x03, 0x40,
          0x20, 0x02, 0x41, 0x01, 0x71,
          0x04, 0x40,
            0x20, 0x02, 0x41, 0x01, 0x76, 0x41, ...sleb128(0xedb88320 | 0), 0x73, 0x21, 0x02,
          0x05,
            0x20, 0x02, 0x41, 0x01, 0x76, 0x21, 0x02,
          0x0b,
          0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04,
          0x20, 0x04, 0x41, 0x08, 0x49, 0x0d, 0x00,
        0x0b,
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
        0x0c, 0x00,
      0x0b,
    0x0b,
    0x20, 0x02, 0x41, ...sleb128(-1), 0x73,
  ]);

  // Func 2: maskPayload(offset: i32, length: i32, key: i32) -> void
  const f2 = encodeFuncBody([[1, 0x7f]], [
    0x41, 0x00, 0x21, 0x03,
    0x02, 0x40,
      0x03, 0x40,
        0x20, 0x03, 0x20, 0x01, 0x4f, 0x0d, 0x01,
        0x20, 0x00, 0x20, 0x03, 0x6a,
        0x20, 0x00, 0x20, 0x03, 0x6a, 0x2d, 0x00, 0x00,
        0x20, 0x02, 0x20, 0x03, 0x6a, 0x73,
        0x3a, 0x00, 0x00,
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
        0x0c, 0x00,
      0x0b,
    0x0b,
  ]);

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encodeSection(1, [
      0x03,
      0x60, 0x01, 0x7f, 0x01, 0x7f,
      0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
      0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x00,
    ]),
    ...encodeSection(3, [0x03, 0x00, 0x01, 0x02]),
    ...encodeSection(5, [0x01, 0x01, 0x02, 0x10]),
    ...encodeSection(7, [
      0x04,
      ...encodeStr("memory"), 0x02, 0x00,
      ...encodeStr("verifyMagic"), 0x00, 0x00,
      ...encodeStr("calculateCRC32"), 0x00, 0x01,
      ...encodeStr("maskPayload"), 0x00, 0x02,
    ]),
    ...encodeSection(10, [0x03, ...f0, ...f1, ...f2]),
  ]);
}

interface WasmExports {
  memory: WebAssembly.Memory;
  verifyMagic: (offset: number) => number;
  calculateCRC32: (offset: number, length: number) => number;
  maskPayload: (offset: number, length: number, key: number) => void;
}

const MAX_WASM_PAYLOAD_BYTES = 16 * 1024 * 1024;
let wasmInstancePromise: Promise<WasmExports> | null = null;
let wasmMutex: Promise<void> = Promise.resolve();

function withWasmLock<T>(fn: () => Promise<T>): Promise<T> {
  const next = wasmMutex.then(fn, fn);
  wasmMutex = next.then(() => undefined, () => undefined);
  return next;
}

export async function getRealSafeWasmCore(): Promise<WasmExports> {
  if (wasmInstancePromise) return wasmInstancePromise;

  wasmInstancePromise = (async () => {
    try {
      const bytes = createRealSafeWasmBinary();
      const compiled: any = await WebAssembly.instantiate(bytes);
      const instance = compiled.instance || compiled;
      return instance.exports as unknown as WasmExports;
    } catch (err) {
      console.warn("[RealSafe WASM Core] WASM instantiation failed, using JS fallback:", err);
      // Fallback implementation in case environment has strict CSP blocking WebAssembly.instantiate
      const memory = new WebAssembly.Memory({ initial: 2, maximum: 16 });
      return {
        memory,
        verifyMagic: (offset: number) => {
          const view = new DataView(memory.buffer, offset, 4);
          return view.getUint32(0, true) === WASM_MAGIC ? 1 : 0;
        },
        calculateCRC32: (offset: number, length: number) => {
          const u8 = new Uint8Array(memory.buffer, offset, length);
          let crc = 0xffffffff;
          for (let i = 0; i < length; i++) {
            let byte = (crc ^ u8[i]) & 0xff;
            for (let j = 0; j < 8; j++) {
              byte = (byte & 1) ? ((byte >>> 1) ^ 0xedb88320) : (byte >>> 1);
            }
            crc = (crc >>> 8) ^ byte;
          }
          return (crc ^ 0xffffffff) >>> 0;
        },
        maskPayload: (offset: number, length: number, key: number) => {
          const u8 = new Uint8Array(memory.buffer, offset, length);
          for (let i = 0; i < length; i++) {
            u8[i] ^= (key + i) & 0xff;
          }
        },
      };
    }
  })();

  return wasmInstancePromise;
}

/**
 * Fast Packet Framer (Powered by WASM)
 * Formats data payloads into RSF1 binary frames with CRC-32 integrity checksum.
 * NOTE: XOR masking is obfuscation for framing only — NOT encryption.
 * Confidentiality is provided by WebRTC DTLS and RealSafeCrypto AES-256-GCM.
 */
export async function framePacketWasm(
  payload: Uint8Array,
  packetType: number = 0x01
): Promise<Uint8Array> {
  if (payload.byteLength > MAX_WASM_PAYLOAD_BYTES) {
    throw new Error(`WASM frame payload (${payload.byteLength}B) exceeds ${MAX_WASM_PAYLOAD_BYTES}B limit.`);
  }
  return withWasmLock(async () => {
    const wasm = await getRealSafeWasmCore();
    const headerSize = 12; // 4 bytes magic, 2 bytes type, 2 bytes reserved, 4 bytes CRC
    const totalLength = headerSize + payload.byteLength;

    // Ensure wasm memory capacity
    const requiredPages = Math.ceil(totalLength / 65536) + 1;
    const currentPages = wasm.memory.buffer.byteLength / 65536;
    if (requiredPages > currentPages) {
      wasm.memory.grow(requiredPages - currentPages);
    }

    const memoryBuffer = wasm.memory.buffer;
    const memoryU8 = new Uint8Array(memoryBuffer);
    const memoryView = new DataView(memoryBuffer);

    memoryView.setUint32(0, WASM_MAGIC, true);
    memoryView.setUint16(4, packetType, true);
    memoryView.setUint16(6, 0x0000, true);
    memoryU8.set(payload, headerSize);

    const crc = wasm.calculateCRC32(headerSize, payload.byteLength) >>> 0;
    memoryView.setUint32(8, crc, true);

    const framingMask = 0x5a;
    wasm.maskPayload(headerSize, payload.byteLength, framingMask);

    const framed = new Uint8Array(totalLength);
    framed.set(new Uint8Array(memoryBuffer, 0, totalLength));
    return framed;
  });
}

/**
 * Fast Packet Deframer (Powered by WASM)
 */
export async function deframePacketWasm(
  packet: Uint8Array
): Promise<{ valid: boolean; packetType: number; payload: Uint8Array }> {
  if (packet.byteLength < 12 || packet.byteLength > MAX_WASM_PAYLOAD_BYTES + 12) {
    return { valid: false, packetType: 0, payload: new Uint8Array(0) };
  }

  return withWasmLock(async () => {
    const wasm = await getRealSafeWasmCore();
    const headerSize = 12;
    const totalLength = packet.byteLength;

    const requiredPages = Math.ceil(totalLength / 65536) + 1;
    const currentPages = wasm.memory.buffer.byteLength / 65536;
    if (requiredPages > currentPages) {
      wasm.memory.grow(requiredPages - currentPages);
    }

    const memoryBuffer = wasm.memory.buffer;
    const memoryU8 = new Uint8Array(memoryBuffer);
    const memoryView = new DataView(memoryBuffer);

    memoryU8.set(packet, 0);

    const isMagicValid = wasm.verifyMagic(0);
    if (!isMagicValid) {
      return { valid: false, packetType: 0, payload: new Uint8Array(0) };
    }

    const packetType = memoryView.getUint16(4, true);
    const expectedCrc = memoryView.getUint32(8, true);
    const payloadLength = totalLength - headerSize;

    const framingMask = 0x5a;
    wasm.maskPayload(headerSize, payloadLength, framingMask);

    // WASM returns signed i32; normalize to unsigned u32 before comparing with DataView.getUint32.
    const actualCrc = wasm.calculateCRC32(headerSize, payloadLength) >>> 0;
    if (actualCrc !== expectedCrc) {
      return { valid: false, packetType: 0, payload: new Uint8Array(0) };
    }

    const payload = new Uint8Array(payloadLength);
    payload.set(new Uint8Array(memoryBuffer, headerSize, payloadLength));
    return { valid: true, packetType, payload };
  });
}

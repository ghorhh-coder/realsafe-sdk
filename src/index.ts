/**
 * RealSafe SDK (@realsafe/sdk)
 * Sovereign Sub-25ms Zero-Origin-Cost WebRTC Mesh, Rich Media Streaming & WebCrypto E2EE.
 *
 * ZERO RUNTIME DEPENDENCIES. ZERO SERVER ORIGIN COMPUTE.
 * Supports: Real-Time Chat, High-Speed PDF/Image/Video Chunked P2P Transfer, Live Telemetry.
 * (c) 2026 RealSafe Protocol (Apache-2.0)
 */

import { RealSafeCloudError, RealSafeCloudSignal } from "./cloudSignaling.js";

export type ChannelType = "direct" | "relay" | null;
export type ConnectionState = "disconnected" | "connecting" | "connected" | "failed";

export type RealSafeTier = "chat_core" | "growth_pro" | "enterprise_scale";
export type RealSafeCapability =
  | "text_messaging"
  | "e2ee"
  | "rich_media_basic"
  | "rich_media_unlimited"
  | "dedicated_turn"
  | "telemetry";

export class RealSafePermissionError extends Error {
  public readonly code: "FEATURE_NOT_LICENSED" | "QUOTA_EXCEEDED";
  public readonly requiredTier: RealSafeTier;

  constructor(message: string, code: "FEATURE_NOT_LICENSED" | "QUOTA_EXCEEDED", requiredTier: RealSafeTier) {
    super(message);
    this.name = "RealSafePermissionError";
    this.code = code;
    this.requiredTier = requiredTier;
  }
}

export interface RealSafeRtcImplementation {
  RTCPeerConnection: typeof RTCPeerConnection;
  RTCSessionDescription?: typeof RTCSessionDescription;
  RTCIceCandidate?: typeof RTCIceCandidate;
}

export interface RealSafeConfig {
  peerId: string;
  targetPeerId: string;
  apiKey?: string;
  room?: string;
  endpoint?: string;
  tier?: RealSafeTier;
  isInitiator?: boolean;
  iceServers?: RTCIceServer[];
  iceCandidatePoolSize?: number;
  replayWindowMs?: number;
  rawMode?: boolean;
  maxConcurrentFileTransfers?: number;
  fileTransferTimeoutMs?: number;
  maxFileChunks?: number;
  rtc?: RealSafeRtcImplementation;
  encryptionKeys?: {
    privateKey: CryptoKey;
    peerPublicKey: CryptoKey;
  };
  onMessage?: (data: any, metadata: MessageMetadata) => void;
  onFileReceived?: (file: Blob | Uint8Array, metadata: FileTransferMetadata) => void;
  onFileProgress?: (progress: FileProgress) => void;
  onConnectionChange?: (state: ConnectionState, channelType: ChannelType) => void;
  onRttUpdate?: (rttMs: number) => void;
  onTrack?: (stream: MediaStream, track: MediaStreamTrack) => void;
  onPeersChange?: (peers: string[]) => void;
  onError?: (error: Error) => void;
  signalDispatcher?: (targetPeerId: string, type: string, payload: any) => Promise<void> | void;
}

export interface SendFileOptions {
  encryptionKeys?: {
    privateKey: CryptoKey;
    peerPublicKey: CryptoKey;
  };
  onProgress?: (progress: FileProgress) => void;
}

export interface MessageMetadata {
  id: string;
  sequenceNumber: number;
  timestamp: number;
  isEncrypted?: boolean;
}

export interface FileTransferMetadata {
  fileId: string;
  fileName: string;
  fileSize: number;
  mimeType: string;
  totalChunks: number;
  checksumSha256?: string;
  timestamp: number;
  isEncrypted?: boolean;
  iv?: string;
}

export interface FileProgress {
  fileId: string;
  fileName: string;
  bytesTransferred: number;
  totalBytes: number;
  percentage: number;
  chunksCompleted: number;
  totalChunks: number;
  status: "transferring" | "verifying" | "completed" | "error" | "cancelled";
  error?: string;
}

export interface RealSafeMessage {
  id: string;
  sequenceNumber: number;
  nonce: string;
  type: "MESSAGE" | "ACK" | "PING" | "PONG" | "TYPING" | "FILE_START" | "FILE_CHUNK" | "FILE_END" | "FILE_CANCEL";
  payload: any;
  timestamp: number;
}

const DEFAULT_ICE_SERVERS: RTCIceServer[] = [
  { urls: "stun:stun.cloudflare.com:3478" },
  { urls: "stun:stun.l.google.com:19302" },
  { urls: "stun:stun1.l.google.com:19302" },
];

const CHUNK_SIZE = 32 * 1024; // 32 KB chunk size (strictly safe within SCTP limit)
const DEFAULT_MAX_FILE_CHUNKS = 16_384;
const DEFAULT_MAX_CONCURRENT_TRANSFERS = 4;
const DEFAULT_FILE_TRANSFER_TIMEOUT_MS = 30_000;

function randomToken(bytes = 8): string {
  const buf = new Uint8Array(bytes);
  getCrypto().getRandomValues(buf);
  let out = "";
  for (let i = 0; i < buf.length; i++) {
    out += buf[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Prototype Pollution Defense: Recursively checks and sanitizes JSON objects.
 */
function safeJsonParse(jsonString: string): any {
  return JSON.parse(jsonString, (key, value) => {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      throw new SecurityError(`Prototype pollution attempt detected and blocked: ${key}`);
    }
    return value;
  });
}

function getSubtleCrypto(): SubtleCrypto {
  if (typeof window !== "undefined" && window.crypto && window.crypto.subtle) {
    return window.crypto.subtle;
  }
  return (globalThis as any).crypto.subtle;
}

function getCrypto(): Crypto {
  if (typeof window !== "undefined" && window.crypto) {
    return window.crypto;
  }
  return (globalThis as any).crypto;
}

/**
 * Cross-platform base64 encoding (Node.js Buffer, Browser btoa, React Native)
 * High-performance block chunking to prevent call stack overflow and main thread jank.
 */
function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  }
  let binary = "";
  const chunkSize = 8192;
  const len = bytes.byteLength;
  for (let i = 0; i < len; i += chunkSize) {
    binary += String.fromCharCode.apply(
      null,
      bytes.subarray(i, Math.min(i + chunkSize, len)) as unknown as number[]
    );
  }
  return btoa(binary);
}

/**
 * Cross-platform base64 decoding (Node.js Buffer, Browser atob, React Native)
 */
function fromBase64(base64: string): Uint8Array {
  if (typeof Buffer !== "undefined") {
    const buf = Buffer.from(base64, "base64");
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  const binary = atob(base64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export class SecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RealSafeSecurityError";
  }
}

/**
 * RealSafeMesh — Zero-Origin Bandwidth WebRTC DataChannel Engine
 * Includes RFC 8829 Perfect Negotiation, Sliding Window Anti-Replay Cache,
 * Chunked Rich-Media Binary P2P Transfer (PDF, Video, Images), Dynamic Relay Inspection,
 * and Auto-Recovery ICE Restart.
 */
export class RealSafeMesh {
  private config: RealSafeConfig & {
    signalDispatcher: (targetPeerId: string, type: string, payload: any) => Promise<void> | void;
  };
  private cloudSignal: RealSafeCloudSignal | null = null;
  private pc: RTCPeerConnection | null = null;
  private dc: RTCDataChannel | null = null;
  private isPolite: boolean;
  private isNegotiating = false;
  private isDisposed = false;
  private pingInterval: any = null;
  private pendingCandidates: RTCIceCandidateInit[] = [];
  private currentChannelType: ChannelType = null;
  private currentState: ConnectionState = "disconnected";

  // Monotonic outbound sequence counter
  private outboundSequence = 0;

  // Anti-Replay Protection: Sliding window cache (configurable; 0 or Infinity disables timestamp cutoff)
  private readonly replayWindowMs: number;
  private readonly maxConcurrentFileTransfers: number;
  private readonly fileTransferTimeoutMs: number;
  private readonly maxFileChunks: number;
  private seenMessageIds = new Map<string, number>();
  private signalQueue: Promise<void> = Promise.resolve();

  // Inbound File Streaming Buffer
  private activeReceivingTransfers = new Map<
    string,
    {
      metadata: FileTransferMetadata;
      chunks: Array<Uint8Array | null>;
      receivedBytes: number;
      receivedChunksCount: number;
      timer: ReturnType<typeof setTimeout>;
    }
  >();

  // Flow-control resolution promise
  private bufferDrainResolve: (() => void) | null = null;

  // Cached local ICE candidates for instant re-dispatch to newly arrived peers
  private localCandidates: any[] = [];

  constructor(config: RealSafeConfig) {
    if (!config.signalDispatcher) {
      if (!config.apiKey || !config.room) {
        throw new Error(
          "RealSafeMesh requires either 'signalDispatcher' or both 'apiKey' and 'room' for RealSafe Cloud signaling."
        );
      }
      const cloud = new RealSafeCloudSignal({
        apiKey: config.apiKey,
        room: config.room,
        peerId: config.peerId,
        endpoint: config.endpoint,
        onPeersChange: config.onPeersChange,
        onError: config.onError,
      });
      this.cloudSignal = cloud;
      this.config = {
        ...config,
        signalDispatcher: async (targetPeerId, type, payload) => {
          await cloud.send(targetPeerId, type, payload);
        },
      };
    } else {
      this.config = {
        ...config,
        signalDispatcher: config.signalDispatcher,
      };
    }

    const isInitiator =
      config.isInitiator !== undefined
        ? config.isInitiator
        : config.peerId < config.targetPeerId;
    this.isPolite = !isInitiator;
    this.replayWindowMs =
      config.replayWindowMs === undefined ? 60_000 : config.replayWindowMs;
    this.maxConcurrentFileTransfers = Math.max(1, config.maxConcurrentFileTransfers ?? DEFAULT_MAX_CONCURRENT_TRANSFERS);
    this.fileTransferTimeoutMs = Math.max(1000, config.fileTransferTimeoutMs ?? DEFAULT_FILE_TRANSFER_TIMEOUT_MS);
    this.maxFileChunks = Math.max(1, config.maxFileChunks ?? DEFAULT_MAX_FILE_CHUNKS);
  }

  private emitSignal(type: string, payload: any): void {
    if (this.isDisposed) return;
    try {
      const maybePromise = this.config.signalDispatcher(this.config.targetPeerId, type, payload);
      if (maybePromise && typeof (maybePromise as Promise<void>).catch === "function") {
        void (maybePromise as Promise<void>).catch((err: unknown) => {
          // RealSafeCloudSignal.send() already notifies onError for non-OK HTTP responses.
          if (err instanceof RealSafeCloudError) return;
          this.config.onError?.(err instanceof Error ? err : new Error(String(err)));
        });
      }
    } catch (err: unknown) {
      if (err instanceof RealSafeCloudError) return;
      this.config.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private getRtcPeerConnection(): typeof RTCPeerConnection | undefined {
    return this.config.rtc?.RTCPeerConnection ?? (globalThis as any).RTCPeerConnection;
  }

  private createSessionDescription(init: RTCSessionDescriptionInit): RTCSessionDescriptionInit {
    const Ctor = this.config.rtc?.RTCSessionDescription ?? (globalThis as any).RTCSessionDescription;
    return typeof Ctor === "function" ? new Ctor(init) : init;
  }

  private createIceCandidate(init: RTCIceCandidateInit): RTCIceCandidateInit {
    const Ctor = this.config.rtc?.RTCIceCandidate ?? (globalThis as any).RTCIceCandidate;
    return typeof Ctor === "function" ? new Ctor(init) : init;
  }

  public async connect(): Promise<void> {
    const PeerConnectionCtor = this.getRtcPeerConnection();
    if (typeof PeerConnectionCtor !== "function") {
      throw new Error(
        "RealSafeMesh requires a WebRTC RTCPeerConnection implementation. In Node.js, pass one via config.rtc (e.g. from 'node-datachannel', 'werift', or '@roamresearch/wrtc')."
      );
    }

    this.isDisposed = false;
    this.setState("connecting", null);

    if (this.cloudSignal) {
      this.cloudSignal.start((sig) => {
        if (this.isDisposed) return;
        if (this.config.targetPeerId && sig.fromId !== this.config.targetPeerId) return;
        return this.handleIncomingSignal(sig.type, sig.payload);
      });
    }

    const rtcConfig: RTCConfiguration = {
      iceServers: this.config.iceServers || DEFAULT_ICE_SERVERS,
      bundlePolicy: "max-bundle",
    };
    // Omit iceCandidatePoolSize unless explicitly requested (werift@0.29.4 throws when > 0).
    if (this.config.iceCandidatePoolSize !== undefined && this.config.iceCandidatePoolSize > 0) {
      rtcConfig.iceCandidatePoolSize = this.config.iceCandidatePoolSize;
    } else if (!this.config.rtc && this.config.iceCandidatePoolSize === undefined) {
      rtcConfig.iceCandidatePoolSize = 4;
    }
    this.pc = new PeerConnectionCtor(rtcConfig);

    this.localCandidates = [];
    this.pc.onicecandidate = (event) => {
      if (event.candidate && !this.isDisposed) {
        const candJson = event.candidate.toJSON();
        this.localCandidates.push(candJson);
        this.emitSignal("candidate", candJson);
      }
    };

    this.pc.oniceconnectionstatechange = () => {
      if (!this.pc) return;
      if (this.pc.iceConnectionState === "failed" || this.pc.iceConnectionState === "disconnected") {
        if (!this.isPolite) {
          this.renegotiate(true);
        } else {
          this.emitSignal("ready", { iceRestart: true });
        }
      }
    };

    this.pc.onconnectionstatechange = () => {
      if (!this.pc) return;
      if (this.pc.connectionState === "connected") {
        this.inspectChannelType();
      } else if (
        this.pc.connectionState === "disconnected" ||
        this.pc.connectionState === "failed" ||
        this.pc.connectionState === "closed"
      ) {
        this.setState("disconnected", null);
      }
    };

    this.pc.ontrack = (event) => {
      if (this.config.onTrack && !this.isDisposed) {
        const stream =
          event.streams[0] ||
          (typeof MediaStream !== "undefined" ? new MediaStream([event.track]) : undefined);
        if (stream) {
          this.config.onTrack(stream, event.track);
        }
      }
    };

    if (!this.isPolite) {
      // Impolite peer creates DataChannel and prepares initial negotiation
      const dc = this.pc.createDataChannel("realsafe-mesh", {
        ordered: true,
      });
      this.setupDataChannel(dc);
      await this.startNegotiation(false);
    } else {
      // Polite peer listens for DataChannel
      this.pc.ondatachannel = (event) => {
        if (!this.isDisposed) {
          this.setupDataChannel(event.channel);
        }
      };
      // Send ready signal to prompt offer dispatch
      this.emitSignal("ready", { timestamp: Date.now() });
    }
  }

  public isDataChannelOpen(): boolean {
    return Boolean(this.dc && this.dc.readyState === "open");
  }

  public addStream(stream: MediaStream): void {
    if (!this.pc) return;
    for (const track of stream.getTracks()) {
      this.pc.addTrack(track, stream);
    }
  }

  public removeStream(stream: MediaStream): void {
    if (!this.pc) return;
    const senders = this.pc.getSenders();
    for (const track of stream.getTracks()) {
      const sender = senders.find((s) => s.track === track);
      if (sender) this.pc.removeTrack(sender);
    }
  }

  public addTrack(track: MediaStreamTrack, stream: MediaStream): RTCRtpSender | null {
    if (!this.pc || this.isDisposed) return null;
    try {
      return this.pc.addTrack(track, stream);
    } catch {
      return null;
    }
  }

  public async replaceVideoTrack(newTrack: MediaStreamTrack): Promise<boolean> {
    if (!this.pc || this.isDisposed) return false;
    try {
      const senders = this.pc.getSenders();
      const videoSender = senders.find((s) => s.track && s.track.kind === "video");
      if (videoSender) {
        await videoSender.replaceTrack(newTrack);
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  public async startNegotiation(iceRestart = false): Promise<void> {
    if (!this.pc || this.isDisposed) return;
    if (this.currentState === "connected" && this.dc?.readyState === "open") return;
    if (this.isNegotiating) return;

    if (!this.isPolite) {
      if (!this.dc || this.dc.readyState === "closed") {
        const dc = this.pc.createDataChannel("realsafe-mesh", {
          ordered: true,
        });
        this.setupDataChannel(dc);
      }
      await this.renegotiate(iceRestart);
    } else {
      this.emitSignal("ready", { iceRestart });
    }
  }

  private setupDataChannel(dc: RTCDataChannel) {
    this.dc = dc;
    dc.binaryType = "arraybuffer";

    // Configure Backpressure Flow Control threshold (128 KB)
    dc.bufferedAmountLowThreshold = 128 * 1024;
    dc.onbufferedamountlow = () => {
      if (this.bufferDrainResolve) {
        const resolve = this.bufferDrainResolve;
        this.bufferDrainResolve = null;
        resolve();
      }
    };

    dc.onopen = () => {
      this.isNegotiating = false;
      this.setState("connected", this.currentChannelType || "direct");
      this.inspectChannelType();
      try {
        dc.send(
          JSON.stringify({
            id: `ping-${Date.now()}-${randomToken(4)}`,
            sequenceNumber: ++this.outboundSequence,
            nonce: randomToken(8),
            type: "PING",
            payload: null,
            timestamp: Date.now(),
          })
        );
      } catch {}
      if (this.pingInterval) clearInterval(this.pingInterval);
      this.pingInterval = setInterval(() => {
        if (dc.readyState === "open") {
          try {
            dc.send(
              JSON.stringify({
                id: `ping-${Date.now()}-${randomToken(4)}`,
                sequenceNumber: ++this.outboundSequence,
                nonce: randomToken(8),
                type: "PING",
                payload: null,
                timestamp: Date.now(),
              })
            );
            this.inspectChannelType();
          } catch {}
        }
      }, 5000);
    };

    dc.onclose = () => {
      this.setState("disconnected", null);
      if (this.pingInterval) {
        clearInterval(this.pingInterval);
        this.pingInterval = null;
      }
      if (this.bufferDrainResolve) {
        const resolve = this.bufferDrainResolve;
        this.bufferDrainResolve = null;
        resolve();
      }
    };

    dc.onmessage = async (event) => {
      try {
        const msg: RealSafeMessage = this.config.rawMode
          ? (JSON.parse(event.data) as RealSafeMessage)
          : safeJsonParse(event.data);

        // Anti-Replay Validation
        if (!this.validateMessageFreshness(msg)) {
          return; // Dropped replay/tampered packet
        }

        if (msg.type === "PING") {
          try {
            dc.send(
              JSON.stringify({
                id: `pong-${Date.now()}-${randomToken(4)}`,
                sequenceNumber: ++this.outboundSequence,
                nonce: randomToken(8),
                type: "PONG",
                payload: msg.timestamp,
                timestamp: Date.now(),
              })
            );
          } catch {}
          return;
        }

        if (msg.type === "PONG" && msg.payload) {
          const rtt = Date.now() - Number(msg.payload);
          if (this.config.onRttUpdate) this.config.onRttUpdate(rtt);
          return;
        }

        // ==========================================
        // CHUNKED RICH MEDIA STREAMING PROTOCOL
        // ==========================================
        if (msg.type === "FILE_CANCEL") {
          const fileId = msg.payload?.fileId;
          if (typeof fileId === "string") {
            const existing = this.activeReceivingTransfers.get(fileId);
            if (existing) {
              clearTimeout(existing.timer);
              this.activeReceivingTransfers.delete(fileId);
              this.config.onFileProgress?.({
                fileId,
                fileName: existing.metadata.fileName,
                bytesTransferred: existing.receivedBytes,
                totalBytes: existing.metadata.fileSize,
                percentage: 0,
                chunksCompleted: existing.receivedChunksCount,
                totalChunks: existing.metadata.totalChunks,
                status: "cancelled",
              });
            }
          }
          return;
        }

        if (msg.type === "FILE_START") {
          const meta: FileTransferMetadata = msg.payload;
          const limits = this.getTierLimits();
          const isValidZeroByte = meta && meta.fileSize === 0 && meta.totalChunks === 0;
          if (
            !meta ||
            typeof meta.fileId !== "string" ||
            typeof meta.totalChunks !== "number" ||
            !Number.isInteger(meta.totalChunks) ||
            (!isValidZeroByte && meta.totalChunks < 1) ||
            meta.totalChunks > this.maxFileChunks ||
            typeof meta.fileSize !== "number" ||
            meta.fileSize < 0 ||
            meta.fileSize > limits.maxFileSizeBytes
          ) {
            this.config.onError?.(new SecurityError("Rejected invalid or oversized FILE_START metadata."));
            return;
          }
          if (this.activeReceivingTransfers.size >= this.maxConcurrentFileTransfers) {
            this.config.onError?.(new SecurityError("Rejected FILE_START: too many concurrent transfers."));
            return;
          }
          const timer = setTimeout(() => {
            const stale = this.activeReceivingTransfers.get(meta.fileId);
            if (stale) {
              this.activeReceivingTransfers.delete(meta.fileId);
              this.config.onFileProgress?.({
                fileId: meta.fileId,
                fileName: meta.fileName,
                bytesTransferred: stale.receivedBytes,
                totalBytes: meta.fileSize,
                percentage: 0,
                chunksCompleted: stale.receivedChunksCount,
                totalChunks: meta.totalChunks,
                status: "error",
                error: "File transfer timed out waiting for remaining chunks.",
              });
            }
          }, this.fileTransferTimeoutMs);
          (timer as { unref?: () => void }).unref?.();

          this.activeReceivingTransfers.set(meta.fileId, {
            metadata: meta,
            chunks: new Array(meta.totalChunks).fill(null),
            receivedBytes: 0,
            receivedChunksCount: 0,
            timer,
          });

          if (this.config.onFileProgress) {
            this.config.onFileProgress({
              fileId: meta.fileId,
              fileName: meta.fileName,
              bytesTransferred: 0,
              totalBytes: meta.fileSize,
              percentage: 0,
              chunksCompleted: 0,
              totalChunks: meta.totalChunks,
              status: "transferring",
            });
          }
          return;
        }

        if (msg.type === "FILE_CHUNK") {
          const { fileId, chunkIndex, data } = msg.payload || {};
          const transfer = this.activeReceivingTransfers.get(fileId);
          if (!transfer) return;
          if (
            typeof chunkIndex !== "number" ||
            !Number.isInteger(chunkIndex) ||
            chunkIndex < 0 ||
            chunkIndex >= transfer.metadata.totalChunks ||
            typeof data !== "string"
          ) {
            return;
          }

          // Cross-platform binary decoding
          const chunkBytes = fromBase64(data);
          if (transfer.receivedBytes + chunkBytes.length > transfer.metadata.fileSize + 64) {
            clearTimeout(transfer.timer);
            this.activeReceivingTransfers.delete(fileId);
            this.config.onError?.(new SecurityError("Rejected FILE_CHUNK: exceeds declared fileSize."));
            return;
          }

          if (!transfer.chunks[chunkIndex]) {
            transfer.chunks[chunkIndex] = chunkBytes;
            transfer.receivedBytes += chunkBytes.length;
            transfer.receivedChunksCount++;
          }

          if (this.config.onFileProgress) {
            const pct = transfer.metadata.fileSize > 0
              ? Math.min(100, Math.round((transfer.receivedBytes / transfer.metadata.fileSize) * 100))
              : 100;
            this.config.onFileProgress({
              fileId,
              fileName: transfer.metadata.fileName,
              bytesTransferred: transfer.receivedBytes,
              totalBytes: transfer.metadata.fileSize,
              percentage: pct,
              chunksCompleted: transfer.receivedChunksCount,
              totalChunks: transfer.metadata.totalChunks,
              status: "transferring",
            });
          }
          return;
        }

        if (msg.type === "FILE_END") {
          const { fileId } = msg.payload || {};
          const transfer = this.activeReceivingTransfers.get(fileId);
          if (!transfer) return;
          clearTimeout(transfer.timer);

          if (this.config.onFileProgress) {
            this.config.onFileProgress({
              fileId,
              fileName: transfer.metadata.fileName,
              bytesTransferred: transfer.receivedBytes,
              totalBytes: transfer.metadata.fileSize,
              percentage: 100,
              chunksCompleted: transfer.metadata.totalChunks,
              totalChunks: transfer.metadata.totalChunks,
              status: "verifying",
            });
          }

          // Verify all chunks have arrived
          const allChunksPresent = transfer.chunks.every((c) => c !== null);
          if (!allChunksPresent) {
            if (this.config.onFileProgress) {
              this.config.onFileProgress({
                fileId,
                fileName: transfer.metadata.fileName,
                bytesTransferred: transfer.receivedBytes,
                totalBytes: transfer.metadata.fileSize,
                percentage: 100,
                chunksCompleted: transfer.receivedChunksCount,
                totalChunks: transfer.metadata.totalChunks,
                status: "error",
                error: "Packet loss detected: one or more chunks did not arrive.",
              });
            }
            this.activeReceivingTransfers.delete(fileId);
            return;
          }

          // Reassemble chunks into contiguous byte array
          const validChunks = transfer.chunks as Uint8Array[];
          const totalLen = validChunks.reduce((acc, c) => acc + c.length, 0);
          const mergedBytes = new Uint8Array(totalLen);
          let offset = 0;
          for (const c of validChunks) {
            mergedBytes.set(c, offset);
            offset += c.length;
          }

          let finalBytes: Uint8Array<any> = mergedBytes;

          // Fail closed when encrypted transfer metadata is present without keys.
          if (transfer.metadata.isEncrypted) {
            if (!transfer.metadata.iv || !this.config.encryptionKeys) {
              if (this.config.onFileProgress) {
                this.config.onFileProgress({
                  fileId,
                  fileName: transfer.metadata.fileName,
                  bytesTransferred: transfer.receivedBytes,
                  totalBytes: transfer.metadata.fileSize,
                  percentage: 100,
                  chunksCompleted: transfer.metadata.totalChunks,
                  totalChunks: transfer.metadata.totalChunks,
                  status: "error",
                  error: "Encrypted file received without decryption keys or IV; refusing raw ciphertext delivery.",
                });
              }
              this.activeReceivingTransfers.delete(fileId);
              return;
            }
            try {
              finalBytes = await RealSafeCrypto.decryptBytes(
                mergedBytes,
                transfer.metadata.iv,
                this.config.encryptionKeys.privateKey,
                this.config.encryptionKeys.peerPublicKey
              );
            } catch {
              if (this.config.onFileProgress) {
                this.config.onFileProgress({
                  fileId,
                  fileName: transfer.metadata.fileName,
                  bytesTransferred: transfer.receivedBytes,
                  totalBytes: transfer.metadata.fileSize,
                  percentage: 100,
                  chunksCompleted: transfer.metadata.totalChunks,
                  totalChunks: transfer.metadata.totalChunks,
                  status: "error",
                  error: "Decryption failure! File authentication tag invalid or corrupted.",
                });
              }
              this.activeReceivingTransfers.delete(fileId);
              return;
            }
          }

          // Fail closed on SHA-256 verification error.
          let matchesChecksum = true;
          if (transfer.metadata.checksumSha256) {
            try {
              const subtle = getSubtleCrypto();
              const digest = await subtle.digest("SHA-256", finalBytes as unknown as BufferSource);
              const computedHex = Array.from(new Uint8Array(digest))
                .map((b) => b.toString(16).padStart(2, "0"))
                .join("");
              matchesChecksum = computedHex === transfer.metadata.checksumSha256;
            } catch {
              matchesChecksum = false;
            }
          }

          if (matchesChecksum) {
            let resultData: Blob | Uint8Array;
            if (typeof Blob !== "undefined") {
              resultData = new Blob([finalBytes as unknown as BlobPart], { type: transfer.metadata.mimeType || "application/octet-stream" });
            } else {
              resultData = finalBytes;
            }

            if (this.config.onFileReceived) {
              this.config.onFileReceived(resultData, transfer.metadata);
            }
            if (this.config.onFileProgress) {
              this.config.onFileProgress({
                fileId,
                fileName: transfer.metadata.fileName,
                bytesTransferred: transfer.metadata.fileSize,
                totalBytes: transfer.metadata.fileSize,
                percentage: 100,
                chunksCompleted: transfer.metadata.totalChunks,
                totalChunks: transfer.metadata.totalChunks,
                status: "completed",
              });
            }
          } else {
            if (this.config.onFileProgress) {
              this.config.onFileProgress({
                fileId,
                fileName: transfer.metadata.fileName,
                bytesTransferred: transfer.receivedBytes,
                totalBytes: transfer.metadata.fileSize,
                percentage: 100,
                chunksCompleted: transfer.receivedChunksCount,
                totalChunks: transfer.metadata.totalChunks,
                status: "error",
                error: "Checksum verification failed! File corrupted in transit.",
              });
            }
          }

          this.activeReceivingTransfers.delete(fileId);
          return;
        }

        if (this.config.onMessage) {
          const metadata: MessageMetadata = Object.freeze({
            id: msg.id,
            sequenceNumber: msg.sequenceNumber,
            timestamp: msg.timestamp,
          });
          this.config.onMessage(msg.payload, metadata);
        }
      } catch (err) {
        this.config.onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    };
  }

  /**
   * Anti-Replay Sliding Window:
   * 1. Rejects timestamp clock skew > replayWindowMs (unless disabled with 0 or Infinity)
   * 2. Rejects duplicate message IDs
   * 3. Periodically evicts stale entries
   */
  private validateMessageFreshness(msg: RealSafeMessage): boolean {
    if (!msg || typeof msg.timestamp !== "number" || typeof msg.id !== "string") {
      return false;
    }

    const now = Date.now();
    const checkWindow = Number.isFinite(this.replayWindowMs) && this.replayWindowMs > 0;
    if (checkWindow && Math.abs(now - msg.timestamp) > this.replayWindowMs) {
      return false;
    }

    if (this.seenMessageIds.has(msg.id)) {
      return false;
    }

    this.seenMessageIds.set(msg.id, msg.timestamp);

    if (this.seenMessageIds.size > 200) {
      if (checkWindow) {
        const cutoff = now - this.replayWindowMs;
        for (const [id, time] of this.seenMessageIds.entries()) {
          if (time < cutoff) {
            this.seenMessageIds.delete(id);
          }
        }
      }
      while (this.seenMessageIds.size > 1000) {
        const oldest = this.seenMessageIds.keys().next().value;
        if (oldest !== undefined) this.seenMessageIds.delete(oldest);
        else break;
      }
    }

    return true;
  }

  public handleIncomingSignal(type: string, payload: any): Promise<void> {
    // Serialize concurrent async signal operations to prevent SDP signalingState races.
    const next = this.signalQueue.then(
      () => this.processIncomingSignal(type, payload),
      () => this.processIncomingSignal(type, payload)
    );
    this.signalQueue = next.then(() => undefined, () => undefined);
    return next;
  }

  private async processIncomingSignal(type: string, payload: any): Promise<void> {
    if (!this.pc || this.isDisposed) return;

    if (type === "ready" || type === "peer-ready") {
      if (!this.isPolite && this.currentState !== "connected") {
        if ((this.isNegotiating || this.pc.signalingState === "have-local-offer") && !payload?.iceRestart) {
          return;
        }
        this.isNegotiating = false;
        await this.startNegotiation(type === "ready" && Boolean(payload?.iceRestart));
      }
      return;
    }

    if (type === "offer") {
      // RFC 8829 Perfect Negotiation: collision detection
      const offerCollision = this.pc.signalingState !== "stable" || this.isNegotiating;
      if (offerCollision) {
        if (!this.isPolite) {
          return; // Impolite peer drops colliding offer
        }
        try {
          await this.pc.setLocalDescription({ type: "rollback" } as any);
        } catch {}
      }

      await this.pc.setRemoteDescription(this.createSessionDescription(payload));
      while (this.pendingCandidates.length > 0) {
        const cand = this.pendingCandidates.shift();
        if (cand) await this.pc.addIceCandidate(cand).catch(() => {});
      }

      const answer = await this.pc.createAnswer();
      await this.pc.setLocalDescription(answer);
      if (this.pc.localDescription && !this.isDisposed) {
        this.emitSignal("answer", this.pc.localDescription);
      }
    } else if (type === "answer") {
      if (this.pc.signalingState === "have-local-offer") {
        await this.pc.setRemoteDescription(this.createSessionDescription(payload));
        this.isNegotiating = false;
        while (this.pendingCandidates.length > 0) {
          const cand = this.pendingCandidates.shift();
          if (cand) await this.pc.addIceCandidate(cand).catch(() => {});
        }
      }
    } else if (type === "candidate") {
      const candidates = Array.isArray(payload) ? payload : [payload];
      for (const candItem of candidates) {
        if (!candItem) continue;
        const candidate = this.createIceCandidate(candItem);
        if (this.pc.remoteDescription && this.pc.remoteDescription.type) {
          await this.pc.addIceCandidate(candidate).catch(() => {});
        } else {
          this.pendingCandidates.push(candidate);
        }
      }
    }
  }

  public async renegotiate(iceRestart = false): Promise<void> {
    if (!this.pc || this.isDisposed) return;
    try {
      this.isNegotiating = true;

      // Fast-Path: If local offer is already generated, re-transmit it with all gathered candidates immediately
      if (this.pc.signalingState === "have-local-offer") {
        if (!iceRestart && this.pc.localDescription && !this.isDisposed) {
          this.emitSignal("offer", this.pc.localDescription);
          for (const cand of this.localCandidates) {
            this.emitSignal("candidate", cand);
          }
          this.isNegotiating = false;
          return;
        }
      }

      const offer = await this.pc.createOffer(iceRestart ? { iceRestart: true } : {});
      if (this.pc.signalingState !== "stable" && this.pc.signalingState !== "have-local-offer") {
        this.isNegotiating = false;
        return;
      }
      await this.pc.setLocalDescription(offer);
      if (this.pc.localDescription && !this.isDisposed) {
        this.emitSignal("offer", this.pc.localDescription);
        for (const cand of this.localCandidates) {
          this.emitSignal("candidate", cand);
        }
      }
    } catch (err) {
      this.config.onError?.(err instanceof Error ? err : new Error(String(err)));
      this.isNegotiating = false;
    }
  }

  public async inspectChannelType(): Promise<ChannelType> {
    if (!this.pc) return null;
    try {
      const stats = await this.pc.getStats();
      let selectedPair: any = null;
      stats.forEach((report: any) => {
        if (report.type === "transport" && report.selectedCandidatePairId) {
          selectedPair = stats.get(report.selectedCandidatePairId);
        } else if (
          report.type === "candidate-pair" &&
          (report.selected || report.nominated || report.state === "succeeded")
        ) {
          if (!selectedPair || report.selected) {
            selectedPair = report;
          }
        }
      });

      if (selectedPair) {
        const localCand = stats.get(selectedPair.localCandidateId);
        const remoteCand = stats.get(selectedPair.remoteCandidateId);
        const isRelayed =
          localCand?.candidateType === "relay" || remoteCand?.candidateType === "relay";
        const type: ChannelType = isRelayed ? "relay" : "direct";
        this.currentChannelType = type;
        if (this.dc?.readyState === "open") {
          this.setState("connected", type);
        }
        return type;
      }
    } catch {}
    if (this.dc?.readyState === "open") {
      this.setState("connected", this.currentChannelType || "direct");
    }
    return this.currentChannelType;
  }

  public send(payload: any): boolean {
    if (this.dc && this.dc.readyState === "open") {
      try {
        const envelope: RealSafeMessage = {
          id: `rs-${Date.now()}-${randomToken(8)}`,
          sequenceNumber: ++this.outboundSequence,
          nonce: randomToken(8),
          type: "MESSAGE",
          payload,
          timestamp: Date.now(),
        };
        this.dc.send(JSON.stringify(envelope));
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  /**
   * PURE P2P DIRECT CHUNKED FILE & RICH MEDIA TRANSFER
   * Streams PDF, Images, Videos, Audio, or raw binary documents of arbitrary size directly device-to-device.
   * Zero Server Storage. Zero Server Bandwidth Billing ($0.00).
   * Cross-Platform: Browser (File/Blob), Node.js (Buffer/Uint8Array), React Native.
   * Features:
   * - 32 KB SCTP chunking
   * - WebRTC DataChannel backpressure flow control (bufferedAmountLowThreshold with fallback timeout)
   * - End-to-end SHA-256 integrity checksum verification
   * - Optional W3C WebCrypto ECDH P-256 + AES-256-GCM authenticated encryption per file transfer
   */
  public async sendFile(
    file:
      | File
      | Blob
      | { name: string; data: Uint8Array | ArrayBuffer; mimeType?: string },
    optionsOrProgress?: SendFileOptions | ((progress: FileProgress) => void)
  ): Promise<{ fileId: string; success: boolean }> {
    // If DataChannel is still negotiating/connecting, await it gracefully up to 4000ms
    if (this.dc && this.dc.readyState === "connecting") {
      await new Promise<void>((resolve, reject) => {
        const timeout = setTimeout(() => {
          reject(new Error("Cannot send file: RealSafe DataChannel is still negotiating."));
        }, 4000);
        const check = () => {
          if (this.dc?.readyState === "open") {
            clearTimeout(timeout);
            resolve();
          } else if (!this.dc || this.dc.readyState === "closed") {
            clearTimeout(timeout);
            reject(new Error("Cannot send file: RealSafe DataChannel closed during negotiation."));
          } else {
            setTimeout(check, 40);
          }
        };
        check();
      });
    }

    if (!this.dc || this.dc.readyState !== "open") {
      throw new Error("Cannot send file: RealSafe DataChannel is not open.");
    }

    const options: SendFileOptions =
      typeof optionsOrProgress === "function"
        ? { onProgress: optionsOrProgress }
        : optionsOrProgress || {};

    const dc = this.dc;
    const fileId = `file-${Date.now()}-${randomToken(6)}`;

    let fileName = "attachment.bin";
    let fileSize = 0;
    let mimeType = "application/octet-stream";
    let rawBytes: Uint8Array;

    if (typeof File !== "undefined" && file instanceof File) {
      fileName = file.name;
      fileSize = file.size;
      mimeType = file.type || "application/octet-stream";
      rawBytes = new Uint8Array(await file.arrayBuffer());
    } else if (typeof Blob !== "undefined" && file instanceof Blob) {
      fileSize = file.size;
      mimeType = file.type || "application/octet-stream";
      fileName = "file-" + Date.now() + (mimeType.includes("pdf") ? ".pdf" : mimeType.includes("image") ? ".png" : ".bin");
      rawBytes = new Uint8Array(await file.arrayBuffer());
    } else {
      const custom = file as { name: string; data: Uint8Array | ArrayBuffer; mimeType?: string };
      fileName = custom.name;
      mimeType = custom.mimeType || "application/octet-stream";
      rawBytes = custom.data instanceof Uint8Array ? custom.data : new Uint8Array(custom.data);
      fileSize = rawBytes.byteLength;
    }

    // Enforce Subscription Tier Permissions & File Size Quotas
    const tier = this.getSubscriptionTier();
    if (tier === "chat_core") {
      throw new RealSafePermissionError(
        "FEATURE_NOT_LICENSED: Pure P2P rich media transfer is disabled on 'Chat Core' subscription. Upgrade to 'Growth Pro' or 'Enterprise Scale' tier to enable file streaming.",
        "FEATURE_NOT_LICENSED",
        "growth_pro"
      );
    }

    const MAX_PRO_BYTES = 25 * 1024 * 1024; // 25 MB Limit for Growth Pro
    if (tier === "growth_pro" && fileSize > MAX_PRO_BYTES) {
      throw new RealSafePermissionError(
        `QUOTA_EXCEEDED: File size (${(fileSize / (1024 * 1024)).toFixed(1)} MB) exceeds the 25 MB limit for Growth Pro tier. Upgrade to 'Enterprise Scale' for unlimited 4K video and document streaming.`,
        "QUOTA_EXCEEDED",
        "enterprise_scale"
      );
    }

    // Compute SHA-256 Checksum on sender device (on original plaintext bytes)
    let checksumSha256 = "";
    try {
      const subtle = getSubtleCrypto();
      const hashBuf = await subtle.digest("SHA-256", rawBytes as unknown as BufferSource);
      checksumSha256 = Array.from(new Uint8Array(hashBuf))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    } catch {}

    // End-to-End Encryption support
    let bytesToTransmit = rawBytes;
    let isEncrypted = false;
    let ivBase64: string | undefined;

    const encKeys = options.encryptionKeys || this.config.encryptionKeys;
    if (encKeys) {
      const encrypted = await RealSafeCrypto.encryptBytes(
        rawBytes,
        encKeys.privateKey,
        encKeys.peerPublicKey
      );
      bytesToTransmit = encrypted.cipherBytes;
      ivBase64 = encrypted.iv;
      isEncrypted = true;
    }

    const transmitSize = bytesToTransmit.byteLength;
    const totalChunks = Math.ceil(transmitSize / CHUNK_SIZE);

    const metadata: FileTransferMetadata = {
      fileId,
      fileName,
      fileSize,
      mimeType,
      totalChunks,
      checksumSha256,
      timestamp: Date.now(),
      isEncrypted,
      iv: ivBase64,
    };

    // 1. Send FILE_START handshake
    const startEnvelope: RealSafeMessage = {
      id: `fs-${fileId}`,
      sequenceNumber: ++this.outboundSequence,
      nonce: Math.random().toString(36).substring(2, 10),
      type: "FILE_START",
      payload: metadata,
      timestamp: Date.now(),
    };
    dc.send(JSON.stringify(startEnvelope));

    let bytesSent = 0;

    // Helper: wait for buffer drain if congested with 50ms safety timeout
    const waitForBufferDrain = async (): Promise<void> => {
      if (dc.bufferedAmount <= 128 * 1024) return;
      return new Promise<void>((resolve) => {
        let timer: any = null;
        this.bufferDrainResolve = () => {
          if (timer) clearTimeout(timer);
          resolve();
        };
        timer = setTimeout(() => {
          this.bufferDrainResolve = null;
          resolve();
        }, 50);
      });
    };

    // 2. Stream individual chunks
    for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
      if (this.isDisposed || dc.readyState !== "open") {
        throw new Error("File transfer aborted: connection dropped.");
      }

      const offset = chunkIndex * CHUNK_SIZE;
      const end = Math.min(offset + CHUNK_SIZE, transmitSize);
      const chunkData = bytesToTransmit.subarray(offset, end);

      // Backpressure check
      await waitForBufferDrain();

      // Cooperative yield every 4 chunks to keep SCTP flow-control and browser event loop responsive
      if (chunkIndex % 4 === 0) {
        await new Promise((r) => setTimeout(r, 0));
      }

      // Convert chunk to base64 using cross-platform utility
      const base64Data = toBase64(chunkData);

      const chunkEnvelope: RealSafeMessage = {
        id: `fc-${fileId}-${chunkIndex}`,
        sequenceNumber: ++this.outboundSequence,
        nonce: Math.random().toString(36).substring(2, 10),
        type: "FILE_CHUNK",
        payload: {
          fileId,
          chunkIndex,
          totalChunks,
          data: base64Data,
        },
        timestamp: Date.now(),
      };

      dc.send(JSON.stringify(chunkEnvelope));
      bytesSent += chunkData.byteLength;

      const progress: FileProgress = {
        fileId,
        fileName,
        bytesTransferred: bytesSent,
        totalBytes: transmitSize,
        percentage: Math.min(100, Math.round((bytesSent / transmitSize) * 100)),
        chunksCompleted: chunkIndex + 1,
        totalChunks,
        status: chunkIndex + 1 === totalChunks ? "completed" : "transferring",
      };

      if (options.onProgress) options.onProgress(progress);
      if (this.config.onFileProgress) this.config.onFileProgress(progress);
    }

    // 3. Send FILE_END confirmation
    const endEnvelope: RealSafeMessage = {
      id: `fe-${fileId}`,
      sequenceNumber: ++this.outboundSequence,
      nonce: Math.random().toString(36).substring(2, 10),
      type: "FILE_END",
      payload: { fileId },
      timestamp: Date.now(),
    };
    dc.send(JSON.stringify(endEnvelope));

    return { fileId, success: true };
  }

  /**
   * Returns current active subscription tier derived from config or API key format
   */
  public getSubscriptionTier(): RealSafeTier {
    if (this.config.tier) return this.config.tier;
    const key = (this.config.apiKey || "").toLowerCase();
    if (key.includes("enterprise") || key.includes("_ent_")) return "enterprise_scale";
    if (key.includes("growth") || key.includes("pro") || key.includes("_pro_")) return "growth_pro";
    if (key.includes("core") || key.includes("_core_")) return "chat_core";
    return "growth_pro"; // Default developer tier
  }

  /**
   * Returns tier limits and capabilities
   */
  public getTierLimits(): {
    tier: RealSafeTier;
    maxFileSizeBytes: number;
    allowsRichMedia: boolean;
    allowsUnlimitedMedia: boolean;
  } {
    const tier = this.getSubscriptionTier();
    return {
      tier,
      maxFileSizeBytes:
        tier === "chat_core" ? 0 : tier === "growth_pro" ? 25 * 1024 * 1024 : Infinity,
      allowsRichMedia: tier !== "chat_core",
      allowsUnlimitedMedia: tier === "enterprise_scale",
    };
  }

  private setState(state: ConnectionState, channelType: ChannelType) {
    this.currentState = state;
    this.currentChannelType = channelType;
    this.cloudSignal?.setConnected(state === "connected");
    if (this.config.onConnectionChange) {
      this.config.onConnectionChange(state, channelType);
    }
  }

  public disconnect(): void {
    this.isDisposed = true;
    this.cloudSignal?.stop();
    if (this.pingInterval) {
      clearInterval(this.pingInterval);
      this.pingInterval = null;
    }
    if (this.bufferDrainResolve) {
      const resolve = this.bufferDrainResolve;
      this.bufferDrainResolve = null;
      resolve();
    }
    for (const transfer of this.activeReceivingTransfers.values()) {
      clearTimeout(transfer.timer);
    }
    this.activeReceivingTransfers.clear();
    if (this.dc) {
      const dc = this.dc;
      this.dc = null;
      dc.onopen = null;
      dc.onclose = null;
      dc.onmessage = null;
      dc.onbufferedamountlow = null;
      try { dc.close(); } catch {}
    }
    if (this.pc) {
      const pc = this.pc;
      this.pc = null;
      pc.onicecandidate = null;
      pc.oniceconnectionstatechange = null;
      pc.onconnectionstatechange = null;
      pc.ontrack = null;
      pc.ondatachannel = null;
      try { pc.close(); } catch {}
    }
    this.seenMessageIds.clear();
    this.setState("disconnected", null);
  }
}

/**
 * RealSafeCrypto — Sovereign End-to-End Encryption Engine
 * Zero dependencies, built on native W3C Web Cryptography API (SubtleCrypto).
 * Provides ECDH P-256 key agreement, AES-256-GCM authenticated encryption,
 * and SHA-256 Short Authentication String (SAS / Safety Number) fingerprinting.
 */
export class RealSafeCrypto {
  private static derivedKeyCache = new WeakMap<CryptoKey, WeakMap<CryptoKey, CryptoKey>>();

  private static async deriveSharedAesKey(
    privateKey: CryptoKey,
    peerPublicKey: CryptoKey
  ): Promise<CryptoKey> {
    let byPeer = this.derivedKeyCache.get(privateKey);
    const cached = byPeer?.get(peerPublicKey);
    if (cached) return cached;

    const subtle = getSubtleCrypto();
    const sharedSecret = await subtle.deriveKey(
      { name: "ECDH", public: peerPublicKey },
      privateKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    if (!byPeer) {
      byPeer = new WeakMap<CryptoKey, CryptoKey>();
      this.derivedKeyCache.set(privateKey, byPeer);
    }
    byPeer.set(peerPublicKey, sharedSecret);
    return sharedSecret;
  }

  /**
   * Generates a client-side ECDH P-256 KeyPair
   */
  public static async generateKeyPair(): Promise<CryptoKeyPair> {
    const subtle = getSubtleCrypto();
    return subtle.generateKey(
      {
        name: "ECDH",
        namedCurve: "P-256",
      },
      true,
      ["deriveKey", "deriveBits"]
    );
  }

  /**
   * Exports a public key to raw base64 string
   */
  public static async exportPublicKey(key: CryptoKey): Promise<string> {
    const subtle = getSubtleCrypto();
    const raw = await subtle.exportKey("spki", key);
    return toBase64(new Uint8Array(raw));
  }

  /**
   * Imports a base64 encoded public key
   */
  public static async importPublicKey(base64: string): Promise<CryptoKey> {
    const subtle = getSubtleCrypto();
    const bytes = fromBase64(base64);
    return subtle.importKey(
      "spki",
      bytes as unknown as BufferSource,
      { name: "ECDH", namedCurve: "P-256" },
      true,
      []
    );
  }

  /**
   * Generates a human-verifiable 60-character Safety Number (SAS) fingerprint
   * formatted in 12 groups of 5 digits (like Signal and WhatsApp).
   * Used to guarantee protection against Man-In-The-Middle (MITM) attacks.
   */
  public static async computeSafetyNumber(
    myPublicKeyBase64: string,
    peerPublicKeyBase64: string
  ): Promise<string> {
    const subtle = getSubtleCrypto();
    // Lexicographically sort keys to generate deterministic fingerprint on both devices
    const sorted = [myPublicKeyBase64, peerPublicKeyBase64].sort().join("::");
    const encoded = new TextEncoder().encode(sorted);
    const hashBuffer = await subtle.digest("SHA-256", encoded);
    const hashBytes = new Uint8Array(hashBuffer);

    // Convert hash bytes into 12 groups of 5-digit blocks
    const numbers: string[] = [];
    for (let i = 0; i < 24; i += 2) {
      const val = ((hashBytes[i] << 8) | hashBytes[i + 1]) % 100000;
      numbers.push(val.toString().padStart(5, "0"));
    }
    return numbers.join(" ");
  }

  /**
   * Encrypts arbitrary string payload using AES-256-GCM with derived shared secret.
   * Includes built-in 128-bit authentication tag to prevent tampering.
   */
  public static async encrypt(
    plainText: string,
    privateKey: CryptoKey,
    peerPublicKey: CryptoKey
  ): Promise<{ cipherText: string; iv: string }> {
    const cryptoObj = getCrypto();
    const subtle = cryptoObj.subtle;
    const sharedSecret = await this.deriveSharedAesKey(privateKey, peerPublicKey);

    const iv = cryptoObj.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(plainText);
    const cipherBuffer = await subtle.encrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      sharedSecret,
      encoded
    );

    return {
      cipherText: toBase64(new Uint8Array(cipherBuffer)),
      iv: toBase64(iv),
    };
  }

  /**
   * Decrypts AES-256-GCM ciphertext using derived shared secret.
   * Throws SecurityError if 1 single bit has been modified or tampered with!
   */
  public static async decrypt(
    cipherText: string,
    ivBase64: string,
    privateKey: CryptoKey,
    peerPublicKey: CryptoKey
  ): Promise<string> {
    const subtle = getCrypto().subtle;
    const sharedSecret = await this.deriveSharedAesKey(privateKey, peerPublicKey);
    const iv = fromBase64(ivBase64);
    const cipherBytes = fromBase64(cipherText);

    try {
      const decryptedBuffer = await subtle.decrypt(
        { name: "AES-GCM", iv: iv as unknown as BufferSource, tagLength: 128 },
        sharedSecret,
        cipherBytes as unknown as BufferSource
      );
      return new TextDecoder().decode(decryptedBuffer);
    } catch {
      throw new SecurityError(
        "Cryptographic integrity verification failed! Message was tampered with or corrupted in transit."
      );
    }
  }

  /**
   * Encrypts arbitrary raw byte payload (Uint8Array) using AES-256-GCM.
   */
  public static async encryptBytes(
    plainBytes: Uint8Array,
    privateKey: CryptoKey,
    peerPublicKey: CryptoKey
  ): Promise<{ cipherBytes: Uint8Array; iv: string }> {
    const cryptoObj = getCrypto();
    const subtle = cryptoObj.subtle;
    const sharedSecret = await this.deriveSharedAesKey(privateKey, peerPublicKey);

    const iv = cryptoObj.getRandomValues(new Uint8Array(12));
    const cipherBuffer = await subtle.encrypt(
      { name: "AES-GCM", iv: iv as unknown as BufferSource, tagLength: 128 },
      sharedSecret,
      plainBytes as unknown as BufferSource
    );

    return {
      cipherBytes: new Uint8Array(cipherBuffer),
      iv: toBase64(iv),
    };
  }

  /**
   * Decrypts AES-256-GCM ciphertext bytes using derived shared secret.
   * Throws SecurityError if any bit was altered.
   */
  public static async decryptBytes(
    cipherBytes: Uint8Array,
    ivBase64: string,
    privateKey: CryptoKey,
    peerPublicKey: CryptoKey
  ): Promise<Uint8Array> {
    const subtle = getCrypto().subtle;
    const sharedSecret = await this.deriveSharedAesKey(privateKey, peerPublicKey);

    const iv = fromBase64(ivBase64);
    try {
      const decryptedBuffer = await subtle.decrypt(
        { name: "AES-GCM", iv: iv as unknown as BufferSource, tagLength: 128 },
        sharedSecret,
        cipherBytes as unknown as BufferSource
      );
      return new Uint8Array(decryptedBuffer);
    } catch {
      throw new SecurityError(
        "Cryptographic integrity verification failed! File was tampered with or corrupted in transit."
      );
    }
  }

  /**
   * Safely zeroes out sensitive Uint8Array byte memory buffers
   */
  public static zeroize(buffer: Uint8Array): void {
    if (buffer && buffer.fill) {
      buffer.fill(0);
    }
  }
}



/**
 * RealSafe — Plug-and-play Cloud Client (OpenAI/Stripe-style ergonomics).
 * Usage:
 *   const realsafe = new RealSafe({ apiKey: "rs_live_..." });
 *   const mesh = realsafe.mesh({ room: "alpha", peerId: "alice", targetPeerId: "bob", onMessage: ... });
 *   await mesh.connect();
 */
export class RealSafe {
  private readonly apiKey: string;
  private readonly endpoint?: string;

  constructor(options: { apiKey: string; endpoint?: string }) {
    if (!options?.apiKey || typeof options.apiKey !== "string") {
      throw new Error("RealSafe client requires an 'apiKey' (e.g. rs_live_...).");
    }
    this.apiKey = options.apiKey.trim();
    this.endpoint = options.endpoint;
  }

  public mesh(config: Omit<RealSafeConfig, "apiKey"> & { room: string }): RealSafeMesh {
    return new RealSafeMesh({
      endpoint: this.endpoint,
      ...config,
      apiKey: this.apiKey,
    });
  }
}

export * from "./cloudSignaling.js";
export * from "./hybridMediaRouter.js";
export * from "./wasmCore.js";

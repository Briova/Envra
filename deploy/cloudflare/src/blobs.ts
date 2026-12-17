import type { Env } from "./index";
import type { ServerSettings } from "./admin";

export class BlobError extends Error {
  constructor(message: string, readonly status = 400, readonly code = "bad_request") {
    super(message);
  }
}

const invalid = () => new BlobError("invalid blob payload");
const oversized = () => new BlobError("encrypted attachment exceeds server limit", 413, "payload_too_large");
const quota = () => new BlobError("user storage quota exceeded", 403, "forbidden");
const META_LIMIT = 64 * 1024;
const D1_BLOCK = 768 * 1024; // 1 MiB of Base64. Never pad a non-final chunk.
const D1_BATCH = 4;
const R2_PART = 5 * 1024 * 1024;

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    out += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(out);
}

// Leave the ciphertext field empty for JSON.parse. Never keep more than
// bounded metadata and an incomplete Base64 quartet between input blocks.
class LegacyUpload {
  private decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
  private metadata = "";
  private started = false;
  private ended = false;
  private carry = "";

  decode(block: Uint8Array) {
    let text: string;
    try { text = this.decoder.decode(block, { stream: true }); }
    catch { throw invalid(); }
    if (!this.started) {
      text = this.metadata + text;
      const match = /"ciphertext_b64"\s*:\s*"/.exec(text);
      const start = match ? match.index + match[0].length : text.length;
      this.metadata = text.slice(0, start);
      if (this.metadata.length > META_LIMIT) throw oversized();
      if (!match) return new Uint8Array();
      this.started = true;
      text = text.slice(start);
    }
    const end = this.ended ? 0 : text.indexOf('"');
    const encoded = (this.carry + (end < 0 ? text : text.slice(0, end))).replace(/\\\//g, "/");
    if (end >= 0) {
      this.ended = true;
      this.metadata += text.slice(end);
      if (this.metadata.length > META_LIMIT) throw oversized();
    }
    const n = this.ended ? encoded.length : Math.max(0, Math.floor((encoded.length - 1) / 4)) * 4;
    this.carry = encoded.slice(n);
    const part = encoded.slice(0, n);
    if (n % 4 || (!this.ended && part.includes("=")) || !/^[a-zA-Z0-9+/]*={0,2}$/.test(part)) {
      throw invalid();
    }
    try { return base64ToBytes(part); }
    catch { throw invalid(); }
  }

  finish(): string {
    try {
      const obj = JSON.parse(this.metadata + this.decoder.decode());
      if (this.ended && obj.ciphertext_b64 === "" && typeof obj.sha256 === "string") return obj.sha256;
    } catch { /* invalid metadata */ }
    throw invalid();
  }
}

async function* readBody(body: ReadableStream<Uint8Array>) {
  const reader = body.getReader();
  let done = false;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) { done = true; break; }
      const data = next.value;
      for (let i = 0; i < data.length; i += 48 * 1024) yield data.subarray(i, i + 48 * 1024);
    }
  } finally {
    if (!done) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

// Reuse the same staging buffer. The caller finishes each write before
// requesting more data, keeping both R2 and D1 requests backpressured.
async function* blocks(source: AsyncIterable<Uint8Array>, size: number) {
  const buffer = new Uint8Array(size);
  let offset = 0;
  for await (const chunk of source) {
    for (let i = 0; i < chunk.length;) {
      const n = Math.min(size - offset, chunk.length - i);
      buffer.set(chunk.subarray(i, i + n), offset);
      offset += n;
      i += n;
      if (offset === size) {
        yield buffer;
        offset = 0;
      }
    }
  }
  if (offset) yield buffer.subarray(0, offset);
}

export async function uploadBlob(
  request: Request, env: Env, settings: ServerSettings, user: string, id: string, raw: boolean,
) {
  const max = settings.max_blob_size_mb * 1024 * 1024;
  const wireMax = raw ? max : Math.ceil(max / 3) * 4 + META_LIMIT;
  const header = request.headers.get("Content-Length");
  const announced = header === null ? null : Number(header);
  if (announced !== null && (!Number.isSafeInteger(announced) || announced < 0)) throw invalid();
  if (announced !== null && announced > wireMax) throw oversized();
  if (!request.body) throw invalid();
  const limit = settings.user_storage_quota_mb * 1024 * 1024;
  const usage = await env.DB.prepare(
    "SELECT COALESCE(SUM(ciphertext_size),0) AS used FROM blobs WHERE uploader_user_id = ?1"
  ).bind(user).first<{ used: number }>();
  const remaining = limit - Number(usage?.used ?? 0);
  if (remaining <= 0 || (raw && announced !== null && announced > remaining)) throw quota();

  const legacy = raw ? null : new LegacyUpload();
  let size = 0, wire = 0;
  let sha256 = (request.headers.get("X-Blob-Sha256") ?? "").trim();
  async function* checked(body: ReadableStream<Uint8Array>) {
    for await (const block of readBody(body)) {
      wire += block.length;
      if (wire > wireMax) throw oversized();
      if (announced !== null && wire > announced) throw invalid();
      const chunk = legacy ? legacy.decode(block) : block;
      size += chunk.length;
      if (size > max) throw oversized();
      if (size > remaining) throw quota();
      if (chunk.length) yield chunk;
    }
    if (!size || (announced !== null && announced !== wire)) throw invalid();
    if (legacy) sha256 = legacy.finish();
    if (sha256.length > 1024 || /[^\x20-\x7e]/.test(sha256)) throw invalid();
  }

  const source = checked(request.body);
  const key = "blobs/" + id;
  const bucket = env.BLOBS_R2;
  // Small requests should not each reserve an entire multipart buffer.
  // A short block is emitted only after validating the end of the input.
  const blockSize = Math.min(bucket ? R2_PART : D1_BLOCK, (announced ?? max) + 1);
  let stored = "";
  let multipart: R2MultipartUpload | undefined;
  let objectStarted = false, chunksStarted = false;
  try {
    if (bucket) {
      const parts: R2UploadedPart[] = [];
      for await (const chunk of blocks(source, blockSize)) {
        const options = { httpMetadata: { contentType: "application/octet-stream" },
          customMetadata: { sha256, uploader: user } };
        if (!multipart && chunk.length < R2_PART) {
          objectStarted = true;
          await bucket.put(key, chunk, options);
        } else {
          multipart ??= await bucket.createMultipartUpload(key, options);
          parts.push(await multipart.uploadPart(parts.length + 1, chunk));
        }
      }
      if (multipart) {
        objectStarted = true;
        await multipart.complete(parts);
        multipart = undefined;
      }
      stored = "__r2__";
    } else {
      let index = 0;
      const batch: D1PreparedStatement[] = [];
      for await (const chunk of blocks(source, blockSize)) {
        const b64 = bytesToBase64(chunk);
        if (!index && chunk.length < D1_BLOCK) {
          stored = b64;
        } else {
          stored = "__chunked__";
          batch.push(env.DB.prepare("INSERT INTO blob_chunks(blob_id,chunk_index,chunk_data) VALUES (?1,?2,?3)")
            .bind(id, index++, b64));
          if (batch.length === D1_BATCH) {
            chunksStarted = true;
            await env.DB.batch(batch.splice(0));
          }
        }
      }
      if (batch.length) {
        chunksStarted = true;
        await env.DB.batch(batch);
      }
    }

    // An upload is only discoverable once its backing data is complete.
    // Recheck quota atomically in case another request finished first.
    const result = await env.DB.prepare(
      "INSERT INTO blobs(blob_id,uploader_user_id,sha256,ciphertext_size,ciphertext_b64,created_at_ms) " +
      "SELECT ?1,?2,?3,?4,?5,?6 WHERE " +
      "(SELECT COALESCE(SUM(ciphertext_size),0) FROM blobs WHERE uploader_user_id=?2) + ?4 <= ?7"
    ).bind(id, user, sha256, size, stored, Date.now(), limit).run();
    if (result.meta.changes !== 1) throw quota();
    return { blob_id: id, ciphertext_size: size, sha256 };
  } catch (error) {
    const failed = () => console.error("Failed to clean up incomplete blob", id);
    if (multipart) await multipart.abort().catch(failed);
    if (objectStarted && bucket) await bucket.delete(key).catch(failed);
    if (chunksStarted) await env.DB.prepare("DELETE FROM blob_chunks WHERE blob_id=?1").bind(id).run().catch(failed);
    throw error;
  }
}

interface BlobRow {
  ciphertext_b64: string;
  ciphertext_size: number;
  sha256: string;
}

const missing = () => new BlobError("blob missing from storage", 404, "not_found");

async function* databaseBlocks(db: D1Database, id: string, blob: BlobRow) {
  if (blob.ciphertext_b64 !== "__chunked__") {
    yield base64ToBytes(blob.ciphertext_b64);
    return;
  }
  let index = 0, rawSize = 0, encodedSize = 0;
  while (true) {
    const { results } = await db.prepare(
      "SELECT chunk_index,chunk_data FROM blob_chunks WHERE blob_id=?1 AND chunk_index>=?2 ORDER BY chunk_index LIMIT ?3"
    ).bind(id, index, D1_BATCH).all<{ chunk_index: number; chunk_data: string }>();
    for (const row of results) {
      if (row.chunk_index !== index++) throw missing();
      const bytes = base64ToBytes(row.chunk_data);
      rawSize += bytes.length;
      encodedSize += row.chunk_data.length;
      yield bytes;
    }
    if (results.length < D1_BATCH) break;
  }
  // Older JSON uploads recorded the encoded length. Keep those rows readable.
  if (!index || (blob.ciphertext_size !== rawSize && blob.ciphertext_size !== encodedSize)) throw missing();
}

async function* jsonBody(id: string, blob: BlobRow, source: AsyncIterable<Uint8Array>) {
  const encoder = new TextEncoder();
  const metadata = JSON.stringify({ blob_id: id, sha256: blob.sha256, ciphertext_size: blob.ciphertext_size });
  yield encoder.encode(metadata.slice(0, -1) + ',"ciphertext_b64":"');
  for await (const block of blocks(source, 48 * 1024)) yield encoder.encode(bytesToBase64(block));
  yield encoder.encode('"}');
}

function responseStream(source: AsyncGenerator<Uint8Array>) {
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const next = await source.next();
      if (next.done) controller.close();
      else controller.enqueue(next.value);
    },
    async cancel() { await source.return(undefined); },
  });
}

export async function downloadBlob(env: Env, id: string, raw: boolean, headers: Record<string, string>) {
  const row = await env.DB.prepare(
    "SELECT ciphertext_b64,sha256,ciphertext_size FROM blobs WHERE blob_id=?1"
  ).bind(id).first<BlobRow>();
  if (!row) throw missing();
  headers["Content-Type"] = raw ? "application/octet-stream" : "application/json";
  if (raw) headers["X-Blob-Sha256"] = row.sha256 ?? "";
  let source: AsyncGenerator<Uint8Array>;
  if (row.ciphertext_b64 === "__r2__") {
    const obj = await env.BLOBS_R2?.get("blobs/" + id);
    if (!obj) throw missing();
    if (raw) return new Response(obj.body, { headers });
    source = readBody(obj.body);
  } else {
    source = databaseBlocks(env.DB, id, row);
  }
  return new Response(responseStream(raw ? source : jsonBody(id, row, source)), { headers });
}

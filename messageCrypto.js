// Encrypt + decrypt helpers for message bodies and image bytes.
// Single source of truth for AAD construction — the send pipeline
// (core/sender.js, screens that compose chat requests) and the read path
// (core/messages.js merge, core/search.js, image cache decrypt) both
// import from here so the bytes wrapped on send and the bytes verified on
// read are guaranteed to match.
//
// AAD shape — locked, see docs/encryption.md → Algorithms:
//   text  AAD = conversation_id ‖ client_id ‖ sender_id ‖ key_version_le32
//   image AAD = image_path       ‖ sender_id ‖ key_version_le32
// `key_version` is encoded as 4 bytes little-endian unsigned. The integer
// fields ride alongside the ciphertext on every row, so a future key
// rotation lands without an AAD change.

import { aesGcmEncrypt, aesGcmDecrypt, utf8Encode, utf8Decode, concatBytes } from './crypto.js';

function uintLE32(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

export function buildMessageAad({ conversation_id, client_id, sender_id, key_version }) {
  if (!conversation_id || !client_id || !sender_id) {
    throw new Error('buildMessageAad: missing required field');
  }
  return concatBytes(
    utf8Encode(String(conversation_id)),
    utf8Encode(String(client_id)),
    utf8Encode(String(sender_id)),
    uintLE32(key_version ?? 1),
  );
}

export function buildImageAad({ image_path, sender_id, key_version }) {
  if (!image_path || !sender_id) {
    throw new Error('buildImageAad: missing required field');
  }
  return concatBytes(
    utf8Encode(String(image_path)),
    utf8Encode(String(sender_id)),
    uintLE32(key_version ?? 1),
  );
}

// ----- encrypt -----

// Encrypts a text body for a message. Returns the wire/cache shape:
//   { ciphertext: Uint8Array, nonce: Uint8Array }
// `metadata` is the row-shaped object the AAD is built from. The caller
// keeps the integer fields (`conversation_id`, `client_id`, `sender_id`,
// `key_version`) on the row alongside the returned ciphertext + nonce.
export async function encryptMessageText({ plaintext, conversationKey, metadata }) {
  if (plaintext == null) throw new Error('encryptMessageText: plaintext required');
  const aad = buildMessageAad(metadata);
  const { ciphertext, nonce } = await aesGcmEncrypt(
    conversationKey,
    utf8Encode(String(plaintext)),
    { aad },
  );
  return { ciphertext, nonce };
}

// Encrypts raw image bytes. `bytes` is a Uint8Array (or ArrayBuffer).
// `metadata` carries { image_path, sender_id, key_version }.
export async function encryptImageBytes({ bytes, conversationKey, metadata }) {
  if (!bytes) throw new Error('encryptImageBytes: bytes required');
  const aad = buildImageAad(metadata);
  const input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const { ciphertext, nonce } = await aesGcmEncrypt(conversationKey, input, { aad });
  return { ciphertext, nonce };
}

// ----- decrypt -----

// Decrypts a message row's text body. The row carries the AAD inputs +
// `ciphertext` + `nonce`. Returns the plaintext string, or null if the row
// has no text body (image-only message). Throws on AES-GCM verify failure
// so the caller can decide whether to swallow or surface — see
// enrichDecryptedRow for the silent-swallow flavor used in render paths.
export async function decryptMessageText({ row, conversationKey }) {
  if (!row || !row.ciphertext || !row.nonce) return null;
  const aad = buildMessageAad(row);
  const plain = await aesGcmDecrypt(conversationKey, row.ciphertext, {
    nonce: row.nonce,
    aad,
  });
  return utf8Decode(plain);
}

// Decrypts fetched image bytes given the parent message row (which carries
// image_path / sender_id / image_nonce / key_version) and the conversation
// key. Returns plaintext Uint8Array.
export async function decryptImageBytes({ bytes, row, conversationKey }) {
  if (!bytes) throw new Error('decryptImageBytes: bytes required');
  if (!row?.image_nonce || !row?.image_path) {
    throw new Error('decryptImageBytes: image_nonce/image_path required');
  }
  const aad = buildImageAad(row);
  const ct = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  try {
    return await aesGcmDecrypt(conversationKey, ct, { nonce: row.image_nonce, aad });
  } catch (e) {
    // Diagnostic: AES-GCM tag mismatch. Log the exact inputs so we can tell
    // whether the nonce/AAD-path/key_version differ from encrypt time, or the
    // ciphertext length is wrong. No plaintext or key bytes are logged.
    console.error(
      '[decryptImageBytes] failed',
      'name=', e?.name,
      'image_path=', row.image_path,
      'sender_id=', row.sender_id,
      'key_version=', row.key_version,
      'nonce_len=', row.image_nonce?.byteLength ?? row.image_nonce?.length,
      'ct_len=', ct.byteLength,
    );
    throw e;
  }
}

// Render-path convenience: returns the row with `content` attached. On
// decrypt failure the row is returned with `content: null` and a
// `decryptError` field — the bubble can fall back to "(unable to decrypt)"
// without throwing out of a render. Image-only rows pass through with
// `content: null` and no error.
export async function enrichDecryptedRow({ row, conversationKey }) {
  if (!row) return row;
  if (!row.ciphertext) return { ...row, content: null };
  try {
    const content = await decryptMessageText({ row, conversationKey });
    return { ...row, content };
  } catch (e) {
    return { ...row, content: null, decryptError: e };
  }
}

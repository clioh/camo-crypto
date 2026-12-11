// Framework-agnostic user_keys operations: bootstrap at registration,
// unwrap at login, password change, recovery-passphrase rotation, and the
// forgot-password "I have my recovery passphrase" path.
//
// All Supabase RPC/REST is funneled through the host-passed client so this
// module can run unchanged in the RN app once that lands. See
// docs/encryption.md → Key lifecycle.

import {
  randomBytes,
  deriveKekFromPassword,
  generateX25519KeyPair,
  exportRawPublicKey,
  exportPkcs8PrivateKey,
  wrapIdentityPrivateKey,
  unwrapIdentityPrivateKey,
  base64ToBytes,
  DEFAULT_KDF_PARAMS,
} from "./crypto.js";
import {
  generateRecoveryPassphrase,
  canonicalisePassphrase,
} from "./wordlist.js";

const SALT_BYTES = 16;

// ---------- payload helpers ----------

// PostgREST does NOT base64-decode JSON strings written into a `bytea`
// column — it stores the UTF-8 bytes of the string verbatim. So we have to
// send the PostgreSQL hex-bytea literal `\x<hex>` for writes. On reads
// PostgREST returns the same `\x<hex>` form, which decodeBytea parses.
// Base64 is still accepted by decodeBytea for back-compat with any callers
// that might pass already-encoded payloads through.
function bytesField(b) {
  const arr = b instanceof Uint8Array ? b : new Uint8Array(b);
  let hex = "\\x";
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, "0");
  }
  return hex;
}
export function decodeBytea(value) {
  if (value == null) return null;
  if (value instanceof Uint8Array) return value;
  if (typeof value === "string") {
    if (value.startsWith("\\x")) {
      const hex = value.slice(2);
      const out = new Uint8Array(hex.length / 2);
      for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(hex.substr(i * 2, 2), 16);
      }
      return out;
    }
    return base64ToBytes(value);
  }
  throw new Error("unrecognised bytea payload");
}

// Supabase Realtime serialises `bytea` columns differently from PostgREST.
// PostgREST (and the IDB cache) return the canonical `\x<hex>` of the raw
// bytes, which decodeBytea turns straight back into the original Uint8Array.
// Realtime's postgres_changes payload, however, delivers a bytea whose value
// is the `\x<hex>` of the *hex string itself* — the bytes are hex-encoded
// twice. Feeding that to decodeBytea yields the UTF-8 bytes of the hex digits,
// not the raw bytes, so AES-GCM verification fails and message bodies/images
// render empty until a PostgREST reload rewrites the row.
//
// Callers can't distinguish a realtime row from a PostgREST row by the field
// value alone, so this decoder is self-correcting: decode once, and if the
// result is itself an even-length run of lowercase ASCII hex digits — which
// raw AES-GCM ciphertext/nonces effectively never are (p ≈ 16^-n) — decode
// that inner hex too. This stays correct whether Realtime double-encodes
// (today's behaviour) or is ever fixed to single-encode, so realtime-path
// callers can use it unconditionally.
function isAsciiHex(bytes) {
  if (!bytes || bytes.length === 0 || bytes.length % 2 !== 0) return false;
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    const digit = c >= 0x30 && c <= 0x39; // 0-9
    const lower = c >= 0x61 && c <= 0x66; // a-f
    if (!digit && !lower) return false;
  }
  return true;
}
// A bare even-length lowercase-hex string, e.g. "deadbeef" (no `\x` prefix).
// Newer Supabase Realtime images serialise `bytea` this way; without the `\x`
// marker decodeBytea would mis-route it to its base64 branch.
function isBareLowerHex(s) {
  if (typeof s !== "string" || s.length === 0 || s.length % 2 !== 0) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const digit = c >= 0x30 && c <= 0x39; // 0-9
    const lower = c >= 0x61 && c <= 0x66; // a-f
    if (!digit && !lower) return false;
  }
  return true;
}
export function decodeRealtimeBytea(value) {
  if (value == null) return null;
  if (value instanceof Uint8Array) return value;
  // Three wire shapes have been observed for the same bytea across Supabase
  // Realtime image versions, and PostgREST is a fourth (canonical) source for
  // the inbox-preview caller. Normalise all of them to raw bytes:
  //   1. `\x<rawhex>`              — PostgREST canonical + older Realtime
  //   2. `\x<hex-of-hexstring>`    — older Realtime double hex-encoding
  //   3. `<rawhex>` (no `\x`)      — newer Realtime bare-hex (captured on v2)
  //   4. base64                    — back-compat for hand-encoded payloads
  // A bare-hex string (shape 3) must be tagged with `\x` before decodeBytea,
  // or it falls through to base64 and AES-GCM verify fails on every realtime
  // row. The isAsciiHex double-decode below still unwinds shape 2.
  const tagged =
    typeof value === "string" && !value.startsWith("\\x") && isBareLowerHex(value)
      ? "\\x" + value
      : value;
  const once = decodeBytea(tagged);
  if (!isAsciiHex(once)) return once;
  let inner = "\\x";
  for (let i = 0; i < once.length; i++) inner += String.fromCharCode(once[i]);
  return decodeBytea(inner);
}

// ---------- bootstrap (called from registration) ----------

// Generates the keypair, derives both KEKs, wraps the privkey twice, and
// returns the row to insert into user_keys plus the materials the host needs
// to seed the local key manager.
//
// The host is responsible for:
//   - performing the supabase.auth.signUp()
//   - inserting the returned row into user_keys
//   - calling keyManager.adoptIdentityPrivateKey(pkcs8, pubRaw)
//   - displaying the recoveryPassphrase to the user in the modal
//
// Splitting this out keeps the heavy crypto path testable without a Supabase
// client and lets the host coordinate the signup-then-insert ordering itself.
export async function buildUserKeysBootstrap({
  password,
  params = DEFAULT_KDF_PARAMS,
} = {}) {
  if (!password) throw new Error("password required");

  const passwordSalt = randomBytes(SALT_BYTES);
  const recoverySalt = randomBytes(SALT_BYTES);
  const recoveryPassphrase = generateRecoveryPassphrase();

  const passwordKek = await deriveKekFromPassword(
    password,
    passwordSalt,
    params,
  );
  const recoveryKek = await deriveKekFromPassword(
    canonicalisePassphrase(recoveryPassphrase),
    recoverySalt,
    params,
  );

  const keyPair = await generateX25519KeyPair();
  const pubRaw = await exportRawPublicKey(keyPair.publicKey);
  const pkcs8 = await exportPkcs8PrivateKey(keyPair.privateKey);

  const wrappedByPassword = await wrapIdentityPrivateKey(passwordKek, pkcs8);
  const wrappedByRecovery = await wrapIdentityPrivateKey(recoveryKek, pkcs8);

  const userKeysRow = {
    identity_public_key: bytesField(pubRaw),
    wrapped_identity_private_key: bytesField(wrappedByPassword.ciphertext),
    wrapped_identity_private_key_nonce: bytesField(wrappedByPassword.nonce),
    wrapped_identity_private_key_recovery: bytesField(
      wrappedByRecovery.ciphertext,
    ),
    wrapped_identity_private_key_recovery_nonce: bytesField(
      wrappedByRecovery.nonce,
    ),
    password_salt: bytesField(passwordSalt),
    recovery_salt: bytesField(recoverySalt),
    kdf_params: params,
  };

  return {
    row: userKeysRow,
    recoveryPassphrase,
    plaintext: { pkcs8, pubRaw },
  };
}

// ---------- login unwrap ----------

// Fetch the user's user_keys row and unwrap the identity privkey with their
// password. Returns { pkcs8, pubRaw, lastRecoveryConfirmedAt } on success or
// { error: ... } on failure.
export async function unwrapIdentityWithPassword(supabase, userId, password) {
  const { data, error } = await supabase
    .from("user_keys")
    .select(
      "identity_public_key,wrapped_identity_private_key,wrapped_identity_private_key_nonce,password_salt,kdf_params,last_recovery_confirmed_at",
    )
    .eq("user_id", userId)
    .single();
  if (error) return { error: error.message || "Failed to load identity keys." };

  const pubRaw = decodeBytea(data.identity_public_key);
  const wrapped = decodeBytea(data.wrapped_identity_private_key);
  const nonce = decodeBytea(data.wrapped_identity_private_key_nonce);
  const salt = decodeBytea(data.password_salt);
  const params = data.kdf_params || DEFAULT_KDF_PARAMS;

  const kek = await deriveKekFromPassword(password, salt, params);
  let pkcs8;
  try {
    pkcs8 = await unwrapIdentityPrivateKey(kek, wrapped, nonce);
  } catch (_err) {
    return { error: "Could not decrypt identity key — wrong password?" };
  }
  return {
    pkcs8,
    pubRaw,
    lastRecoveryConfirmedAt: data.last_recovery_confirmed_at,
  };
}

// ---------- password change ----------

// Re-wraps the in-memory identity privkey under a KEK derived from the new
// password + a fresh salt. Recovery wrapping is untouched. Caller must hold
// the plaintext privkey already (it does, in the keyManager).
export async function rotatePasswordWrapping(
  supabase,
  userId,
  { pkcs8, newPassword, params = DEFAULT_KDF_PARAMS },
) {
  const salt = randomBytes(SALT_BYTES);
  const kek = await deriveKekFromPassword(newPassword, salt, params);
  const { ciphertext, nonce } = await wrapIdentityPrivateKey(kek, pkcs8);
  const { error } = await supabase
    .from("user_keys")
    .update({
      wrapped_identity_private_key: bytesField(ciphertext),
      wrapped_identity_private_key_nonce: bytesField(nonce),
      password_salt: bytesField(salt),
      kdf_params: params,
      updated_at: new Date().toISOString(),
    })
    .eq("user_id", userId);
  if (error)
    return {
      ok: false,
      error: error.message || "Could not rotate password wrapping.",
    };
  return { ok: true };
}

// ---------- recovery passphrase rotation ----------

// Generates a fresh recovery passphrase, re-wraps the in-memory identity
// privkey under it, and updates the user_keys row. Bumps last_recovery_confirmed_at.
export async function rotateRecoveryWrapping(
  supabase,
  userId,
  { pkcs8, params = DEFAULT_KDF_PARAMS },
) {
  const salt = randomBytes(SALT_BYTES);
  const recoveryPassphrase = generateRecoveryPassphrase();
  const kek = await deriveKekFromPassword(
    canonicalisePassphrase(recoveryPassphrase),
    salt,
    params,
  );
  const { ciphertext, nonce } = await wrapIdentityPrivateKey(kek, pkcs8);
  const { error } = await supabase
    .from("user_keys")
    .update({
      wrapped_identity_private_key_recovery: bytesField(ciphertext),
      wrapped_identity_private_key_recovery_nonce: bytesField(nonce),
      recovery_salt: bytesField(salt),
      last_recovery_confirmed_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    })
    .eq("user_id", userId);
  if (error)
    return {
      ok: false,
      error: error.message || "Could not rotate recovery passphrase.",
    };
  return { ok: true, recoveryPassphrase };
}

// ---------- forgot-password recovery ----------

// Path: user reset their password via supabase.auth and arrived back in the
// app. They enter their recovery passphrase, and we use it to unwrap the
// identity privkey + re-wrap it under the new password + rotate the recovery
// wrapping (issuing a fresh passphrase). All in one transaction-shaped update
// on user_keys so a partial update can't strand the user.
export async function recoverIdentityWithPassphrase(
  supabase,
  userId,
  { passphrase, newPassword, params = DEFAULT_KDF_PARAMS },
) {
  const { data, error } = await supabase
    .from("user_keys")
    .select(
      "identity_public_key,wrapped_identity_private_key_recovery,wrapped_identity_private_key_recovery_nonce,recovery_salt,kdf_params",
    )
    .eq("user_id", userId)
    .single();
  if (error)
    return {
      ok: false,
      error: error.message || "Failed to load identity keys.",
    };

  const wrapped = decodeBytea(data.wrapped_identity_private_key_recovery);
  const nonce = decodeBytea(data.wrapped_identity_private_key_recovery_nonce);
  const salt = decodeBytea(data.recovery_salt);
  const storedParams = data.kdf_params || params;

  const recoveryKek = await deriveKekFromPassword(
    canonicalisePassphrase(passphrase),
    salt,
    storedParams,
  );
  let pkcs8;
  try {
    pkcs8 = await unwrapIdentityPrivateKey(recoveryKek, wrapped, nonce);
  } catch (_err) {
    return { ok: false, error: "Recovery passphrase did not match." };
  }

  // Fresh password wrapping.
  const newPasswordSalt = randomBytes(SALT_BYTES);
  const newPasswordKek = await deriveKekFromPassword(
    newPassword,
    newPasswordSalt,
    params,
  );
  const passWrap = await wrapIdentityPrivateKey(newPasswordKek, pkcs8);

  // Fresh recovery wrapping.
  const newRecoverySalt = randomBytes(SALT_BYTES);
  const newRecoveryPassphrase = generateRecoveryPassphrase();
  const newRecoveryKek = await deriveKekFromPassword(
    canonicalisePassphrase(newRecoveryPassphrase),
    newRecoverySalt,
    params,
  );
  const recWrap = await wrapIdentityPrivateKey(newRecoveryKek, pkcs8);

  const { error: upErr } = await supabase
    .from("user_keys")
    .update({
      wrapped_identity_private_key: bytesField(passWrap.ciphertext),
      wrapped_identity_private_key_nonce: bytesField(passWrap.nonce),
      password_salt: bytesField(newPasswordSalt),
      wrapped_identity_private_key_recovery: bytesField(recWrap.ciphertext),
      wrapped_identity_private_key_recovery_nonce: bytesField(recWrap.nonce),
      recovery_salt: bytesField(newRecoverySalt),
      kdf_params: params,
      last_recovery_confirmed_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    })
    .eq("user_id", userId);
  if (upErr)
    return { ok: false, error: upErr.message || "Could not rotate wrappings." };

  return {
    ok: true,
    recoveryPassphrase: newRecoveryPassphrase,
    plaintext: {
      pkcs8,
      pubRaw: decodeBytea(data.identity_public_key),
    },
  };
}

// ---------- identity-key reset (Phase 2 V1 stub for "lost both") ----------

// Used by the #/recover screen and Settings when the user has neither their
// old password nor their recovery passphrase, or when they dismissed the
// #/recover passphrase step and would otherwise be left with auth.users
// holding a new password but user_keys still wrapped under the old one.
//
// Generates a fresh keypair + fresh recovery passphrase + fresh salts and
// overwrites the entire user_keys row under RLS (no SECURITY DEFINER needed).
// Existing conversation_keys rows are left orphaned — Phase 5 surfaces them
// via the counterpart-rekey flow. Caller is responsible for adopting the new
// keys into the keyManager and showing the passphrase modal.
export async function resetIdentityKey(
  supabase,
  userId,
  { newPassword, params = DEFAULT_KDF_PARAMS },
) {
  if (!newPassword) return { ok: false, error: "newPassword required" };

  const passwordSalt = randomBytes(SALT_BYTES);
  const recoverySalt = randomBytes(SALT_BYTES);
  const recoveryPassphrase = generateRecoveryPassphrase();

  const passwordKek = await deriveKekFromPassword(
    newPassword,
    passwordSalt,
    params,
  );
  const recoveryKek = await deriveKekFromPassword(
    canonicalisePassphrase(recoveryPassphrase),
    recoverySalt,
    params,
  );

  const keyPair = await generateX25519KeyPair();
  const pubRaw = await exportRawPublicKey(keyPair.publicKey);
  const pkcs8 = await exportPkcs8PrivateKey(keyPair.privateKey);

  const wrappedByPassword = await wrapIdentityPrivateKey(passwordKek, pkcs8);
  const wrappedByRecovery = await wrapIdentityPrivateKey(recoveryKek, pkcs8);

  const { error } = await supabase
    .from("user_keys")
    .update({
      identity_public_key: bytesField(pubRaw),
      wrapped_identity_private_key: bytesField(wrappedByPassword.ciphertext),
      wrapped_identity_private_key_nonce: bytesField(wrappedByPassword.nonce),
      wrapped_identity_private_key_recovery: bytesField(
        wrappedByRecovery.ciphertext,
      ),
      wrapped_identity_private_key_recovery_nonce: bytesField(
        wrappedByRecovery.nonce,
      ),
      password_salt: bytesField(passwordSalt),
      recovery_salt: bytesField(recoverySalt),
      kdf_params: params,
      last_recovery_confirmed_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    })
    .eq("user_id", userId);
  if (error)
    return {
      ok: false,
      error: error.message || "Could not reset identity key.",
    };

  return {
    ok: true,
    recoveryPassphrase,
    plaintext: { pkcs8, pubRaw },
  };
}

// ---------- look up another user's public key ----------

// Used by the chat-request send path to wrap a fresh conversation key to the
// recipient's identity. Reads go through the get_user_public_keys RPC, not the
// user_keys table: the table is now self-read-only (its wrapped private blobs
// must never be bulk-readable), and the SECURITY DEFINER function projects
// just the public key columns for a single target user. Any authed user may
// call it (the public key is, by definition, public).
export async function fetchIdentityPublicKey(supabase, userId) {
  const { data, error } = await supabase
    .rpc("get_user_public_keys", { target_user_id: userId })
    .single();
  if (error) {
    return {
      ok: false,
      error: error.message || "Could not load recipient identity key.",
    };
  }
  const pubRaw = decodeBytea(data?.identity_public_key);
  if (!pubRaw) return { ok: false, error: "Recipient has no identity key." };
  return { ok: true, pubRaw };
}

// ---------- mint-if-missing ----------

// Existing accounts created before E2EE bootstrap shipped (or any account
// whose registration crashed between signUp and the user_keys insert) have
// no user_keys row and no way to send/receive encrypted messages. This
// helper detects that state and seeds a fresh row using the caller's
// current password — same shape as a registration bootstrap. Returns the
// recovery passphrase + plaintext key material so the caller can present
// the modal and adopt the key into the device cache. Returns
// { ok: false, alreadyExists: true } if a row is already present (so the
// caller can fall through to the rotation flow instead).
export async function mintUserKeysIfMissing(
  supabase,
  userId,
  { password, params = DEFAULT_KDF_PARAMS } = {},
) {
  if (!password) return { ok: false, error: "password required" };
  const { data: existing, error: selErr } = await supabase
    .from("user_keys")
    .select("user_id")
    .eq("user_id", userId)
    .maybeSingle();
  if (selErr) {
    return { ok: false, error: selErr.message || "Could not check for existing keys." };
  }
  if (existing) return { ok: false, alreadyExists: true };

  const bootstrap = await buildUserKeysBootstrap({ password, params });
  const { error: insErr } = await supabase
    .from("user_keys")
    .insert({ user_id: userId, ...bootstrap.row });
  if (insErr) {
    return { ok: false, error: insErr.message || "Could not create identity keys." };
  }
  return {
    ok: true,
    recoveryPassphrase: bootstrap.recoveryPassphrase,
    plaintext: bootstrap.plaintext,
  };
}

// ---------- confirm-recovery (phase-5 reminder) ----------

export async function confirmRecoveryPassphrase(supabase, userId) {
  const { error } = await supabase
    .from("user_keys")
    .update({
      last_recovery_confirmed_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    })
    .eq("user_id", userId);
  if (error) return { ok: false, error: error.message };
  return { ok: true };
}

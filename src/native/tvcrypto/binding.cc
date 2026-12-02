/**
 * TechVision native crypto core (tvcrypto.node).
 *
 * Plain N-API addon, no npm dependencies. Implements the sensitive
 * crypto that used to live in readable JS (vault.js / tvb.js):
 *   - scrypt key derivation (vault + .tvb, N=32768 new / 16384 legacy)
 *   - AES-256-GCM one-shot encrypt/decrypt (vault envelope, index blob)
 *   - streaming AES-256-GCM cipher/decipher handles (.tvb per-entry data)
 *   - HMAC-SHA256 domain-separated .tvb index authentication
 *
 * All crypto is OpenSSL EVP (the same library Node's crypto uses),
 * so outputs are byte-identical to the old JS implementation for the
 * same key/IV/plaintext — existing vaults and .tvb files keep working.
 *
 * Security rules for this file:
 *   - NEVER log anything (no secrets, no plaintext, no keys).
 *   - Key material copied into native structs is cleansed on free.
 *   - Passwords are read straight from the JS Buffer/string memory;
 *     no copies are kept after the call returns.
 */
#include <node_api.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <cstring>
#include <cstdint>

#define TVC_KEY_LEN 32
#define TVC_IV_LEN 12
#define TVC_TAG_LEN 16
#define TVC_MAXMEM (64u * 1024u * 1024u)

static void throw_error(napi_env env, const char* msg) {
  napi_throw_error(env, nullptr, msg);
}

static void throw_auth_error(napi_env env, const char* msg) {
  napi_value err, code, msgv;
  napi_create_string_utf8(env, msg, NAPI_AUTO_LENGTH, &msgv);
  napi_create_error(env, nullptr, msgv, &err);
  napi_create_string_utf8(env, "TVB_AUTH_FAILED", NAPI_AUTO_LENGTH, &code);
  napi_set_named_property(env, err, "code", code);
  napi_throw(env, err);
}

// ---- argument helpers -------------------------------------------------
static bool get_buffer(napi_env env, napi_value v, unsigned char** data, size_t* len) {
  bool is_buf = false;
  if (napi_is_buffer(env, v, &is_buf) != napi_ok || !is_buf) return false;
  return napi_get_buffer_info(env, v, (void**)data, len) == napi_ok;
}

// password may be a string or a Buffer. Returns pointer+len into JS memory.
static bool get_password(napi_env env, napi_value v, const unsigned char** data, size_t* len) {
  napi_valuetype t;
  if (napi_typeof(env, v, &t) != napi_ok) return false;
  if (t == napi_string) {
    size_t slen = 0;
    if (napi_get_value_string_utf8(env, v, nullptr, 0, &slen) != napi_ok) return false;
    // get_value_string_utf8 with a null buffer reports the length
    // excluding the terminator; allocate a temp copy.
    char* tmp = new char[slen + 1];
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, v, tmp, slen + 1, &copied) != napi_ok) {
      delete[] tmp;
      return false;
    }
    // Caller must free via delete[] after use; stash in a thread-local
    // is overkill — instead this helper is only used by scrypt(), which
    // frees immediately. See scrypt() for the ownership contract.
    *data = (const unsigned char*)tmp;
    *len = copied;
    return true;
  }
  unsigned char* buf = nullptr;
  size_t blen = 0;
  if (!get_buffer(env, v, &buf, &blen)) return false;
  *data = buf;
  *len = blen;
  return true;
}

static bool get_u32(napi_env env, napi_value v, uint32_t* out) {
  return napi_get_value_uint32(env, v, out) == napi_ok;
}

static bool get_u64_from_double(napi_env env, napi_value v, uint64_t* out) {
  double d = 0;
  if (napi_get_value_double(env, v, &d) != napi_ok) return false;
  if (d < 0) return false;
  *out = (uint64_t)d;
  return true;
}

static napi_value make_buffer(napi_env env, const unsigned char* data, size_t len) {
  napi_value out = nullptr;
  void* dst = nullptr;
  if (napi_create_buffer_copy(env, len, data, &dst, &out) != napi_ok) return nullptr;
  return out;
}

// ---- scrypt -----------------------------------------------------------
static napi_value scrypt_fn(napi_env env, napi_callback_info info) {
  size_t argc = 6;
  napi_value argv[6];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 6) { throw_error(env, "scrypt(password, salt, N, r, p, keyLen)"); return nullptr; }
  const unsigned char* pass = nullptr;
  size_t passlen = 0;
  bool pass_is_copy = false;
  napi_valuetype t;
  napi_typeof(env, argv[0], &t);
  if (t == napi_string) {
    pass_is_copy = true;
    if (!get_password(env, argv[0], &pass, &passlen)) { throw_error(env, "scrypt: bad password"); return nullptr; }
  } else {
    if (!get_password(env, argv[0], &pass, &passlen)) { throw_error(env, "scrypt: bad password"); return nullptr; }
  }
  unsigned char* salt = nullptr;
  size_t saltlen = 0;
  uint32_t N32 = 0, r = 0, p = 0, keylen = 0;
  if (!get_buffer(env, argv[1], &salt, &saltlen) ||
      !get_u32(env, argv[2], &N32) || !get_u32(env, argv[3], &r) ||
      !get_u32(env, argv[4], &p) || !get_u32(env, argv[5], &keylen) ||
      keylen == 0 || keylen > 128) {
    if (pass_is_copy) delete[] pass;
    throw_error(env, "scrypt: bad arguments");
    return nullptr;
  }
  unsigned char* out = new unsigned char[keylen];
  int rc = EVP_PBE_scrypt((const char*)pass, passlen, salt, saltlen,
                          (uint64_t)N32, (uint64_t)r, (uint64_t)p,
                          TVC_MAXMEM, out, keylen);
  if (pass_is_copy) { OPENSSL_cleanse((void*)pass, passlen); delete[] pass; }
  if (rc != 1) {
    OPENSSL_cleanse(out, keylen);
    delete[] out;
    throw_error(env, "scrypt failed");
    return nullptr;
  }
  napi_value res = make_buffer(env, out, keylen);
  OPENSSL_cleanse(out, keylen);
  delete[] out;
  return res;
}

// ---- one-shot AES-256-GCM ----------------------------------------------
static bool gcm_encrypt(const unsigned char* key, const unsigned char* iv,
                        const unsigned char* pt, size_t ptlen,
                        unsigned char* ct, unsigned char* tag) {
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  bool ok = false;
  int len = 0, outlen = 0;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) goto done;
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, TVC_IV_LEN, nullptr) != 1) goto done;
  if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, iv) != 1) goto done;
  if (ptlen > 0 && EVP_EncryptUpdate(ctx, ct, &len, pt, (int)ptlen) != 1) goto done;
  outlen = len;
  if (EVP_EncryptFinal_ex(ctx, ct + outlen, &len) != 1) goto done;
  outlen += len;
  if ((size_t)outlen != ptlen) goto done;
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TVC_TAG_LEN, tag) != 1) goto done;
  ok = true;
done:
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

static bool gcm_decrypt(const unsigned char* key, const unsigned char* iv,
                        const unsigned char* ct, size_t ctlen,
                        const unsigned char* tag, unsigned char* pt) {
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  bool ok = false;
  int len = 0, outlen = 0;
  if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) goto done;
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, TVC_IV_LEN, nullptr) != 1) goto done;
  if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, iv) != 1) goto done;
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TVC_TAG_LEN, (void*)tag) != 1) goto done;
  if (ctlen > 0 && EVP_DecryptUpdate(ctx, pt, &len, ct, (int)ctlen) != 1) goto done;
  outlen = len;
  // Final verifies the tag: <= 0 means wrong key / tampered data.
  if (EVP_DecryptFinal_ex(ctx, pt + outlen, &len) != 1) goto done;
  outlen += len;
  if ((size_t)outlen != ctlen) goto done;
  ok = true;
done:
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

static napi_value aes_gcm_encrypt(napi_env env, napi_callback_info info) {
  size_t argc = 3;
  napi_value argv[3];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 3) { throw_error(env, "aesGcmEncrypt(key, iv, plaintext)"); return nullptr; }
  unsigned char *key = nullptr, *iv = nullptr, *pt = nullptr;
  size_t klen = 0, ilen = 0, plen = 0;
  if (!get_buffer(env, argv[0], &key, &klen) || klen != TVC_KEY_LEN ||
      !get_buffer(env, argv[1], &iv, &ilen) || ilen != TVC_IV_LEN ||
      !get_buffer(env, argv[2], &pt, &plen)) {
    throw_error(env, "aesGcmEncrypt: bad arguments (key must be 32 bytes, iv 12 bytes)");
    return nullptr;
  }
  unsigned char* ct = new unsigned char[plen ? plen : 1];
  unsigned char tag[TVC_TAG_LEN];
  if (!gcm_encrypt(key, iv, pt, plen, ct, tag)) {
    delete[] ct;
    throw_error(env, "aesGcmEncrypt failed");
    return nullptr;
  }
  napi_value result = nullptr, ctbuf = nullptr, tagbuf = nullptr;
  ctbuf = make_buffer(env, ct, plen);
  tagbuf = make_buffer(env, tag, TVC_TAG_LEN);
  OPENSSL_cleanse(ct, plen);
  delete[] ct;
  OPENSSL_cleanse(tag, sizeof(tag));
  if (!ctbuf || !tagbuf) return nullptr;
  if (napi_create_object(env, &result) != napi_ok) return nullptr;
  napi_set_named_property(env, result, "ciphertext", ctbuf);
  napi_set_named_property(env, result, "tag", tagbuf);
  return result;
}

static napi_value aes_gcm_decrypt(napi_env env, napi_callback_info info) {
  size_t argc = 4;
  napi_value argv[4];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 4) { throw_error(env, "aesGcmDecrypt(key, iv, ciphertext, tag)"); return nullptr; }
  unsigned char *key = nullptr, *iv = nullptr, *ct = nullptr, *tag = nullptr;
  size_t klen = 0, ilen = 0, clen = 0, tlen = 0;
  if (!get_buffer(env, argv[0], &key, &klen) || klen != TVC_KEY_LEN ||
      !get_buffer(env, argv[1], &iv, &ilen) || ilen != TVC_IV_LEN ||
      !get_buffer(env, argv[2], &ct, &clen) ||
      !get_buffer(env, argv[3], &tag, &tlen) || tlen != TVC_TAG_LEN) {
    throw_error(env, "aesGcmDecrypt: bad arguments (key must be 32 bytes, iv 12 bytes, tag 16 bytes)");
    return nullptr;
  }
  unsigned char* pt = new unsigned char[clen ? clen : 1];
  if (!gcm_decrypt(key, iv, ct, clen, tag, pt)) {
    OPENSSL_cleanse(pt, clen);
    delete[] pt;
    throw_auth_error(env, "Decryption failed: wrong key or tampered data.");
    return nullptr;
  }
  napi_value res = make_buffer(env, pt, clen);
  OPENSSL_cleanse(pt, clen);
  delete[] pt;
  return res;
}

// ---- HMAC-SHA256 --------------------------------------------------------
static bool hmac_sha256(const unsigned char* key, size_t klen,
                        const unsigned char* data, size_t dlen,
                        unsigned char* out, unsigned int* outlen) {
  unsigned char* r = HMAC(EVP_sha256(), key, (int)klen, data, dlen, out, outlen);
  return r != nullptr;
}

static napi_value hmac_sha256_fn(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 2) { throw_error(env, "hmacSha256(key, data)"); return nullptr; }
  unsigned char *key = nullptr, *data = nullptr;
  size_t klen = 0, dlen = 0;
  if (!get_buffer(env, argv[0], &key, &klen) || !get_buffer(env, argv[1], &data, &dlen)) {
    throw_error(env, "hmacSha256: bad arguments");
    return nullptr;
  }
  unsigned char out[32];
  unsigned int outlen = 0;
  if (!hmac_sha256(key, klen, data, dlen, out, &outlen) || outlen != 32) {
    throw_error(env, "hmacSha256 failed");
    return nullptr;
  }
  napi_value res = make_buffer(env, out, 32);
  OPENSSL_cleanse(out, sizeof(out));
  return res;
}

// ---- vault envelope: iv(12) || ciphertext || tag(16) --------------------
static napi_value vault_encrypt(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 2) { throw_error(env, "vaultEncrypt(key, plaintext)"); return nullptr; }
  unsigned char* key = nullptr;
  size_t klen = 0;
  if (!get_buffer(env, argv[0], &key, &klen) || klen != TVC_KEY_LEN) {
    throw_error(env, "vaultEncrypt: key must be 32 bytes");
    return nullptr;
  }
  // plaintext is a JS string (UTF-8).
  size_t plen = 0;
  if (napi_get_value_string_utf8(env, argv[1], nullptr, 0, &plen) != napi_ok) {
    throw_error(env, "vaultEncrypt: plaintext must be a string");
    return nullptr;
  }
  char* pt = new char[plen + 1];
  size_t copied = 0;
  if (napi_get_value_string_utf8(env, argv[1], pt, plen + 1, &copied) != napi_ok) {
    delete[] pt;
    throw_error(env, "vaultEncrypt: bad plaintext");
    return nullptr;
  }
  unsigned char iv[TVC_IV_LEN];
  if (RAND_bytes(iv, TVC_IV_LEN) != 1) {
    OPENSSL_cleanse(pt, plen);
    delete[] pt;
    throw_error(env, "vaultEncrypt: no randomness");
    return nullptr;
  }
  unsigned char* ct = new unsigned char[copied ? copied : 1];
  unsigned char tag[TVC_TAG_LEN];
  if (!gcm_encrypt(key, iv, (const unsigned char*)pt, copied, ct, tag)) {
    OPENSSL_cleanse(pt, plen);
    delete[] pt;
    delete[] ct;
    throw_error(env, "vaultEncrypt failed");
    return nullptr;
  }
  OPENSSL_cleanse(pt, plen);
  delete[] pt;
  size_t total = TVC_IV_LEN + copied + TVC_TAG_LEN;
  unsigned char* out = new unsigned char[total];
  memcpy(out, iv, TVC_IV_LEN);
  memcpy(out + TVC_IV_LEN, ct, copied);
  memcpy(out + TVC_IV_LEN + copied, tag, TVC_TAG_LEN);
  OPENSSL_cleanse(ct, copied);
  delete[] ct;
  OPENSSL_cleanse(tag, sizeof(tag));
  napi_value res = make_buffer(env, out, total);
  OPENSSL_cleanse(out, total);
  delete[] out;
  return res;
}

static napi_value vault_decrypt(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 2) { throw_error(env, "vaultDecrypt(key, blob)"); return nullptr; }
  unsigned char *key = nullptr, *blob = nullptr;
  size_t klen = 0, blen = 0;
  if (!get_buffer(env, argv[0], &key, &klen) || klen != TVC_KEY_LEN ||
      !get_buffer(env, argv[1], &blob, &blen)) {
    throw_error(env, "vaultDecrypt: bad arguments");
    return nullptr;
  }
  if (blen < TVC_IV_LEN + TVC_TAG_LEN) { throw_error(env, "Bad vault entry."); return nullptr; }
  const unsigned char* iv = blob;
  const unsigned char* tag = blob + blen - TVC_TAG_LEN;
  const unsigned char* ct = blob + TVC_IV_LEN;
  size_t clen = blen - TVC_IV_LEN - TVC_TAG_LEN;
  unsigned char* pt = new unsigned char[clen ? clen : 1];
  if (!gcm_decrypt(key, iv, ct, clen, tag, pt)) {
    OPENSSL_cleanse(pt, clen);
    delete[] pt;
    throw_error(env, "Bad vault entry.");
    return nullptr;
  }
  napi_value res = nullptr;
  if (napi_create_string_utf8(env, (const char*)pt, clen, &res) != napi_ok) res = nullptr;
  OPENSSL_cleanse(pt, clen);
  delete[] pt;
  return res;
}

// ---- .tvb index authentication + encryption -----------------------------
// Domain labels live HERE (native), never in JS:
//   v3: 'tvb-index-auth-v3' (HMAC over encrypted blob)
//   v2: 'tvb-index-auth-v2' (HMAC over plaintext index)
//   index encryption key: HMAC(key, 'tvb-index-enc-v3')
static bool index_mac_key(const unsigned char* key, int version,
                          unsigned char* out32) {
  const char* label = (version == 3) ? "tvb-index-auth-v3" : "tvb-index-auth-v2";
  unsigned int outlen = 0;
  return hmac_sha256(key, TVC_KEY_LEN, (const unsigned char*)label, strlen(label), out32, &outlen) && outlen == 32;
}

static napi_value index_tag_fn(napi_env env, napi_callback_info info) {
  size_t argc = 5;
  napi_value argv[5];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 5) { throw_error(env, "indexTag(key, indexOffset, indexLen, indexBuf, version)"); return nullptr; }
  unsigned char *key = nullptr, *indexBuf = nullptr;
  size_t klen = 0, ilen = 0;
  uint64_t indexOffset = 0;
  uint32_t indexLen = 0, version = 0;
  if (!get_buffer(env, argv[0], &key, &klen) || klen != TVC_KEY_LEN ||
      !get_u64_from_double(env, argv[1], &indexOffset) ||
      !get_u32(env, argv[2], &indexLen) ||
      !get_buffer(env, argv[3], &indexBuf, &ilen) ||
      !get_u32(env, argv[4], &version)) {
    throw_error(env, "indexTag: bad arguments");
    return nullptr;
  }
  unsigned char macKey[32];
  if (!index_mac_key(key, (int)version, macKey)) {
    throw_error(env, "indexTag failed");
    return nullptr;
  }
  // HMAC(macKey, indexOffsetLE u64 || indexLenLE u32 || indexBuf)
  size_t total = 12 + ilen;
  unsigned char* msg = new unsigned char[total];
  for (int i = 0; i < 8; i++) msg[i] = (unsigned char)((indexOffset >> (8 * i)) & 0xff);
  for (int i = 0; i < 4; i++) msg[8 + i] = (unsigned char)((indexLen >> (8 * i)) & 0xff);
  if (ilen) memcpy(msg + 12, indexBuf, ilen);
  unsigned char out[32];
  unsigned int outlen = 0;
  bool ok = hmac_sha256(macKey, 32, msg, total, out, &outlen) && outlen == 32;
  OPENSSL_cleanse(macKey, sizeof(macKey));
  OPENSSL_cleanse(msg, total);
  delete[] msg;
  if (!ok) { throw_error(env, "indexTag failed"); return nullptr; }
  napi_value res = make_buffer(env, out, 32);
  OPENSSL_cleanse(out, sizeof(out));
  return res;
}

static napi_value encrypt_index_blob(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 2) { throw_error(env, "encryptIndexBlob(key, plainIndex)"); return nullptr; }
  unsigned char *key = nullptr, *plain = nullptr;
  size_t klen = 0, plen = 0;
  if (!get_buffer(env, argv[0], &key, &klen) || klen != TVC_KEY_LEN ||
      !get_buffer(env, argv[1], &plain, &plen)) {
    throw_error(env, "encryptIndexBlob: bad arguments");
    return nullptr;
  }
  unsigned char encKey[32];
  unsigned int outlen = 0;
  static const char kLabel[] = "tvb-index-enc-v3";
  if (!hmac_sha256(key, TVC_KEY_LEN, (const unsigned char*)kLabel, strlen(kLabel), encKey, &outlen) || outlen != 32) {
    throw_error(env, "encryptIndexBlob failed");
    return nullptr;
  }
  unsigned char iv[TVC_IV_LEN];
  if (RAND_bytes(iv, TVC_IV_LEN) != 1) {
    OPENSSL_cleanse(encKey, sizeof(encKey));
    throw_error(env, "encryptIndexBlob: no randomness");
    return nullptr;
  }
  unsigned char* ct = new unsigned char[plen ? plen : 1];
  unsigned char tag[TVC_TAG_LEN];
  if (!gcm_encrypt(encKey, iv, plain, plen, ct, tag)) {
    OPENSSL_cleanse(encKey, sizeof(encKey));
    delete[] ct;
    throw_error(env, "encryptIndexBlob failed");
    return nullptr;
  }
  OPENSSL_cleanse(encKey, sizeof(encKey));
  size_t total = TVC_IV_LEN + plen + TVC_TAG_LEN;
  unsigned char* out = new unsigned char[total];
  memcpy(out, iv, TVC_IV_LEN);
  memcpy(out + TVC_IV_LEN, ct, plen);
  memcpy(out + TVC_IV_LEN + plen, tag, TVC_TAG_LEN);
  OPENSSL_cleanse(ct, plen);
  delete[] ct;
  OPENSSL_cleanse(tag, sizeof(tag));
  napi_value res = make_buffer(env, out, total);
  OPENSSL_cleanse(out, total);
  delete[] out;
  return res;
}

static napi_value decrypt_index_blob(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 2) { throw_error(env, "decryptIndexBlob(key, blob)"); return nullptr; }
  unsigned char *key = nullptr, *blob = nullptr;
  size_t klen = 0, blen = 0;
  if (!get_buffer(env, argv[0], &key, &klen) || klen != TVC_KEY_LEN ||
      !get_buffer(env, argv[1], &blob, &blen)) {
    throw_error(env, "decryptIndexBlob: bad arguments");
    return nullptr;
  }
  if (blen < TVC_IV_LEN + TVC_TAG_LEN + 4) {
    throw_auth_error(env, "Wrong password or the backup file is damaged.");
    return nullptr;
  }
  unsigned char encKey[32];
  unsigned int outlen = 0;
  static const char kLabel[] = "tvb-index-enc-v3";
  if (!hmac_sha256(key, TVC_KEY_LEN, (const unsigned char*)kLabel, strlen(kLabel), encKey, &outlen) || outlen != 32) {
    throw_auth_error(env, "Wrong password or the backup file is damaged.");
    return nullptr;
  }
  const unsigned char* iv = blob;
  const unsigned char* tag = blob + blen - TVC_TAG_LEN;
  const unsigned char* ct = blob + TVC_IV_LEN;
  size_t clen = blen - TVC_IV_LEN - TVC_TAG_LEN;
  unsigned char* pt = new unsigned char[clen ? clen : 1];
  bool ok = gcm_decrypt(encKey, iv, ct, clen, tag, pt);
  OPENSSL_cleanse(encKey, sizeof(encKey));
  if (!ok) {
    OPENSSL_cleanse(pt, clen);
    delete[] pt;
    throw_auth_error(env, "Wrong password or the backup file is damaged.");
    return nullptr;
  }
  napi_value res = make_buffer(env, pt, clen);
  OPENSSL_cleanse(pt, clen);
  delete[] pt;
  return res;
}

// ---- streaming AES-256-GCM handles ---------------------------------------
struct GcmHandle {
  EVP_CIPHER_CTX* ctx;
  bool encrypt;
  bool finalized;
  unsigned char tag[TVC_TAG_LEN];
  bool tag_ready;
};

static void gcm_handle_finalize(napi_env env, void* data, void* /*hint*/) {
  (void)env;
  GcmHandle* h = (GcmHandle*)data;
  if (h) {
    if (h->ctx) EVP_CIPHER_CTX_free(h->ctx);
    OPENSSL_cleanse(h->tag, sizeof(h->tag));
    delete h;
  }
}

static bool get_handle(napi_env env, napi_value v, GcmHandle** out) {
  void* data = nullptr;
  if (napi_get_value_external(env, v, &data) != napi_ok || !data) return false;
  *out = (GcmHandle*)data;
  return true;
}

static napi_value make_handle(napi_env env, GcmHandle* h) {
  napi_value ext = nullptr;
  if (napi_create_external(env, h, gcm_handle_finalize, nullptr, &ext) != napi_ok) {
    gcm_handle_finalize(env, h, nullptr);
    return nullptr;
  }
  return ext;
}

static napi_value create_cipher(napi_env env, napi_callback_info info, bool encrypt) {
  size_t argc = 2;
  napi_value argv[2];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 2) { throw_error(env, "createCipher/createDecipher(key, iv)"); return nullptr; }
  unsigned char *key = nullptr, *iv = nullptr;
  size_t klen = 0, ilen = 0;
  if (!get_buffer(env, argv[0], &key, &klen) || klen != TVC_KEY_LEN ||
      !get_buffer(env, argv[1], &iv, &ilen) || ilen != TVC_IV_LEN) {
    throw_error(env, "createCipher: key must be 32 bytes, iv 12 bytes");
    return nullptr;
  }
  GcmHandle* h = new GcmHandle();
  h->ctx = EVP_CIPHER_CTX_new();
  h->encrypt = encrypt;
  h->finalized = false;
  h->tag_ready = false;
  memset(h->tag, 0, sizeof(h->tag));
  if (!h->ctx) { delete h; throw_error(env, "createCipher failed"); return nullptr; }
  int rc = encrypt
    ? EVP_EncryptInit_ex(h->ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr)
    : EVP_DecryptInit_ex(h->ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
  if (rc != 1) { gcm_handle_finalize(env, h, nullptr); throw_error(env, "createCipher failed"); return nullptr; }
  if (EVP_CIPHER_CTX_ctrl(h->ctx, EVP_CTRL_GCM_SET_IVLEN, TVC_IV_LEN, nullptr) != 1) {
    gcm_handle_finalize(env, h, nullptr); throw_error(env, "createCipher failed"); return nullptr;
  }
  rc = encrypt
    ? EVP_EncryptInit_ex(h->ctx, nullptr, nullptr, key, iv)
    : EVP_DecryptInit_ex(h->ctx, nullptr, nullptr, key, iv);
  if (rc != 1) { gcm_handle_finalize(env, h, nullptr); throw_error(env, "createCipher failed"); return nullptr; }
  return make_handle(env, h);
}

static napi_value create_cipher_fn(napi_env env, napi_callback_info info) {
  return create_cipher(env, info, true);
}
static napi_value create_decipher_fn(napi_env env, napi_callback_info info) {
  return create_cipher(env, info, false);
}

static napi_value cipher_update(napi_env env, napi_callback_info info, bool encrypt) {
  size_t argc = 2;
  napi_value argv[2];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 2) { throw_error(env, "cipherUpdate/decipherUpdate(handle, data)"); return nullptr; }
  GcmHandle* h = nullptr;
  unsigned char* data = nullptr;
  size_t dlen = 0;
  if (!get_handle(env, argv[0], &h) || !get_buffer(env, argv[1], &data, &dlen)) {
    throw_error(env, "cipherUpdate: bad arguments");
    return nullptr;
  }
  if (h->finalized) { throw_error(env, "cipherUpdate: handle already finalized"); return nullptr; }
  unsigned char* out = new unsigned char[dlen ? dlen : 1];
  int outlen = 0;
  int rc = encrypt
    ? EVP_EncryptUpdate(h->ctx, out, &outlen, data, (int)dlen)
    : EVP_DecryptUpdate(h->ctx, out, &outlen, data, (int)dlen);
  if (rc != 1) {
    delete[] out;
    throw_error(env, "cipherUpdate failed");
    return nullptr;
  }
  napi_value res = make_buffer(env, out, (size_t)outlen);
  OPENSSL_cleanse(out, dlen);
  delete[] out;
  return res;
}

static napi_value cipher_update_fn(napi_env env, napi_callback_info info) {
  return cipher_update(env, info, true);
}
static napi_value decipher_update_fn(napi_env env, napi_callback_info info) {
  return cipher_update(env, info, false);
}

static napi_value cipher_final(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 1) { throw_error(env, "cipherFinal(handle)"); return nullptr; }
  GcmHandle* h = nullptr;
  if (!get_handle(env, argv[0], &h)) { throw_error(env, "cipherFinal: bad handle"); return nullptr; }
  if (h->finalized) { throw_error(env, "cipherFinal: handle already finalized"); return nullptr; }
  h->finalized = true;
  unsigned char out[32];
  int outlen = 0;
  if (EVP_EncryptFinal_ex(h->ctx, out, &outlen) != 1) {
    throw_error(env, "cipherFinal failed");
    return nullptr;
  }
  if (EVP_CIPHER_CTX_ctrl(h->ctx, EVP_CTRL_GCM_GET_TAG, TVC_TAG_LEN, h->tag) != 1) {
    throw_error(env, "cipherFinal: cannot read tag");
    return nullptr;
  }
  h->tag_ready = true;
  OPENSSL_cleanse(out, sizeof(out));
  return make_buffer(env, h->tag, TVC_TAG_LEN);
}

static napi_value decipher_set_tag(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 2) { throw_error(env, "decipherSetAuthTag(handle, tag)"); return nullptr; }
  GcmHandle* h = nullptr;
  unsigned char* tag = nullptr;
  size_t tlen = 0;
  if (!get_handle(env, argv[0], &h) || !get_buffer(env, argv[1], &tag, &tlen) || tlen != TVC_TAG_LEN) {
    throw_error(env, "decipherSetAuthTag: bad arguments");
    return nullptr;
  }
  if (h->finalized) { throw_error(env, "decipherSetAuthTag: handle already finalized"); return nullptr; }
  if (EVP_CIPHER_CTX_ctrl(h->ctx, EVP_CTRL_GCM_SET_TAG, TVC_TAG_LEN, tag) != 1) {
    throw_error(env, "decipherSetAuthTag failed");
    return nullptr;
  }
  memcpy(h->tag, tag, TVC_TAG_LEN);
  h->tag_ready = true;
  return nullptr;
}

static napi_value decipher_final(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) return nullptr;
  if (argc < 1) { throw_error(env, "decipherFinal(handle)"); return nullptr; }
  GcmHandle* h = nullptr;
  if (!get_handle(env, argv[0], &h)) { throw_error(env, "decipherFinal: bad handle"); return nullptr; }
  if (h->finalized) { throw_error(env, "decipherFinal: handle already finalized"); return nullptr; }
  h->finalized = true;
  unsigned char out[32];
  int outlen = 0;
  if (EVP_DecryptFinal_ex(h->ctx, out, &outlen) != 1) {
    OPENSSL_cleanse(out, sizeof(out));
    throw_auth_error(env, "Decryption failed: wrong key or tampered data.");
    return nullptr;
  }
  OPENSSL_cleanse(out, sizeof(out));
  return make_buffer(env, (const unsigned char*)"", 0);
}

// ---- module init ---------------------------------------------------------
static napi_value init(napi_env env, napi_value exports) {
  napi_property_descriptor props[] = {
    {"scrypt", nullptr, scrypt_fn, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"aesGcmEncrypt", nullptr, aes_gcm_encrypt, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"aesGcmDecrypt", nullptr, aes_gcm_decrypt, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"hmacSha256", nullptr, hmac_sha256_fn, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"vaultEncrypt", nullptr, vault_encrypt, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"vaultDecrypt", nullptr, vault_decrypt, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"indexTag", nullptr, index_tag_fn, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"encryptIndexBlob", nullptr, encrypt_index_blob, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"decryptIndexBlob", nullptr, decrypt_index_blob, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"createCipher", nullptr, create_cipher_fn, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"cipherUpdate", nullptr, cipher_update_fn, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"cipherFinal", nullptr, cipher_final, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"createDecipher", nullptr, create_decipher_fn, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"decipherUpdate", nullptr, decipher_update_fn, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"decipherSetAuthTag", nullptr, decipher_set_tag, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"decipherFinal", nullptr, decipher_final, nullptr, nullptr, nullptr, napi_default, nullptr},
  };
  napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
  return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)

/* Native addon vector test: every native function vs Node crypto.
 * Run: node test-native-vectors.js   (plain node, from this dir)
 * Exit 0 = all pass. No secrets printed, only counts.
 */
'use strict';
const crypto = require('crypto');
const assert = require('assert');
const native = require('./build/Release/tvcrypto.node');

let pass = 0, fail = 0;
function check(name, fn) {
  try { fn(); pass++; console.log('PASS', name); }
  catch (e) { fail++; console.log('FAIL', name, '—', e.message); }
}

const rand = (n) => crypto.randomBytes(n);

check('scrypt N=32768 string password == node', () => {
  const salt = rand(16);
  const a = native.scrypt('Strong-Pass-123!', salt, 32768, 8, 1, 32);
  const b = crypto.scryptSync('Strong-Pass-123!', salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  assert.deepStrictEqual(a, b);
});
check('scrypt N=16384 Buffer password == node', () => {
  const salt = rand(16);
  const pw = Buffer.from('Legacy-Pass-123!', 'utf8');
  const a = native.scrypt(pw, salt, 16384, 8, 1, 32);
  const b = crypto.scryptSync(pw, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  assert.deepStrictEqual(a, b);
});
check('scrypt unicode password == node', () => {
  const salt = rand(16);
  const pw = 'pässwörd-ünïcode-ملف!';
  const a = native.scrypt(pw, salt, 32768, 8, 1, 32);
  const b = crypto.scryptSync(pw, salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  assert.deepStrictEqual(a, b);
});

check('aesGcmEncrypt one-shot == node (200 random cases incl. empty)', () => {
  for (let i = 0; i < 200; i++) {
    const key = rand(32), iv = rand(12);
    const len = [0, 1, 15, 16, 17, 100, 4097][i % 7];
    const pt = rand(len);
    const { ciphertext, tag } = native.aesGcmEncrypt(key, iv, pt);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    const expectCt = Buffer.concat([c.update(pt), c.final()]);
    assert.deepStrictEqual(ciphertext, expectCt, 'ct case ' + i);
    assert.deepStrictEqual(tag, c.getAuthTag(), 'tag case ' + i);
  }
});
check('aesGcmDecrypt one-shot == node + wrong tag throws', () => {
  for (let i = 0; i < 50; i++) {
    const key = rand(32), iv = rand(12), pt = rand(i * 37 % 5000);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const tag = c.getAuthTag();
    assert.deepStrictEqual(native.aesGcmDecrypt(key, iv, ct, tag), pt);
  }
  const key = rand(32), iv = rand(12);
  const badTag = rand(16);
  assert.throws(() => native.aesGcmDecrypt(key, iv, Buffer.from('x'), badTag));
});

check('hmacSha256 == node (100 cases)', () => {
  for (let i = 0; i < 100; i++) {
    const k = rand(32), d = rand(i * 13 % 300);
    assert.deepStrictEqual(native.hmacSha256(k, d), crypto.createHmac('sha256', k).update(d).digest());
  }
});

check('vaultEncrypt envelope decrypts with node crypto + vice versa', () => {
  const key = rand(32);
  const blob = native.vaultEncrypt(key, 'techvision-vault-check');
  assert.strictEqual(blob.length, 12 + 22 + 16); // iv + ct("techvision-vault-check"=22) + tag
  const iv = blob.subarray(0, 12), tag = blob.subarray(blob.length - 16), ct = blob.subarray(12, blob.length - 16);
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  assert.strictEqual(Buffer.concat([d.update(ct), d.final()]).toString('utf8'), 'techvision-vault-check');
  // node-made envelope decrypts natively
  const iv2 = rand(12);
  const c2 = crypto.createCipheriv('aes-256-gcm', key, iv2);
  const ct2 = Buffer.concat([c2.update('hello-vault', 'utf8'), c2.final()]);
  const blob2 = Buffer.concat([iv2, ct2, c2.getAuthTag()]);
  assert.strictEqual(native.vaultDecrypt(key, blob2), 'hello-vault');
  assert.throws(() => native.vaultDecrypt(key, Buffer.concat([iv2, ct2, rand(16)])));
  assert.throws(() => native.vaultDecrypt(key, Buffer.alloc(10)));
});

check('indexTag == node reimplementation v3 + v2', () => {
  const indexTagJs = (key, indexOffset, indexLen, indexBuf, version) => {
    const macKey = crypto.createHmac('sha256', key).update(version === 3 ? 'tvb-index-auth-v3' : 'tvb-index-auth-v2').digest();
    const h = crypto.createHmac('sha256', macKey);
    const head = Buffer.alloc(12);
    head.writeBigUInt64LE(BigInt(indexOffset), 0);
    head.writeUInt32LE(indexLen, 8);
    h.update(head); h.update(indexBuf);
    return h.digest();
  };
  for (const version of [2, 3]) {
    for (let i = 0; i < 20; i++) {
      const key = rand(32), buf = rand(i * 101 % 2000), off = 28 + i * 1000, len = buf.length;
      assert.deepStrictEqual(native.indexTag(key, off, len, buf, version), indexTagJs(key, off, len, buf, version));
    }
  }
});

check('encryptIndexBlob/decryptIndexBlob round-trip + node interop', () => {
  const key = rand(32);
  const plain = rand(5000);
  const blob = native.encryptIndexBlob(key, plain);
  assert.strictEqual(blob.length, 12 + 5000 + 16);
  assert.deepStrictEqual(native.decryptIndexBlob(key, blob), plain);
  // node-decrypts native blob
  const encKey = crypto.createHmac('sha256', key).update('tvb-index-enc-v3').digest();
  const iv = blob.subarray(0, 12), tag = blob.subarray(blob.length - 16), ct = blob.subarray(12, blob.length - 16);
  const d = crypto.createDecipheriv('aes-256-gcm', encKey, iv);
  d.setAuthTag(tag);
  assert.deepStrictEqual(Buffer.concat([d.update(ct), d.final()]), plain);
  // native decrypts node-made blob
  const iv2 = rand(12);
  const c2 = crypto.createCipheriv('aes-256-gcm', encKey, iv2);
  const ct2 = Buffer.concat([c2.update(plain), c2.final()]);
  assert.deepStrictEqual(native.decryptIndexBlob(key, Buffer.concat([iv2, ct2, c2.getAuthTag()])), plain);
  // tampered blob throws TVB_AUTH_FAILED
  const bad = Buffer.from(blob); bad[20] ^= 1;
  let err = null;
  try { native.decryptIndexBlob(key, bad); } catch (e) { err = e; }
  assert.ok(err && err.code === 'TVB_AUTH_FAILED');
});

check('streaming cipher == node cipher, 1-byte chunks + empty', () => {
  for (let t = 0; t < 30; t++) {
    const key = rand(32), iv = rand(12);
    const pt = rand(t * 997 % 20000);
    const chunk = [1, 7, 64, 4096][t % 4];
    const h = native.createCipher(key, iv);
    let ct = Buffer.alloc(0);
    for (let off = 0; off < pt.length; off += chunk) ct = Buffer.concat([ct, native.cipherUpdate(h, pt.subarray(off, off + chunk))]);
    const tag = native.cipherFinal(h);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    const expectCt = Buffer.concat([c.update(pt), c.final()]);
    assert.deepStrictEqual(ct, expectCt, 'stream ct trial ' + t);
    assert.deepStrictEqual(tag, c.getAuthTag(), 'stream tag trial ' + t);
  }
  // empty plaintext
  const key = rand(32), iv = rand(12);
  const h = native.createCipher(key, iv);
  assert.deepStrictEqual(native.cipherUpdate(h, Buffer.alloc(0)), Buffer.alloc(0));
  const tag = native.cipherFinal(h);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  c.final();
  assert.deepStrictEqual(tag, c.getAuthTag());
});

check('streaming decipher == node decipher, split tag + wrong tag throws', () => {
  for (let t = 0; t < 30; t++) {
    const key = rand(32), iv = rand(12);
    const pt = rand(t * 1231 % 15000);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const tag = c.getAuthTag();
    const h = native.createDecipher(key, iv);
    const chunk = [1, 13, 333, 8192][t % 4];
    let out = Buffer.alloc(0);
    for (let off = 0; off < ct.length; off += chunk) out = Buffer.concat([out, native.decipherUpdate(h, ct.subarray(off, off + chunk))]);
    native.decipherSetAuthTag(h, tag);
    native.decipherFinal(h);
    assert.deepStrictEqual(out, pt, 'stream decipher trial ' + t);
  }
  const key = rand(32), iv = rand(12);
  const h = native.createDecipher(key, iv);
  native.decipherUpdate(h, Buffer.from('abcd'));
  native.decipherSetAuthTag(h, rand(16));
  assert.throws(() => native.decipherFinal(h));
});

console.log(`\nVECTORS: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

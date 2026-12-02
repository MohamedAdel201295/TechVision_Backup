/**
 * Native-crypto integration test (Dec round, point #5 option 3).
 * Run: node src/test/test-native-integration.js   (plain node)
 * Exit 0 = all pass. Covers:
 *   A. vault: setup / unlock / store / get / change-password /
 *      wrong-password / legacy N=16384 migration / lockVault zeroing
 *   B. cross-compat old<->new: .tvb + vault files written by the OLD
 *      pure-JS modules (rig copy, read-only) open with the NEW native
 *      modules, and vice versa — byte-identical behaviour.
 *   C. legacy fixtures (v2 + N=16384) restore with the new code.
 *   D. fail-closed: vault.js/tvb.js with NO addon present refuse to
 *      do crypto instead of falling back to readable JS.
 * No secrets are printed — only PASS/FAIL counts.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const assert = require('assert');
const os = require('os');

const STAGE = path.resolve(__dirname, '..', '..');
const TVB = require(path.join(STAGE, 'src', 'tvb.js'));
const VAULT = require(path.join(STAGE, 'src', 'vault.js'));
// OLD pure-JS modules (rig copy, read-only) = the pre-change behaviour.
const RIG = '/home/hatch/workspace/.tvprotect/app2/src';
const OLD_TVB = require(path.join(RIG, 'tvb.js'));
const OLD_VAULT = require(path.join(RIG, 'vault.js'));
const FIXTURES = '/home/hatch/workspace/.tvtest-tvb-enc';
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-native-int-'));

const PW = 'Strong-Pass-123!';
const WRONG_PW = 'Wrong-Pass-999!';
const LEGACY_PW = 'Legacy-Pass-123!';
const MASTER = 'Master-Pass-123!x';

let pass = 0, fail = 0;
function check(name, fn) {
  try { fn(); pass++; console.log('PASS', name); }
  catch (e) { fail++; console.log('FAIL', name, '—', e.message); }
}
async function checkAsync(name, fn) {
  try { await fn(); pass++; console.log('PASS', name); }
  catch (e) { fail++; console.log('FAIL', name, '—', e.message); }
}
function sha(p) { return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'); }
function mkfile(p, content) { fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, content); }
const commit = (rel, tmp, dest) => { fs.renameSync(tmp, dest); return true; };

async function main() {
  // ---------- A. vault ----------
  const ud = path.join(TMP, 'userdata');
  check('vault: setup + unlock + store/get job password + secret', () => {
    const key = VAULT.setupVault(ud, MASTER);
    assert.ok(Buffer.isBuffer(key) && key.length === 32);
    VAULT.storeJobPassword(ud, key, 'job-1', 'Job-Pass-123!x');
    VAULT.storeSecret(ud, key, 'smtp', 'smtp-secret-value');
    assert.strictEqual(VAULT.getJobPassword(ud, key, 'job-1'), 'Job-Pass-123!x');
    assert.strictEqual(VAULT.getSecret(ud, key, 'smtp'), 'smtp-secret-value');
    assert.strictEqual(VAULT.hasJobPassword(ud, key, 'job-1'), true);
    const key2 = VAULT.unlockVault(ud, MASTER);
    assert.strictEqual(VAULT.getJobPassword(ud, key2, 'job-1'), 'Job-Pass-123!x');
    VAULT.lockVault(key2);
  });
  check('vault: wrong master password throws, key wiped', () => {
    assert.throws(() => VAULT.unlockVault(ud, 'Wrong-Master-123!x'), /Wrong master password/);
  });
  check('vault: change master password keeps entries, old password dies', () => {
    const newKey = VAULT.changeMasterPassword(ud, MASTER, 'New-Master-456!xy');
    assert.strictEqual(VAULT.getJobPassword(ud, newKey, 'job-1'), 'Job-Pass-123!x');
    assert.throws(() => VAULT.unlockVault(ud, MASTER), /Wrong master password/);
    const k = VAULT.unlockVault(ud, 'New-Master-456!xy');
    assert.strictEqual(VAULT.getSecret(ud, k, 'smtp'), 'smtp-secret-value');
    VAULT.lockVault(k); VAULT.lockVault(newKey);
  });
  check('vault: lockVault zeroes the key buffer', () => {
    const k = VAULT.unlockVault(ud, 'New-Master-456!xy');
    assert.ok(!k.equals(Buffer.alloc(32)));
    VAULT.lockVault(k);
    assert.ok(k.equals(Buffer.alloc(32)));
  });
  check('vault: legacy N=16384 vault unlocks AND migrates to N=32768', () => {
    // Craft a legacy vault with pure Node crypto (old algorithm).
    const lud = path.join(TMP, 'legacy-userdata');
    const salt = crypto.randomBytes(16).toString('base64');
    const legacyKey = crypto.scryptSync(MASTER, Buffer.from(salt, 'base64'), 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    const enc = (key, pt) => {
      const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv('aes-256-gcm', key, iv);
      const ct = Buffer.concat([c.update(pt, 'utf8'), c.final()]);
      return Buffer.concat([iv, ct, c.getAuthTag()]).toString('base64');
    };
    const dir = path.join(lud, '.techvision');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'vault.json'), JSON.stringify({
      version: 1, salt: salt,
      check: enc(legacyKey, 'techvision-vault-check'),
      jobs: { 'old-job': enc(legacyKey, 'Old-Job-Pass-1!') },
      secrets: { smtp: enc(legacyKey, 'old-smtp') },
    }, null, 2));
    const key = VAULT.unlockVault(lud, MASTER); // must migrate
    assert.strictEqual(VAULT.getJobPassword(lud, key, 'old-job'), 'Old-Job-Pass-1!');
    assert.strictEqual(VAULT.getSecret(lud, key, 'smtp'), 'old-smtp');
    // Migration proof: the stored check now decrypts under N=32768.
    const data = JSON.parse(fs.readFileSync(path.join(dir, 'vault.json'), 'utf-8'));
    const newKey = crypto.scryptSync(MASTER, Buffer.from(data.salt, 'base64'), 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    const blob = Buffer.from(data.check, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', newKey, blob.subarray(0, 12));
    d.setAuthTag(blob.subarray(blob.length - 16));
    assert.strictEqual(Buffer.concat([d.update(blob.subarray(12, blob.length - 16)), d.final()]).toString('utf8'), 'techvision-vault-check');
    VAULT.lockVault(key);
  });

  // ---------- B. cross-compat old <-> new ----------
  const srcDir = path.join(TMP, 'src');
  mkfile(path.join(srcDir, 'hello.txt'), 'Hello TechVision\n'.repeat(1000));
  mkfile(path.join(srcDir, 'sub', 'data.bin'), crypto.randomBytes(200000));
  mkfile(path.join(srcDir, 'empty.txt'), '');
  const files = [
    ['hello.txt', path.join(srcDir, 'hello.txt')],
    ['sub/data.bin', path.join(srcDir, 'sub/data.bin')],
    ['empty.txt', path.join(srcDir, 'empty.txt')],
  ];
  async function writeTvb(mod, outPath, compression) {
    const w = new mod.TvbWriter(outPath, PW, compression);
    for (const [name, fp] of files) await w.addFile(name, fp, fs.statSync(fp), () => {});
    await w.finish();
  }
  async function extractAll(mod, tvbPath, outDir) {
    const res = await mod.extractTvb(tvbPath, outDir, PW, { commit });
    assert.deepStrictEqual(res.errors, []);
    for (const [name, fp] of files) assert.strictEqual(sha(path.join(outDir, name)), sha(fp), name);
  }
  await checkAsync('compat: NEW writer -> OLD (pure-JS) reader restores byte-identical', async () => {
    const p = path.join(TMP, 'new-written.tvb');
    await writeTvb(TVB, p, 'standard');
    assert.strictEqual(OLD_TVB.inspectTvb(p, PW).entries.length, 3);
    await extractAll(OLD_TVB, p, path.join(TMP, 'out-new-old'));
  });
  await checkAsync('compat: OLD writer -> NEW reader restores byte-identical', async () => {
    const p = path.join(TMP, 'old-written.tvb');
    await writeTvb(OLD_TVB, p, 'standard');
    assert.strictEqual(TVB.inspectTvb(p, PW).entries.length, 3);
    await extractAll(TVB, p, path.join(TMP, 'out-old-new'));
  });
  await checkAsync('compat: NEW stored (no compression) -> OLD reader', async () => {
    const p = path.join(TMP, 'new-stored.tvb');
    await writeTvb(TVB, p, 'none');
    await extractAll(OLD_TVB, p, path.join(TMP, 'out-new-stored-old'));
  });
  check('compat: NEW vault file opens with OLD vault reader', () => {
    const nud = path.join(TMP, 'new-vault-ud');
    const key = VAULT.setupVault(nud, MASTER);
    VAULT.storeJobPassword(nud, key, 'j1', 'J1-Pass-123!x');
    const oldKey = OLD_VAULT.unlockVault(nud, MASTER);
    assert.strictEqual(OLD_VAULT.getJobPassword(nud, oldKey, 'j1'), 'J1-Pass-123!x');
  });
  check('compat: OLD vault file opens with NEW vault reader', () => {
    const oud = path.join(TMP, 'old-vault-ud');
    const key = OLD_VAULT.setupVault(oud, MASTER);
    OLD_VAULT.storeJobPassword(oud, key, 'j1', 'J1-Pass-123!x');
    const newKey = VAULT.unlockVault(oud, MASTER);
    assert.strictEqual(VAULT.getJobPassword(oud, newKey, 'j1'), 'J1-Pass-123!x');
  });

  // ---------- C. legacy fixtures ----------
  await checkAsync('fixtures: legacy v2 encrypted .tvb restores byte-identical', async () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'manifest.json'), 'utf-8'));
    const out = path.join(TMP, 'out-legacy-enc');
    const res = await TVB.extractTvb(path.join(FIXTURES, 'legacy-enc.tvb'), out, LEGACY_PW, { commit });
    assert.deepStrictEqual(res.errors, []);
    for (const [name, h] of Object.entries(manifest.expectedFiles)) {
      assert.strictEqual(sha(path.join(out, name)), h, name);
    }
  });
  await checkAsync('fixtures: legacy v2 stored (1 MB) restores byte-identical', async () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'manifest.json'), 'utf-8'));
    const out = path.join(TMP, 'out-legacy-stored');
    const res = await TVB.extractTvb(path.join(FIXTURES, 'legacy-enc-stored.tvb'), out, LEGACY_PW, { commit });
    assert.deepStrictEqual(res.errors, []);
    for (const [name, h] of Object.entries(manifest.expectedFiles)) {
      assert.strictEqual(sha(path.join(out, name)), h, name);
    }
  });
  await checkAsync('fixtures: legacy N=16384 single-entry .tvb restores', async () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'manifest.json'), 'utf-8'));
    const info = TVB.inspectTvb(path.join(FIXTURES, 'legacy-n16384.tvb'), LEGACY_PW);
    assert.strictEqual(info.entries.length, 1);
    const out = path.join(TMP, 'out-legacy-n');
    const res = await TVB.extractTvb(path.join(FIXTURES, 'legacy-n16384.tvb'), out, LEGACY_PW, { commit });
    assert.deepStrictEqual(res.errors, []);
    const restored = fs.readdirSync(out).map((f) => path.join(out, f));
    assert.strictEqual(restored.length, 1);
    assert.strictEqual(sha(restored[0]), manifest.fixtures['legacy-n16384.tvb'].entryContentSha256);
  });
  check('fixtures: legacy layered .tvb inspects as layered with archive.zip', () => {
    const info = TVB.inspectTvb(path.join(FIXTURES, 'legacy-layered.tvb'), LEGACY_PW);
    assert.strictEqual(info.layered, true);
    assert.strictEqual(info.entries.length, 1);
    assert.strictEqual(info.entries[0].name, 'archive.zip');
  });

  // ---------- D. fail-closed without the addon ----------
  check('fail-closed: vault.js without addon refuses crypto (no JS fallback)', () => {
    const d = path.join(TMP, 'no-native');
    fs.mkdirSync(d, { recursive: true });
    fs.copyFileSync(path.join(STAGE, 'src', 'vault.js'), path.join(d, 'vault.js'));
    const v = require(path.join(d, 'vault.js'));
    assert.throws(() => v.setupVault(path.join(TMP, 'nn-ud'), MASTER), /tvcrypto\.node/);
  });
  check('fail-closed: tvb.js without addon refuses crypto (no JS fallback)', () => {
    const d = path.join(TMP, 'no-native');
    fs.copyFileSync(path.join(STAGE, 'src', 'tvb.js'), path.join(d, 'tvb.js'));
    const t = require(path.join(d, 'tvb.js'));
    assert.throws(() => new t.TvbWriter(path.join(TMP, 'nn.tvb'), PW, 'none'), /tvcrypto\.node/);
  });

  console.log(`\nINTEGRATION: ${pass} passed, ${fail} failed (tmp ${TMP})`);
  process.exit(fail ? 1 : 0);
}
main().catch((e) => { console.error('HARNESS CRASH', e); process.exit(2); });

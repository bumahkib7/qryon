const assert = require('assert');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const fs = require('fs');
const https = require('https');
const os = require('os');
const path = require('path');
const { downloadFile, loadExpectedChecksum, verifyChecksum } = require('../install');

const good = Buffer.from('real archive');
const hash = crypto.createHash('sha256').update(good).digest('hex');

async function main() {
  verifyChecksum(good, hash, 'a.tar.gz');
  assert.throws(() => verifyChecksum(Buffer.from('real archivf'), hash, 'a.tar.gz'), { code: 'CHECKSUM_MISMATCH' });

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qryon-test-'));
  const file = path.join(dir, 'checksums.json');
  try {
    // Anything that cannot be verified must fail, never be skipped.
    assert.throws(() => loadExpectedChecksum('a.tar.gz', '1.0.0', file), /missing or unreadable/);
    fs.writeFileSync(file, JSON.stringify({ version: '1.0.0', sha256: { 'a.tar.gz': hash, 'bad.zip': 'abc' } }));
    assert.strictEqual(loadExpectedChecksum('a.tar.gz', '1.0.0', file), hash);
    assert.throws(() => loadExpectedChecksum('a.tar.gz', '1.0.1', file), /is for v1\.0\.0/);
    assert.throws(() => loadExpectedChecksum('b.tar.gz', '1.0.0', file), /no valid entry/);
    assert.throws(() => loadExpectedChecksum('bad.zip', '1.0.0', file), /no valid entry/);
  } finally {
    if (fs.existsSync(file)) fs.unlinkSync(file);
    fs.rmdirSync(dir);
  }

  await assert.rejects(downloadFile('http://example.com/a'), /insecure/);

  const realGet = https.get;
  const redirectTo = (location) => {
    https.get = (url, options, callback) => {
      process.nextTick(callback, { statusCode: 302, headers: { location }, resume() {} });
      return new EventEmitter();
    };
  };
  try {
    redirectTo('http://example.com/a');
    await assert.rejects(downloadFile('https://example.com/a'), /insecure/);
    redirectTo('https://example.com/loop');
    await assert.rejects(downloadFile('https://example.com/a'), /Too many redirects/);
  } finally {
    https.get = realGet;
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});

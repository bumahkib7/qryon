const assert = require('assert');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const fs = require('fs');
const https = require('https');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { downloadFile, extractZip, loadExpectedChecksum, verifyChecksum } = require('../install');

function testWindowsZipPaths() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qryon test-'));
  const dest = path.join(dir, "Sam's tools");
  const previousTemp = process.env.TEMP;
  try {
    fs.mkdirSync(dest);
    fs.writeFileSync(path.join(dir, 'sample.txt'), 'sample');
    execFileSync('powershell', [
      '-NoProfile', '-Command', 'Compress-Archive -LiteralPath sample.txt -DestinationPath sample.zip'
    ], { cwd: dir });
    // Brackets in the temporary archive path must not be treated as wildcards.
    process.env.TEMP = path.join(dir, 'temp[1]');
    fs.mkdirSync(process.env.TEMP);
    extractZip(fs.readFileSync(path.join(dir, 'sample.zip')), dest);
    assert.strictEqual(fs.readFileSync(path.join(dest, 'sample.txt'), 'utf8'), 'sample');
  } finally {
    if (previousTemp === undefined) delete process.env.TEMP;
    else process.env.TEMP = previousTemp;
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const good = Buffer.from('real archive');
const hash = crypto.createHash('sha256').update(good).digest('hex');

async function main() {
  if (process.platform === 'win32') testWindowsZipPaths();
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

// Records the SHA-256 of every release archive in checksums.json, which ships in
// the npm package and is what install.js checks downloads against.
//
//   node scripts/write-checksums.js <dir>    write checksums.json from <dir>
//   node scripts/write-checksums.js --check  fail unless it is ready to publish
//   node scripts/write-checksums.js --list   print the archive names

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { version } = require('../package.json');
const { loadExpectedChecksum } = require('../install');

const ARCHIVES = [
  'qryon-aarch64-apple-darwin.tar.gz',
  'qryon-aarch64-unknown-linux-gnu.tar.gz',
  'qryon-x86_64-apple-darwin.tar.gz',
  'qryon-x86_64-pc-windows-msvc.zip',
  'qryon-x86_64-unknown-linux-gnu.tar.gz',
];

const arg = process.argv[2];
if (arg === '--list') {
  console.log(ARCHIVES.join('\n'));
} else if (arg === '--check') {
  ARCHIVES.forEach((name) => loadExpectedChecksum(name, version));
  console.log(`checksums.json is ready for v${version}`);
} else if (arg) {
  const sha256 = {};
  for (const name of ARCHIVES) {
    const data = fs.readFileSync(path.join(arg, name));
    if (data.length === 0) throw new Error(`${name} is empty`);
    sha256[name] = crypto.createHash('sha256').update(data).digest('hex');
  }
  const out = path.join(__dirname, '..', 'checksums.json');
  fs.writeFileSync(out, JSON.stringify({ version, sha256 }, null, 2) + '\n');
  console.log(`Wrote checksums for v${version}`);
} else {
  console.error('Usage: write-checksums.js <dir> | --check | --list');
  process.exit(1);
}

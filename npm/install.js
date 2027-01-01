#!/usr/bin/env node

/**
 * Qryon npm package installer
 * Downloads the pre-built binary for the current platform on npm install
 */

const https = require('https');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const os = require('os');
const crypto = require('crypto');

const REPO = 'bumahkib7/qryon';
const BINARY_NAME = process.platform === 'win32' ? 'qryon.exe' : 'qryon';
const BIN_DIR = path.join(__dirname, 'bin');
const CHECKSUMS_FILE = path.join(__dirname, 'checksums.json');
const MAX_REDIRECTS = 5;

function getPlatform() {
  const platform = os.platform();
  const arch = os.arch();

  const platforms = {
    'darwin-x64': 'x86_64-apple-darwin',
    'darwin-arm64': 'aarch64-apple-darwin',
    'linux-x64': 'x86_64-unknown-linux-gnu',
    'linux-arm64': 'aarch64-unknown-linux-gnu',
    'win32-x64': 'x86_64-pc-windows-msvc',
  };

  const key = `${platform}-${arch}`;
  const target = platforms[key];

  if (!target) {
    throw new Error(`Unsupported platform: ${key}. Supported: ${Object.keys(platforms).join(', ')}`);
  }

  return { target, ext: platform === 'win32' ? 'zip' : 'tar.gz' };
}

function getVersion() {
  const packageJson = require('./package.json');
  return packageJson.version;
}

// The expected checksums ship inside this npm package. They are never fetched
// from the release, because whoever can replace a release file could replace a
// checksum stored beside it too.
function loadExpectedChecksum(fileName, version, checksumsFile = CHECKSUMS_FILE) {
  let checksums;
  try {
    checksums = JSON.parse(fs.readFileSync(checksumsFile, 'utf8'));
  } catch (error) {
    throw new Error(`Cannot verify the download, checksums.json is missing or unreadable: ${error.message}`);
  }
  if (checksums.version !== version) {
    throw new Error(`Cannot verify the download, checksums.json is for v${checksums.version}, not v${version}`);
  }
  const expected = checksums.sha256 && checksums.sha256[fileName];
  if (typeof expected !== 'string' || !/^[0-9a-f]{64}$/.test(expected)) {
    throw new Error(`Cannot verify the download, checksums.json has no valid entry for ${fileName}`);
  }
  return expected;
}

function verifyChecksum(buffer, expected, fileName) {
  const actual = crypto.createHash('sha256').update(buffer).digest('hex');
  if (actual !== expected) {
    const error = new Error(`${fileName} does not match its expected checksum`);
    error.code = 'CHECKSUM_MISMATCH';
    error.expected = expected;
    error.actual = actual;
    throw error;
  }
}

function downloadFile(url, redirectsLeft = MAX_REDIRECTS) {
  return new Promise((resolve, reject) => {
    if (!url.startsWith('https://')) {
      reject(new Error(`Refusing to download over an insecure connection: ${url}`));
      return;
    }

    https.get(url, { headers: { 'User-Agent': 'qryon-npm-installer' } }, (response) => {
      // Handle redirects
      if (response.statusCode >= 300 && response.statusCode < 400 && response.headers.location) {
        // Drain the redirect body, or its open socket stops the installer exiting.
        response.resume();
        if (redirectsLeft === 0) {
          reject(new Error('Too many redirects'));
          return;
        }
        const next = new URL(response.headers.location, url).href;
        downloadFile(next, redirectsLeft - 1).then(resolve, reject);
        return;
      }

      if (response.statusCode !== 200) {
        reject(new Error(`Failed to download: HTTP ${response.statusCode}`));
        return;
      }

      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve(Buffer.concat(chunks)));
      response.on('error', reject);
    }).on('error', reject);
  });
}

// Use a private directory, so another local user cannot swap the archive between
// the checksum check and the extraction.
function withTempFile(name, buffer, callback) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qryon-'));
  const tmpFile = path.join(tmpDir, name);
  try {
    fs.writeFileSync(tmpFile, buffer);
    callback(tmpFile);
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    fs.rmdirSync(tmpDir);
  }
}

function extractTarGz(buffer, destDir) {
  // Safe extraction using execFileSync with explicit arguments (no shell interpolation)
  withTempFile('qryon.tar.gz', buffer, (tmpFile) => {
    execFileSync('tar', ['-xzf', tmpFile, '-C', destDir], { stdio: 'pipe' });
  });
}

function extractZip(buffer, destDir) {
  withTempFile('qryon.zip', buffer, (tmpFile) => {
    if (process.platform === 'win32') {
      // Keep paths out of PowerShell source, including names like O'Brien.
      execFileSync('powershell', [
        '-NoProfile', '-NonInteractive', '-Command',
        'Expand-Archive -LiteralPath $env:QRYON_ARCHIVE -DestinationPath $env:QRYON_DEST -ErrorAction Stop'
      ], {
        stdio: 'pipe',
        env: { ...process.env, QRYON_ARCHIVE: tmpFile, QRYON_DEST: destDir },
      });
    } else {
      execFileSync('unzip', ['-o', tmpFile, '-d', destDir], { stdio: 'pipe' });
    }
  });
}

async function install() {
  console.log('Installing Qryon binary...');

  const { target, ext } = getPlatform();
  const version = getVersion();

  console.log(`  Platform: ${target}`);
  console.log(`  Version: v${version}`);

  const fileName = `qryon-${target}.${ext}`;
  const downloadUrl = `https://github.com/${REPO}/releases/download/v${version}/${fileName}`;
  console.log(`  Downloading from: ${downloadUrl}`);

  // Ensure bin directory exists
  if (!fs.existsSync(BIN_DIR)) {
    fs.mkdirSync(BIN_DIR, { recursive: true });
  }

  try {
    const expected = loadExpectedChecksum(fileName, version);
    const buffer = await downloadFile(downloadUrl);
    console.log(`  Downloaded ${(buffer.length / 1024 / 1024).toFixed(2)} MB`);

    // Must stay before extraction: nothing unverified may reach disk or run.
    verifyChecksum(buffer, expected, fileName);
    console.log('  Checksum verified');

    if (ext === 'zip') {
      extractZip(buffer, BIN_DIR);
    } else {
      extractTarGz(buffer, BIN_DIR);
    }

    const binaryPath = path.join(BIN_DIR, BINARY_NAME);

    // Make executable on Unix
    if (process.platform !== 'win32') {
      fs.chmodSync(binaryPath, 0o755);
    }

    // Verify installation
    if (fs.existsSync(binaryPath)) {
      console.log(`  Binary installed: ${binaryPath}`);
      console.log('  Qryon installed successfully!');
    } else {
      throw new Error(`Binary not found at ${binaryPath}`);
    }
  } catch (error) {
    if (error.code === 'CHECKSUM_MISMATCH') {
      console.error(`\nSECURITY: ${error.message}. Nothing was installed.`);
      console.error(`  Expected: ${error.expected}`);
      console.error(`  Got:      ${error.actual}`);
      console.error('\nThe download may be corrupted or tampered with. Try again. If it keeps');
      console.error(`happening, do not install Qryon another way. Report it: https://github.com/${REPO}/security`);
      process.exit(1);
    }
    console.error(`\nFailed to install pre-built binary: ${error.message}`);
    console.error('\nAlternative installation methods:');
    console.error('  1. cargo install rma-cli');
    console.error('  2. curl -fsSL https://raw.githubusercontent.com/bumahkib7/qryon/master/install.sh | bash');
    console.error('  3. brew install bumahkib7/tap/qryon (macOS)');
    process.exit(1);
  }
}

if (require.main === module) {
  install();
}

module.exports = { downloadFile, extractZip, loadExpectedChecksum, verifyChecksum };

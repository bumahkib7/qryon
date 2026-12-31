const assert = require('assert');
const { spawnSync } = require('child_process');
const { EventEmitter } = require('events');

// Run each case in a separate process because the wrapper calls process.exit().
if (process.argv[2]) {
  const [code, signal] = JSON.parse(process.argv[2]);
  require('fs').existsSync = () => true;
  require('child_process').spawn = () => {
    const child = new EventEmitter();
    process.nextTick(() => child.emit('close', code, signal));
    return child;
  };
  require('../bin/qryon-wrapper');
} else {
  for (const [code, signal, expected] of [[0, null, 0], [2, null, 2], [null, 'SIGTERM', 1]]) {
    const result = spawnSync(process.execPath, [__filename, JSON.stringify([code, signal])], {
      encoding: 'utf8',
    });
    assert.ifError(result.error);
    assert.strictEqual(result.stderr, '');
    assert.strictEqual(result.status, expected, `Unexpected exit status for ${signal || code}`);
  }
}

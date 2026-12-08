// CrossBench's own SSH keypair: generated once, stored in the data dir.
// Used whenever a host has auth='key' with no explicit key — and for the
// "push key" flow that authorizes targets from the web UI with one password.
const fs = require('node:fs');
const path = require('node:path');
const { utils } = require('ssh2');

const dataDir = process.env.CB_DATA_DIR || path.join(__dirname, 'data');
const KEY_FILE = path.join(dataDir, 'crossbench_ed25519');

let cached = null;

function serverKey() {
  if (cached) return cached;
  fs.mkdirSync(dataDir, { recursive: true });
  if (!fs.existsSync(KEY_FILE)) {
    const kp = utils.generateKeyPairSync('ed25519', { comment: 'crossbench' });
    fs.writeFileSync(KEY_FILE, kp.private, { mode: 0o600 });
    fs.writeFileSync(KEY_FILE + '.pub', kp.public + '\n');
  }
  cached = {
    private: fs.readFileSync(KEY_FILE, 'utf8'),
    public: fs.readFileSync(KEY_FILE + '.pub', 'utf8').trim(),
  };
  return cached;
}

module.exports = { serverKey };

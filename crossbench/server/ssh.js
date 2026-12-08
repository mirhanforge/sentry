// SSH helpers: connect, stream exec, capability detection.
const { Client } = require('ssh2');
const { serverKey } = require('./keys');

// overrides (e.g. {password, auth:'password'}) let us connect once with a
// one-time password (for the "push key" flow) without storing it long-term.
function connect(hostRow, overrides = {}) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    const auth = overrides.auth || hostRow.auth;
    const opts = {
      host: hostRow.hostname,
      port: hostRow.port || 22,
      username: hostRow.username,
      readyTimeout: 15000,
      keepaliveInterval: 8000,
      keepaliveCountMax: 5,
      algorithms: {
        // Keep broad compatibility with older firmware (some switches/old Proxmox).
        serverHostKey: ['ssh-ed25519', 'rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ssh-dss'],
      },
    };
    if (auth === 'password') {
      opts.password = overrides.password ?? hostRow.password ?? '';
      opts.tryKeyboard = true;
    } else {
      if (hostRow.key_pem) {
        opts.privateKey = hostRow.key_pem;
      } else if (hostRow.key_path) {
        const fs = require('node:fs');
        const os = require('node:os');
        let kp = hostRow.key_path;
        if (kp.startsWith('~/') || kp === '~') kp = kp.replace('~', os.homedir());
        try {
          opts.privateKey = fs.readFileSync(kp, 'utf8');
        } catch (e) {
          reject(new Error(`Cannot read key file '${kp}': ${e.message}`));
          return;
        }
      } else {
        // no explicit key: use CrossBench's own keypair (push it with "Install key")
        opts.privateKey = serverKey().private;
      }
    }
    const timer = setTimeout(() => { conn.end(); reject(new Error('SSH connection timeout')); }, 20000);
    conn.once('ready', () => { clearTimeout(timer); resolve(conn); });
    conn.once('error', (e) => { clearTimeout(timer); reject(e); });
    conn.connect(opts);
  });
}

// Run a command, stream chunks to onData, resolve with { output, code }.
// opts.stdin: string written to stdin then closed (e.g. sudo -S password).
// opts.pty: request a terminal (needed on targets with sudo 'requiretty').
// opts.autoRespond: {pattern, reply} — when output matches pattern, write reply once.
function exec(conn, cmd, { onData, timeoutMs = 180000, stdin, pty, autoRespond } = {}) {
  return new Promise((resolve, reject) => {
    conn.exec(cmd, pty ? { pty: true } : {}, (err, stream) => {
      if (err) return reject(err);
      let output = '';
      let killed = false;
      let responded = false;
      const timer = setTimeout(() => { killed = true; stream.close(); }, timeoutMs);
      const onData_ = (chunk) => {
        const s = chunk.toString('utf8');
        output += s;
        if (autoRespond && !responded && autoRespond.pattern.test(s)) {
          responded = true;
          // pty line discipline needs CR-LF; \r is Enter
          let reply = autoRespond.reply;
          if (pty) reply = reply.replace(/\r?\n$/, '\r\n');
          try { stream.write(reply); } catch { /* ignore */ }
        }
        if (onData) {
          for (const line of s.split('\n')) if (line.trim()) onData(line);
        }
      };
      stream.on('data', onData_);
      if (stream.stderr) stream.stderr.on('data', onData_);
      stream.on('close', (code) => {
        clearTimeout(timer);
        if (killed) return reject(new Error(`command timed out after ${Math.round(timeoutMs / 1000)}s`));
        resolve({ output, code: code == null ? 0 : code });
      });
      stream.on('error', (e) => { clearTimeout(timer); reject(e); });
      if (stdin != null) { try { stream.end(stdin); } catch { /* ignore */ } }
    });
  });
}

// Detect OS + available tools in one round trip.
async function detectCapabilities(conn) {
  const out = await exec(conn, [
    `uname -s;`,
    `for c in sysbench fio iperf3 nvidia-smi gpu-burn openssl curl wget python3 dd sha256sum; do command -v $c >/dev/null 2>&1 && echo CAP:$c; done;`,
    `[ -d /dev/shm ] && echo CAP:dev_shm;`,
    `[ -e /proc/stat ] && echo CAP:procfs;`,
  ].join(' '), { timeoutMs: 20000 });
  const lines = out.output.split('\n').map((l) => l.trim()).filter(Boolean);
  const os = (lines[0] || 'unknown').toLowerCase();
  const caps = {};
  for (const l of lines) if (l.startsWith('CAP:')) caps[l.slice(4)] = true;
  return { os, caps };
}

module.exports = { connect, exec, detectCapabilities };

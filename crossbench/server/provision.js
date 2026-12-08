// Auto-provisioning + privilege handling: detect the target's package manager,
// install missing benchmark tools, push the CrossBench SSH key, and run
// privileged commands using root, passwordless sudo, or a stored sudo password
// (fed through stdin via `sudo -S` — never placed on the command line).
const { serverKey } = require('./keys');

// tool -> package name per package manager
const PKG = {
  sysbench: { apt: 'sysbench', dnf: 'sysbench', yum: 'sysbench', zypper: 'sysbench', pacman: 'sysbench', apk: 'sysbench', opkg: 'sysbench', pkg: 'sysbench' },
  fio:      { apt: 'fio',      dnf: 'fio',      yum: 'fio',      zypper: 'fio',      pacman: 'fio',      apk: 'fio',      opkg: 'fio',      pkg: 'fio' },
  iperf3:   { apt: 'iperf3',   dnf: 'iperf3',   yum: 'iperf3',   zypper: 'iperf3',   pacman: 'iperf3',   apk: 'iperf3',   opkg: 'iperf3',   pkg: 'iperf3' },
  openssl:  { apt: 'openssl',  dnf: 'openssl',  yum: 'openssl',  zypper: 'openssl',  pacman: 'openssl',  apk: 'openssl',  opkg: 'openssl',  pkg: 'openssl' },
  curl:     { apt: 'curl',     dnf: 'curl',     yum: 'curl',     zypper: 'curl',     pacman: 'curl',     apk: 'curl',     opkg: 'curl',     pkg: 'curl' },
  wget:     { apt: 'wget',     dnf: 'wget',     yum: 'wget',     zypper: 'wget',     pacman: 'wget',     apk: 'wget',     opkg: 'wget',     pkg: 'wget' },
  nmap:     { apt: 'nmap',     dnf: 'nmap',     yum: 'nmap',     zypper: 'nmap',     pacman: 'nmap',     apk: 'nmap',     opkg: 'nmap',     pkg: 'nmap' },
};

// build prerequisites for compiling gpu-burn on the target
const GPU_BURN_PREREQ = {
  apt: ['git', 'build-essential'],
  dnf: ['git', 'gcc-c++', 'make'],
  yum: ['git', 'gcc-c++', 'make'],
  zypper: ['git', 'gcc-c++', 'make'],
  pacman: ['git', 'base-devel'],
  apk: ['git', 'build-base'],
  pkg: ['git'],
};

// which tool each benchmark prefers (auto-provision targets these)
const REQUIRED = {
  cpu: ['sysbench'],
  memory: ['sysbench'],
  disk: ['fio'],
  network: ['iperf3'],
  gpu: ['gpu-burn'],
};

function recommendedTools(caps) {
  const tools = ['sysbench', 'fio', 'iperf3', 'curl', 'wget'];
  if (caps['nvidia-smi']) tools.push('gpu-burn');
  return tools;
}

function q(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

// Detect package manager + privileges in one round trip. hostRow supplies the sudo password.
async function detectFacts(ssh, conn, hostRow = {}) {
  const { output } = await ssh.exec(conn, [
    `echo UID:$(id -u);`,
    `for m in apt-get dnf yum zypper pacman apk opkg pkg; do command -v $m >/dev/null 2>&1 && echo PM:$m; done;`,
    `command -v sudo >/dev/null 2>&1 && echo SUDO:1;`,
    `sudo -n true >/dev/null 2>&1 && echo SUDON:1;`,
  ].join(' '), { timeoutMs: 20000 });
  const facts = { uid: -1, pm: null, sudo: false, sudoNonInteractive: false, sudoPassword: hostRow.sudo_password || null };
  for (const l of output.split('\n')) {
    const t = l.trim();
    if (t.startsWith('UID:')) facts.uid = parseInt(t.slice(4), 10);
    else if (t.startsWith('PM:')) facts.pm = facts.pm || mapPm(t.slice(3));
    else if (t === 'SUDO:1') facts.sudo = true;
    else if (t === 'SUDON:1') facts.sudoNonInteractive = true;
  }
  facts.isRoot = facts.uid === 0;
  facts.canInstall = !!facts.pm && (facts.isRoot || facts.sudoNonInteractive || (facts.sudo && !!facts.sudoPassword));
  return facts;
}

function mapPm(name) {
  return { 'apt-get': 'apt', dnf: 'dnf', yum: 'yum', zypper: 'zypper', pacman: 'pacman', apk: 'apk', opkg: 'opkg', pkg: 'pkg' }[name] || null;
}

const PRIV_ERR = 'target user cannot run privileged commands — needs root, passwordless sudo, ' +
  'or a sudo password (set it on the Systems tab → Sudo)';

// Wrap a shell command so it runs with privileges, choosing the mechanism:
// root | passwordless sudo | sudo password via stdin (never visible in ps).
function buildPrivCmd(facts, inner) {
  if (facts.isRoot) return { cmd: inner };
  if (!facts.sudo) throw new Error(PRIV_ERR);
  if (!facts.sudoPassword && facts.sudoNonInteractive) {
    return { cmd: `sudo -n sh -c ${q(inner)}` };
  }
  if (facts.sudoPassword) {
    return { cmd: `sudo -S -p '' sh -c ${q(inner)}`, stdin: facts.sudoPassword + '\n' };
  }
  if (facts.sudoNonInteractive) return { cmd: `sudo -n sh -c ${q(inner)}` };
  throw new Error(PRIV_ERR);
}

// exec with privileges; retries with a pty for targets whose sudo requires a tty.
async function execPriv(ssh, conn, facts, inner, opts = {}) {
  if (facts.isRoot) return ssh.exec(conn, inner, opts);
  const p = buildPrivCmd(facts, inner);
  const r = await ssh.exec(conn, p.cmd, { ...opts, stdin: p.stdin });
  if (facts.sudoPassword && /terminal is required|tty is required|sudo: a terminal/i.test(r.output)) {
    return ssh.exec(conn, `sudo sh -c ${q(inner)}`, {
      ...opts,
      pty: true,
      autoRespond: { pattern: /password/i, reply: facts.sudoPassword + '\n' },
    });
  }
  return r;
}

// package-install command (no sudo wrapping — execPriv adds it as needed)
function installCmd(facts, pkgs) {
  const p = pkgs.join(' ');
  const cmds = {
    apt: `env DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1; env DEBIAN_FRONTEND=noninteractive apt-get install -y ${p}`,
    dnf: `dnf install -y ${p}`,
    yum: `yum install -y ${p}`,
    zypper: `zypper --non-interactive install ${p}`,
    pacman: `pacman -Sy --noconfirm ${p}`,
    apk: `apk add --no-cache ${p}`,
    opkg: `opkg update >/dev/null 2>&1; opkg install ${p}`,
    pkg: `pkg install -y ${p}`,
  };
  return cmds[facts.pm];
}

// Install a list of tools (names from PKG / 'gpu-burn') on an open connection.
// Returns { installed, failed, notes }.
async function installTools(ssh, conn, facts, tools, { onLog, caps } = {}) {
  const log = (l) => onLog && onLog(l);
  const installed = [];
  const failed = [];
  const notes = [];

  const pkgTools = tools.filter((t) => PKG[t]);
  const missing = pkgTools.filter((t) => !caps || !caps[t]);
  const pkgs = [...new Set(missing.map((t) => PKG[t][facts.pm]))].filter(Boolean);

  if (pkgs.length) {
    if (!facts.canInstall) {
      log(`✖ cannot install: ${PRIV_ERR}`);
      notes.push('needs privileges — set a sudo password or use root');
      failed.push(...missing);
    } else {
      log(`▶ ${facts.pm}: installing ${pkgs.join(' ')}${facts.isRoot ? '' : facts.sudoPassword ? ' (sudo)' : ' (sudo -n)'}`);
      try {
        const res = await execPriv(ssh, conn, facts, installCmd(facts, pkgs), {
          onData: (l) => log(`   ${l}`),
          timeoutMs: 300000,
        });
        if (res.code === 0) installed.push(...missing);
        else {
          log(`✖ ${facts.pm} exited with code ${res.code}${/incorrect password|sorry, try again/i.test(res.output) ? ' (sudo password incorrect?)' : ''}`);
          failed.push(...missing);
        }
      } catch (e) {
        log(`✖ ${e.message}`);
        failed.push(...missing);
      }
    }
  }

  if (tools.includes('gpu-burn')) {
    if (!facts.canInstall) {
      notes.push('gpu-burn needs privileges — set a sudo password or use root');
      failed.push('gpu-burn');
    } else {
      log('▶ building gpu-burn on target (requires CUDA toolkit / nvcc)');
      const prereq = installCmd(facts, GPU_BURN_PREREQ[facts.pm] || []);
      const inner =
        `command -v nvidia-smi >/dev/null || { echo 'no NVIDIA GPU detected (nvidia-smi missing)'; exit 4; } ` +
        `command -v nvcc >/dev/null || { echo 'nvcc not found — install the CUDA toolkit (apt: nvidia-cuda-toolkit, dnf: cuda-toolkit) then retry'; exit 3; } ` +
        `${prereq} >/dev/null 2>&1 || true; ` +
        `mkdir -p /opt/crossbench && cd /opt/crossbench && ` +
        `{ [ -d gpu-burn/.git ] || git clone --depth 1 https://github.com/wilicc/gpu-burn >/dev/null 2>&1; } && ` +
        `make -C gpu-burn >/dev/null && cp -f gpu-burn/gpu-burn /usr/local/bin/ && echo GPU_BURN_OK`;
      try {
        const res = await execPriv(ssh, conn, facts, inner, { onData: (l) => log(`   ${l}`), timeoutMs: 600000 });
        if (res.output.includes('GPU_BURN_OK')) installed.push('gpu-burn');
        else { failed.push('gpu-burn'); notes.push(res.output.trim().slice(0, 300)); }
      } catch (e) { failed.push('gpu-burn'); log(`✖ gpu-burn: ${e.message}`); }
    }
  }

  return { installed, failed, notes };
}

// Append the CrossBench public key to the target's authorized_keys.
async function installKey(ssh, conn, { onLog } = {}) {
  const pub = serverKey().public;
  const log = (l) => onLog && onLog(l);
  const cmd = `mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && grep -qxF '${pub}' ~/.ssh/authorized_keys || echo '${pub}' >> ~/.ssh/authorized_keys; echo KEY_DONE`;
  const res = await ssh.exec(conn, cmd, { onData: (l) => log(`   ${l}`), timeoutMs: 20000 });
  if (!res.output.includes('KEY_DONE')) throw new Error('authorized_keys update failed: ' + res.output.trim().slice(0, 200));
  return pub;
}

module.exports = {
  PKG, REQUIRED, recommendedTools, detectFacts, installTools, installKey,
  installCmd, buildPrivCmd, execPriv, q, PRIV_ERR,
};

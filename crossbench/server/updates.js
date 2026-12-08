// Update manager: checks for system package updates and Docker image updates
// on each host, and can apply them remotely (apt/dnf/pacman/apk/opkg/pkg/zypper,
// docker compose projects or plain containers with config backup).
// Privileged steps use root, passwordless sudo, or the host's sudo password.
const { stmt, getSetting } = require('./db');
const ssh = require('./ssh');
const provision = require('./provision');
const bus = require('./bus');

const active = new Set(); // hostIds with an in-flight check/apply
const q = provision.q;

// ---------- system package updates ----------
async function checkSystem(conn, facts) {
  if (!facts.pm) return null;
  const inner = systemCheckInner(facts);
  // privileged when possible (refreshes lists); otherwise best-effort unprivileged
  let res;
  try {
    res = (facts.isRoot || facts.sudo)
      ? await provision.execPriv(ssh, conn, facts, inner, { timeoutMs: 120000 })
      : await ssh.exec(conn, inner, { timeoutMs: 60000 });
  } catch {
    res = await ssh.exec(conn, inner, { timeoutMs: 60000 }).catch(() => ({ output: '' }));
  }
  const packages = parseSystemOutput(facts.pm, res.output);
  return { pm: facts.pm, count: packages.length, packages };
}

function systemCheckInner(facts) {
  switch (facts.pm) {
    case 'apt': return `apt-get update -y >/dev/null 2>&1 || true; apt list --upgradable 2>/dev/null | tail -n +2`;
    case 'dnf': return `dnf check-update -q 2>/dev/null || true`;
    case 'yum': return `yum check-update -q 2>/dev/null || true`;
    case 'zypper': return `zypper --non-interactive -q lu 2>/dev/null | grep -- '->' || true`;
    case 'pacman': return `checkupdates 2>/dev/null || pacman -Qu 2>/dev/null || true`;
    case 'apk': return `apk update >/dev/null 2>&1 || true; apk version -l '<' 2>/dev/null | tail -n +2`;
    case 'opkg': return `opkg list-upgradable 2>/dev/null || true`;
    case 'pkg': return `pkg version -v -l '<' 2>/dev/null | grep '<' || true`;
    default: return 'true';
  }
}

function parseSystemOutput(pm, out) {
  const pkgs = [];
  for (const raw of out.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    let m;
    if (pm === 'apt' && (m = line.match(/^(\S+?)\/\S+\s+(\S+)\s+\S+\s+\[upgradable from:\s*(.+?)\]/)))
      pkgs.push({ name: m[1], from: m[3], to: m[2] });
    else if ((pm === 'dnf' || pm === 'yum') && (m = line.match(/^(\S+\.\S+)\s+([^\s]+)\s+\S+$/)))
      pkgs.push({ name: m[1], from: '', to: m[2] });
    else if (pm === 'zypper' && (m = line.match(/\|\s*v\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|.*?->\s*\|\s*([^|]+?)\s*\|/)))
      pkgs.push({ name: m[1], from: m[2], to: m[3] });
    else if (pm === 'pacman' && (m = line.match(/^(\S+)\s+(\S+)\s*(?:->\s+(\S+))?$/)))
      pkgs.push({ name: m[1], from: m[2], to: m[3] || m[2] });
    else if (pm === 'apk' && (m = line.match(/^(\S+)\s+(\S+)\s*<\s*(\S+)$/)))
      pkgs.push({ name: m[1], from: m[2], to: m[3] });
    else if (pm === 'opkg' && (m = line.match(/^(\S+)\s+-\s+(\S+)\s+-\s+(\S+)$/)))
      pkgs.push({ name: m[1], from: m[2], to: m[3] });
    else if (pm === 'pkg' && (m = line.match(/^(\S+)\s+(\S+)\s+<\s+(\S+)/)))
      pkgs.push({ name: m[1], from: m[2], to: m[3] });
  }
  return pkgs.slice(0, 200);
}

// upgrade command (no sudo wrapping — execPriv handles privileges)
function upgradeInner(facts) {
  switch (facts.pm) {
    case 'apt': return `env DEBIAN_FRONTEND=noninteractive apt-get update -y && env DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold`;
    case 'dnf': return `dnf upgrade -y`;
    case 'yum': return `yum update -y`;
    case 'zypper': return `zypper --non-interactive update`;
    case 'pacman': return `pacman -Syu --noconfirm`;
    case 'apk': return `apk update && apk upgrade`;
    case 'opkg': return `opkg update && opkg upgrade $(opkg list-upgradable | cut -d' ' -f1) 2>/dev/null || opkg upgrade`;
    case 'pkg': return `pkg upgrade -y`;
    default: throw new Error(`no updater known for package manager '${facts.pm}'`);
  }
}

async function applySystem(conn, facts, { onLog, reboot } = {}) {
  const log = (l) => onLog && onLog(l);
  log(`▶ system update via ${facts.pm}${facts.isRoot ? '' : ' (sudo)'}`);
  const res = await provision.execPriv(ssh, conn, facts, upgradeInner(facts), {
    onData: (l) => log(`   ${l}`),
    timeoutMs: 3600000, // 1h — full upgrades can be long
  });
  if (res.code !== 0) {
    const hint = /incorrect password|sorry, try again|not in the sudoers/i.test(res.output) ? ' (sudo problem — wrong password or user lacks sudo rights)' : '';
    throw new Error(`${facts.pm} exited with code ${res.code}${hint}`);
  }
  log('✔ system update finished');
  if (reboot) {
    log('▶ rebooting target');
    try { await provision.execPriv(ssh, conn, facts, 'reboot', { timeoutMs: 10000 }); } catch { /* connection drops on reboot */ }
    log('✔ reboot issued');
  }
}

// ---------- docker image updates ----------
const DOCKER_SCAN_CMD =
  `docker ps -a --format '{{.Names}}|{{.Image}}|{{.State}}' | while IFS='|' read n img st; do
     rd=$(docker image inspect --format '{{join .RepoDigests ","}}' "$img" 2>/dev/null)
     md=$(docker manifest inspect --verbose "$img" 2>/dev/null | tr -d ' \\n' | grep -o '"[^"]*":"sha256:[0-9a-f]\\{16\\}[0-9a-f]*"' | grep -o 'sha256:[0-9a-f]*' | head -1)
     proj=$(docker inspect --format "{{index .Config.Labels \\"com.docker.compose.project\\"}}" "$n" 2>/dev/null)
     svc=$(docker inspect --format "{{index .Config.Labels \\"com.docker.compose.service\\"}}" "$n" 2>/dev/null)
     pdir=$(docker inspect --format "{{index .Config.Labels \\"com.docker.compose.project.working_dir\\"}}" "$n" 2>/dev/null)
     echo "CB|$n|$img|$st|$rd|$md|$proj|$svc|$pdir"
   done`;

async function checkDocker(conn, facts) {
  const probe = await ssh.exec(conn, `command -v docker >/dev/null 2>&1 && echo HAVE_DOCKER`, { timeoutMs: 15000 });
  if (!probe.output.includes('HAVE_DOCKER')) return null;

  // permission check (non-root users often can't reach the docker socket)
  let usePriv = facts.isRoot;
  if (!facts.isRoot) {
    const perm = await ssh.exec(conn, `docker ps -q 2>&1 | head -2`, { timeoutMs: 20000 });
    if (/permission denied/i.test(perm.output)) {
      if (!facts.sudo) return { present: true, needPriv: true, containers: [] };
      usePriv = true;
    }
  }
  const scan = usePriv
    ? await provision.execPriv(ssh, conn, facts, DOCKER_SCAN_CMD, { timeoutMs: 180000 }).catch(() => ({ output: '' }))
    : await ssh.exec(conn, DOCKER_SCAN_CMD, { timeoutMs: 180000 }).catch(() => ({ output: '' }));

  const containers = [];
  for (const line of scan.output.split('\n')) {
    if (!line.startsWith('CB|')) continue;
    const [, name, image, state, repoDigests, manifestDigest, proj, svc, pdir] = line.split('|');
    const local = repoDigests.split(',').map((d) => (d.split('@')[1] || '')).filter(Boolean);
    let status = 'unknown', localShort = local[0]?.slice(7, 15) || '', latestShort = (manifestDigest || '').slice(7, 15);
    if (manifestDigest && local.length) status = local.includes(manifestDigest) ? 'latest' : 'update';
    containers.push({
      name, image, state, status, localShort, latestShort,
      compose: proj || '', service: svc || '', projectDir: pdir || '',
    });
  }
  return { present: true, containers };
}

async function applyContainer(conn, facts, container, { onLog, pullOnly } = {}) {
  const log = (l) => onLog && onLog(l);
  const dk = (cmd, opts) => provision.execPriv(ssh, conn, facts, cmd, opts);
  const name = container.name;

  if (pullOnly) {
    log(`▶ docker pull ${container.image}`);
    const r = await dk(`docker pull ${q(container.image)}`, { onData: (l) => log(`   ${l}`), timeoutMs: 1800000 });
    if (r.code !== 0) throw new Error('pull failed');
    log('✔ pulled — restart the container to run the new image');
    return;
  }

  // Compose-managed containers: let compose do a safe recreate.
  if (container.compose) {
    const dir = container.projectDir ? `cd ${q(container.projectDir)} && ` : '';
    const svc = container.service || name;
    log(`▶ docker compose update (project: ${container.compose}, service: ${svc})`);
    let r = await dk(`${dir}docker compose pull ${q(svc)} && ${dir}docker compose up -d ${q(svc)}`, {
      onData: (l) => log(`   ${l}`), timeoutMs: 1800000,
    });
    if (r.code !== 0) {
      r = await dk(`docker compose -p ${q(container.compose)} pull ${q(svc)} && docker compose -p ${q(container.compose)} up -d ${q(svc)}`, {
        onData: (l) => log(`   ${l}`), timeoutMs: 1800000,
      });
    }
    if (r.code !== 0) throw new Error('docker compose update failed');
    log(`✔ ${name} updated via compose`);
    return;
  }

  // Plain containers: pull, backup inspect JSON, recreate from the captured config.
  log(`▶ updating ${name} (${container.image})`);
  const insp = await dk(`docker inspect ${q(name)}`, { timeoutMs: 30000 });
  if (insp.code !== 0) throw new Error(`cannot inspect ${name}`);
  const start = insp.output.indexOf('[');
  let info;
  try { info = JSON.parse(insp.output.slice(start))[0]; } catch { throw new Error('failed to parse docker inspect output'); }

  const backupPath = `/tmp/crossbench_backup_${name}.json`;
  await dk(`cat > ${q(backupPath)} <<'CBEOF'\n${JSON.stringify(info)}\nCBEOF`, { timeoutMs: 20000 });
  log(`   config backed up on target at ${backupPath}`);

  const pulled = await dk(`docker pull ${q(info.Config.Image)}`, { onData: (l) => log(`   ${l}`), timeoutMs: 1800000 });
  if (pulled.code !== 0) throw new Error('pull failed — aborting before touching the running container');

  let imgInfo = null;
  try {
    const i = await dk(`docker inspect ${q(info.Config.Image)}`, { timeoutMs: 30000 });
    imgInfo = JSON.parse(i.output.slice(i.output.indexOf('[')))[0];
  } catch { /* optional */ }

  const runCmd = buildRunCommand(info, imgInfo);
  log(`   recreate: ${runCmd.slice(0, 400)}${runCmd.length > 400 ? '…' : ''}`);
  await dk(`docker stop ${q(name)} && docker rm ${q(name)}`, { onData: (l) => log(`   ${l}`), timeoutMs: 120000 });
  const up = await dk(runCmd, { onData: (l) => log(`   ${l}`), timeoutMs: 180000 });
  if (up.code !== 0) {
    log(`✖ recreate failed (${up.output.trim().slice(0, 300)}). Your container config is backed up at ${backupPath}.`);
    throw new Error('container recreate failed — config backed up on target, nothing else was removed');
  }
  log(`✔ ${name} updated and restarted`);
}

// Rebuild a docker run command from the container's inspect config (runlike).
function buildRunCommand(info, imgInfo) {
  const c = info.Config || {}, h = info.HostConfig || {};
  const ic = (imgInfo && imgInfo.Config) || {};
  const name = (info.Name || '').replace(/^\//, '');
  const args = ['docker run -d', `--name ${q(name)}`];

  const rp = h.RestartPolicy || {};
  if (rp.Name && rp.Name !== 'default') {
    args.push(`--restart ${q(rp.Name + (rp.Name === 'on-failure' && rp.MaximumRetryCount ? `:${rp.MaximumRetryCount}` : ''))}`);
  }
  if (h.NetworkMode && !['default', 'bridge', ''].includes(h.NetworkMode)) args.push(`--network ${q(h.NetworkMode)}`);
  if (c.Hostname) args.push(`--hostname ${q(c.Hostname)}`);
  if (h.Privileged) args.push('--privileged');
  for (const v of h.CapAdd || []) args.push(`--cap-add ${q(v)}`);
  for (const v of h.SecurityOpt || []) args.push(`--security-opt ${q(v)}`);
  for (const d of h.Devices || []) args.push(`--device ${q(`${d.PathOnHost}:${d.PathInContainer}${d.CGroupPermissions ? ':' + d.CGroupPermissions : ''}`)}`);
  for (const eh of h.ExtraHosts || []) args.push(`--add-host ${q(eh)}`);
  for (const e of c.Env || []) args.push(`-e ${q(e)}`);
  for (const b of h.Binds || []) args.push(`-v ${q(b)}`);
  for (const [internal, binds] of Object.entries(h.PortBindings || {})) {
    for (const b of binds || []) {
      const hostPart = b.HostIp ? `${b.HostIp}:${b.HostPort}` : b.HostPort;
      args.push(`-p ${q(`${hostPart}:${internal}`)}`);
    }
  }
  if (h.Memory) args.push(`--memory ${h.Memory}`);
  if (h.ShmSize && h.ShmSize !== 67108864) args.push(`--shm-size ${h.ShmSize}`);
  if (h.CpuShares && h.CpuShares !== 1024) args.push(`--cpu-shares ${h.CpuShares}`);
  for (const d of h.Dns || []) args.push(`--dns ${q(d)}`);
  if (c.Tty) args.push('-t');
  if (c.OpenStdin) args.push('-i');
  if (c.WorkingDir) args.push(`-w ${q(c.WorkingDir)}`);
  if (c.User) args.push(`--user ${q(c.User)}`);
  args.push(q(c.Image));

  // Only override entrypoint/cmd when they differ from the image defaults.
  if (c.Entrypoint && c.Entrypoint.length && ic.Entrypoint !== undefined &&
      JSON.stringify(c.Entrypoint) !== JSON.stringify(ic.Entrypoint)) {
    args.push(`--entrypoint ${q(c.Entrypoint[0])}`);
    if (c.Entrypoint.length > 1 && (!c.Cmd || !c.Cmd.length)) args.push(...c.Entrypoint.slice(1).map(q));
  }
  if (c.Cmd && c.Cmd.length && ic.Cmd !== undefined &&
      JSON.stringify(c.Cmd) !== JSON.stringify(ic.Cmd)) {
    args.push(...c.Cmd.map(q));
  }
  return args.join(' ');
}

// ---------- orchestrated check + persistence ----------
function saveStatus(hostId, system, docker, error) {
  stmt.updateUpsert.run(hostId, new Date().toISOString().replace('T', ' ').slice(0, 19),
    system ? JSON.stringify(system) : null, docker ? JSON.stringify(docker) : null, error || null);
}

async function checkHost(hostRow, { onLog } = {}) {
  if (active.has(hostRow.id)) return null;
  active.add(hostRow.id);
  const log = (l) => { if (onLog) onLog(l); bus.broadcast({ type: 'upd.log', hostId: hostRow.id, line: l }); };
  bus.broadcast({ type: 'upd.check', hostId: hostRow.id, status: 'running' });
  let conn;
  try {
    conn = await ssh.connect(hostRow);
    const facts = await provision.detectFacts(ssh, conn, hostRow);
    const system = await checkSystem(conn, facts);
    const docker = await checkDocker(conn, facts);
    saveStatus(hostRow.id, system, docker, null);
    const sCount = system?.count || 0;
    const dCount = docker?.containers.filter((c) => c.status === 'update').length || 0;
    log(`✔ ${sCount} system update(s)${docker ? `, ${dCount} container update(s) pending` : ', no docker'}`);
    bus.broadcast({ type: 'upd.check', hostId: hostRow.id, status: 'done' });
    return { system, docker };
  } catch (e) {
    saveStatus(hostRow.id, null, null, e.message);
    log(`✖ ${e.message}`);
    bus.broadcast({ type: 'upd.check', hostId: hostRow.id, status: 'error', error: e.message });
    return null;
  } finally {
    active.delete(hostRow.id);
    if (conn) try { conn.end(); } catch { /* ignore */ }
  }
}

async function apply(hostRow, job, { onLog } = {}) {
  if (active.has(hostRow.id)) throw new Error('an update action is already running on this system');
  active.add(hostRow.id);
  const log = (l) => { if (onLog) onLog(l); bus.broadcast({ type: 'upd.log', hostId: hostRow.id, line: l }); };
  bus.broadcast({ type: 'upd.apply', hostId: hostRow.id, status: 'running', job });
  let conn;
  try {
    conn = await ssh.connect(hostRow);
    const facts = await provision.detectFacts(ssh, conn, hostRow);
    if (job.kind === 'system') {
      await applySystem(conn, facts, { onLog: log, reboot: !!job.reboot });
    } else if (job.kind === 'docker') {
      await applyContainer(conn, facts, job.container, { onLog: log, pullOnly: !!job.pullOnly });
    } else throw new Error('unknown job kind');
    await refreshStatus(conn, hostRow, log);
    bus.broadcast({ type: 'upd.apply', hostId: hostRow.id, status: 'done', job });
    return { ok: true };
  } catch (e) {
    log(`✖ ${e.message}`);
    bus.broadcast({ type: 'upd.apply', hostId: hostRow.id, status: 'error', error: e.message, job });
    throw e;
  } finally {
    active.delete(hostRow.id);
    if (conn) try { conn.end(); } catch { /* ignore */ }
  }
}

// status refresh over an existing connection (after an apply)
async function refreshStatus(conn, hostRow, log) {
  try {
    const facts = await provision.detectFacts(ssh, conn, hostRow);
    const system = await checkSystem(conn, facts);
    const docker = await checkDocker(conn, facts);
    saveStatus(hostRow.id, system, docker, null);
    bus.broadcast({ type: 'upd.check', hostId: hostRow.id, status: 'done' });
  } catch (e) { log(`status refresh failed: ${e.message}`); }
}

function getStatus() {
  return stmt.updateList.all().map((r) => ({
    hostId: r.host_id,
    checkedAt: r.checked_at,
    error: r.error,
    system: r.system_json ? JSON.parse(r.system_json) : null,
    docker: r.docker_json ? JSON.parse(r.docker_json) : null,
  }));
}

function totalPending() {
  let n = 0;
  for (const s of getStatus()) {
    n += s.system?.count || 0;
    n += (s.docker?.containers || []).filter((c) => c.status === 'update').length;
  }
  return n;
}

// ---------- scheduler ----------
let timer = null;
function reschedule() {
  if (timer) { clearInterval(timer); timer = null; }
  const hours = parseFloat(getSetting('update_check_interval_hours', '12'));
  if (!(hours > 0)) return;
  timer = setInterval(() => checkAll().catch(() => {}), hours * 3600 * 1000);
}

async function checkAll() {
  const hosts = stmt.hostList.all().filter((h) => h.enabled);
  for (const h of hosts) checkHost(h); // fire-and-forget, hosts in parallel
  return hosts.length;
}

module.exports = { checkHost, checkAll, apply, getStatus, totalPending, reschedule };

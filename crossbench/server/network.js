// Network discovery + topology builder.
//
// Two data sources are merged:
//   1. Nmap — run locally or on any CrossBench system (nmap is auto-installed if
//      the source has privileges), with a no-nmap fallback (ping sweep + ARP +
//      TCP connect probes) so the screen works on any machine.
//   2. Proxmox — every CrossBench system that answers `pvesh` is read for its
//      cluster resources, VM/CT network configs (MAC + bridge) and host networking.
//
// The result is a graph: segments (subnets/bridges) with devices attached, and
// VM/CT -> hypervisor edges, ready to draw with d3-force on the Map tab.
const { spawn } = require('child_process');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const net = require('node:net');
const { stmt, getSetting } = require('./db');
const ssh = require('./ssh');
const provision = require('./provision');
const bus = require('./bus');

// ---------- small ip/cidr helpers ----------
function ipToInt(ip) {
  const p = String(ip).split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !(n >= 0 && n <= 255))) return null;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}
function intToIp(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}
function parseCidr(c) {
  const m = /^(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?$/.exec(String(c).trim());
  if (!m) return null;
  const ip = ipToInt(m[1]);
  if (ip == null) return null;
  const bits = m[2] == null ? 32 : parseInt(m[2], 10);
  if (!(bits >= 8 && bits <= 32)) return null;
  const size = 2 ** (32 - bits);
  return { cidr: `${intToIp(ip & ~(size - 1))}/${bits}`, net: ip & ~(size - 1), bits, size };
}
function inCidr(ip, cidr) {
  const c = parseCidr(cidr);
  const v = ipToInt(ip);
  if (!c || v == null) return false;
  if (c.bits === 32) return v === c.net;
  const mask = (0xffffffff << (32 - c.bits)) >>> 0;
  return (v & mask) === (c.net & mask);
}
function cidrIps(cidr, max = 1024) {
  const c = parseCidr(cidr);
  if (!c) return [];
  const usable = c.bits >= 31 ? c.size : c.size - 2;
  const out = [];
  const start = c.bits >= 31 ? c.net : c.net + 1;
  for (let i = 0; i < Math.min(usable, max); i++) out.push(intToIp(start + i));
  return out;
}

// ---------- local (this machine) helpers ----------
function runLocal(cmd, args, { onData, timeoutMs = 180000 } = {}) {
  return new Promise((resolve, reject) => {
    let child;
    try { child = spawn(cmd, args); } catch (e) { return reject(e); }
    let out = '', errout = '', killed = false;
    const timer = setTimeout(() => { killed = true; try { child.kill('SIGKILL'); } catch { /* ignore */ } }, timeoutMs);
    const push = (chunk) => {
      const s = chunk.toString('utf8');
      out += s;
      if (onData) for (const line of s.split('\n')) if (line.trim()) onData(line);
    };
    child.stdout.on('data', push);
    child.stderr.on('data', (c) => { errout += c.toString('utf8'); });
    child.on('error', (e) => { clearTimeout(timer); reject(e); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (killed) return reject(new Error(`${cmd} timed out after ${Math.round(timeoutMs / 1000)}s`));
      resolve({ output: out, stderr: errout, code });
    });
  });
}

async function localIfaces() {
  try {
    const { output } = await runLocal('ip', ['-j', 'addr', 'show'], { timeoutMs: 10000 });
    const list = JSON.parse(output || '[]');
    return list
      .filter((i) => i.addr_info && i.addr_info.some((a) => a.family === 'inet'))
      .map((i) => ({
        dev: i.ifname,
        addrs: i.addr_info.filter((a) => a.family === 'inet')
          .map((a) => ({ ip: a.address || a.local, prefixlen: a.prefixlen })),
      }));
  } catch { return []; }
}

async function localNeigh() {
  try {
    const { output } = await runLocal('ip', ['-j', 'neigh', 'show'], { timeoutMs: 10000 });
    const list = JSON.parse(output || '[]');
    return list.filter((n) => n.lladdr && n.dst && n.dev);
  } catch { return []; }
}

async function localLinkMacs() {
  try {
    const { output } = await runLocal('ip', ['-j', 'link', 'show'], { timeoutMs: 10000 });
    const m = new Map();
    for (const l of JSON.parse(output || '[]')) if (l.ifname && l.address) m.set(l.ifname, l.address.toLowerCase());
    return m;
  } catch { return new Map(); }
}

async function localRoutes() {
  try {
    const { output } = await runLocal('ip', ['-j', 'route', 'show'], { timeoutMs: 10000 });
    return JSON.parse(output || '[]');
  } catch { return []; }
}

// ---------- vendor + role classification ----------
// Small curated OUI table — nmap's own vendor attribution is preferred when present.
const OUI = {
  'bc:24:11': { vendor: 'Proxmox VE', kind: 'vm' },
  '52:54:00': { vendor: 'QEMU/KVM', kind: 'vm' },
  '08:00:27': { vendor: 'VirtualBox', kind: 'vm' },
  '00:15:5d': { vendor: 'Microsoft Hyper-V', kind: 'vm' },
  '00:0c:29': { vendor: 'VMware', kind: 'vm' },
  '00:50:56': { vendor: 'VMware', kind: 'vm' },
  '00:16:3e': { vendor: 'Xen', kind: 'vm' },
  'b8:27:eb': { vendor: 'Raspberry Pi' }, 'e4:5f:01': { vendor: 'Raspberry Pi' },
  'dc:a6:32': { vendor: 'Raspberry Pi' }, 'd8:3a:dd': { vendor: 'Raspberry Pi' },
  'dc:a0:2f': { vendor: 'Ubiquiti' }, '24:a5:2c': { vendor: 'Ubiquiti' },
  '70:4d:7b': { vendor: 'Ubiquiti' }, '74:4d:28': { vendor: 'Ubiquiti' },
  'fc:ec:da': { vendor: 'Ubiquiti' }, '2c:fa:6d': { vendor: 'Ubiquiti' },
  '78:8a:20': { vendor: 'TP-Link' }, '50:c7:bf': { vendor: 'TP-Link' },
  '14:cc:20': { vendor: 'TP-Link' }, '6c:3b:6b': { vendor: 'TP-Link' },
  'ac:81:b3': { vendor: 'Netgear' }, 'c4:71:54': { vendor: 'Netgear' },
  '48:ee:0c': { vendor: 'Netgear' }, 'b0:48:1a': { vendor: 'Netgear' },
  '00:11:32': { vendor: 'Synology' }, '00:11:6d': { vendor: 'Synology' },
  '90:2d:3d': { vendor: 'QNAP' }, '24:5e:be': { vendor: 'QNAP' },
  '00:1d:92': { vendor: 'Western Digital' }, '3c:84:63': { vendor: 'Western Digital' },
  '3c:d9:2b': { vendor: 'HP' }, 'dc:1b:a1': { vendor: 'HP' }, 'ac:16:2d': { vendor: 'HP' },
  '00:1b:a9': { vendor: 'Brother' }, '00:80:77': { vendor: 'Brother' },
  '00:1e:c9': { vendor: 'Google' }, '3c:22:fb': { vendor: 'Apple' },
  'f0:18:98': { vendor: 'Apple' }, 'a4:83:e7': { vendor: 'Apple' },
  '00:04:ed': { vendor: 'Cisco/Linksys' }, '18:fd:74': { vendor: 'Cisco/Linksys' },
  'c8:60:00': { vendor: 'Cisco/Linksys' }, '00:18:0c': { vendor: 'Fritz!Box' },
  'd8:4c:90': { vendor: 'Fritz!Box' }, '00:0c:43': { vendor: 'MikroTik' },
  '48:8f:5a': { vendor: 'MikroTik' }, '00:11:96': { vendor: 'Snomad/OnePLUS' },
};
const SWITCH_HINTS = ['ubiquiti', 'tp-link', 'netgear', 'cisco', 'mikrotik', 'zyxel', 'd-link', 'tuya'];
const PRINTER_PORTS = [515, 631, 9100, 1707];
const NAS_PORTS = [445, 2049, 873, 3260, 4295, 5005, 5000, 9981, 631];
const CAM_PORTS = [554, 37777, 34567, 49152, 10554];

const SERVICE_PORT = {
  22: 'ssh', 21: 'ftp', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 111: 'rpcbind',
  139: 'netbios', 143: 'imap', 161: 'snmp', 389: 'ldap', 443: 'https', 445: 'smb',
  554: 'rtsp', 631: 'ipp', 873: 'rsync', 8888: 'http', 1883: 'mqtt', 2049: 'nfs',
  32400: 'plex', 3260: 'iscsi', 3389: 'rdp', 5432: 'postgres', 5900: 'vnc', 6379: 'redis',
  8006: 'proxmox', 8123: 'home-assistant', 8080: 'http-alt', 8443: 'https-alt',
  9000: 'http', 9090: 'prometheus', 9100: 'jetdirect', 11211: 'memcached', 5000: 'http',
  5001: 'synology', 4295: 'freenas', 8000: 'http-alt',
};

function ouiOf(mac) { return (mac || '').toLowerCase().slice(0, 8); }
function vendorOf(mac, fallback) {
  const o = OUI[ouiOf(mac)];
  return (o && o.vendor) || fallback || null;
}

// ports: [{port, proto, service, product}]
function classify({ ip, mac, ports = [], gatewayIps, pveNodes, pveMacs, vendor }) {
  const macV = OUI[ouiOf(mac)];
  const v = (vendor || (macV && macV.vendor) || '').toLowerCase();
  const openPorts = ports.map((p) => p.port);
  const svc = new Set(ports.map((p) => (p.service || SERVICE_PORT[p.port] || '').toLowerCase()));

  const macLower = (mac || '').toLowerCase();
  if (pveMacs.has(macLower) || ports.some((p) => p.port === 8006) || svc.has('proxmox')) return 'pve-node';
  if (pveNodes.some((n) => n.ip === ip)) return 'pve-node';
  const endsDot1 = /\.1$/.test(ip || '');
  if (gatewayIps.includes(ip) || (endsDot1 && (svc.has('dns') || svc.has('dhcp') || svc.has('dhcpv6')))) {
    const swish = SWITCH_HINTS.some((h) => v.includes(h));
    return swish && !svc.has('http') ? 'switch' : 'router';
  }
  if (macV && macV.kind === 'vm') return 'vm';
  if (SWITCH_HINTS.some((h) => v.includes(h)) && !svc.has('ssh') && !svc.has('http')) return 'switch';
  if (openPorts.filter((p) => PRINTER_PORTS.includes(p)).length) return 'printer';
  if (/printer|brother|canon|epson|zebra/.test(v)) return 'printer';
  if (openPorts.filter((p) => CAM_PORTS.includes(p)).length >= 2 || /hikvision|dahua|reolink|amcrest/.test(v)) return 'camera';
  if (/synology|qnap|asustor|western digital|buffalo/.test(v)) return 'nas';
  if (openPorts.filter((p) => NAS_PORTS.includes(p)).length >= 2 && openPorts.length <= 6) return 'nas';
  if (/raspberry/.test(v)) return 'pi';
  if (svc.has('home-assistant') || svc.has('mqtt')) return 'iot';
  if (svc.has('telnet') && svc.has('snmp') && openPorts.length <= 4) return 'switch';
  return 'host';
}

// ---------- nmap XML parsing (no deps: nmap's XML is flat and predictable) ----------
function parseNmapXml(xml) {
  const hosts = [];
  const hostBlocks = xml.split(/<host\s/).slice(1);
  for (const raw of hostBlocks) {
    const b = raw.split(/<\/host>/)[0];
    const status = (b.match(/<status state="(\w+)"/) || [])[1];
    const ips = [...b.matchAll(/addr="([\d.]+)" addr-type="ipv4"/g)].map((m) => m[1]);
    const ip = ips[0];
    if (!ip) continue;
    const macM = b.match(/addr="([0-9a-fA-F:]{17})" addr-type="mac"(?:\s+vendor="([^"]*)")?/);
    const names = [...b.matchAll(/<hostname name="([^"]+)" type="(user|PTR)"/g)].map((m) => m[1]);
    const ports = [];
    for (const pm of b.matchAll(/<port protocol="(tcp|udp)" portid="(\d+)">([\s\S]*?)<\/port>/g)) {
      const state = (pm[3].match(/<state state="(\w+)"/) || [])[1];
      if (state !== 'open') continue;
      const sm = pm[3].match(/<service name="([^"]*)"(?: product="([^"]*)")?(?: version="([^"]*)")?/);
      ports.push({
        proto: pm[1], port: parseInt(pm[2], 10),
        service: sm ? sm[1] : (SERVICE_PORT[+pm[2]] || ''),
        product: sm && sm[2] ? sm[2] : '', version: sm && sm[3] ? sm[3] : '',
      });
    }
    const osm = [...b.matchAll(/<osmatch name="([^"]+)"[^>]*accuracy="(\d+)"/g)]
      .sort((a, x) => +x[2] - +a[2])[0];
    const times = b.match(/<times up="(\d+)" down="(\d+)" total="(\d+)"/);
    hosts.push({
      ip, mac: macM ? macM[1].toLowerCase() : null, nmapVendor: macM && macM[2] ? macM[2] : null,
      names, ports, up: status === 'up', os: osm ? osm[1] : null,
      scanTime: times ? +times[1] : null,
    });
  }
  // hosthint records (from -sn / ARP discovery) — fill gaps for hosts without a full block
  for (const raw of xml.split(/<hosthint\s/).slice(1)) {
    const b = raw.split(/<\/hosthint>/)[0];
    const ip = (b.match(/addr="([\d.]+)" addr-type="ipv4"/) || [])[1];
    if (!ip || hosts.some((h) => h.ip === ip)) continue;
    const macM = b.match(/addr="([0-9a-fA-F:]{17})" addr-type="mac"(?:\s+vendor="([^"]*)")?/);
    hosts.push({
      ip, mac: macM ? macM[1].toLowerCase() : null, nmapVendor: macM && macM[2] ? macM[2] : null,
      names: [], ports: [], up: true, os: null, hint: true,
    });
  }
  hosts.sort((a, b) => (ipToInt(a.ip) || 0) - (ipToInt(b.ip) || 0));
  return hosts;
}

// ---------- scanning on a source (local or over SSH) ----------
const COMMON_PORTS = [21, 22, 23, 25, 53, 80, 111, 139, 143, 161, 443, 445, 554, 631, 873,
  1883, 2049, 32400, 3389, 5000, 5001, 5432, 6379, 8006, 8080, 8443, 9000, 9090, 9100, 11211];

async function probePortsLocal(ips, { log, concurrency = 24, timeoutMs = 1200 } = {}) {
  const found = new Map(ips.map((ip) => [ip, []]));
  const jobs = [];
  for (const ip of ips) for (const port of COMMON_PORTS) jobs.push({ ip, port });
  let cursor = 0;
  const worker = async () => {
    while (cursor < jobs.length) {
      const { ip, port } = jobs[cursor++];
      await new Promise((resolve) => {
        const sock = new net.Socket();
        sock.setTimeout(timeoutMs);
        sock.once('connect', () => {
          found.get(ip).push({ proto: 'tcp', port, service: SERVICE_PORT[port] || '', product: '', version: '' });
          sock.destroy(); resolve();
        });
        sock.once('timeout', () => { sock.destroy(); resolve(); });
        sock.once('error', () => resolve());
        sock.connect(port, ip);
      });
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  for (const [ip, ports] of found) {
    ports.sort((a, b) => a.port - b.port);
    log && log(`   ${ip}: ${ports.length ? ports.map((p) => p.port).join(',') : 'no open ports'}`);
  }
  return found;
}

// ping sweep + ARP harvest on the local machine (no nmap needed)
async function fallbackScanLocal(cidrs, { log }) {
  const ips = [...new Set(cidrs.flatMap((c) => cidrIps(c)))];
  log(`▶ host sweep: ${ips.length} addresses (${cidrs.join(', ')})`);
  // one ping each, batched; ping needs no root (setuid/gid binary)
  const BATCH = 40;
  for (let i = 0; i < ips.length; i += BATCH) {
    const chunk = ips.slice(i, i + BATCH);
    await Promise.all(chunk.map(async (ip) => {
      try { await runLocal('ping', ['-c', '1', '-W', '1', ip], { timeoutMs: 3000 }); } catch { /* dead */ }
    }));
    log(`   swept ${Math.min(i + BATCH, ips.length)}/${ips.length}`);
  }
  const neigh = await localNeigh();
  const live = [];
  for (const n of neigh) {
    if (!n.dst || !/^\d+\.\d+\.\d+\.\d+$/.test(n.dst)) continue;
    if (!cidrs.some((c) => inCidr(n.dst, c))) continue;
    live.push({ ip: n.dst, mac: (n.lladdr || '').toLowerCase(), names: [], ports: [], up: true, source: 'arp' });
  }
  // hosts that answered ping but aren't in ARP (usually only the local machine)
  const [ifs, links] = await Promise.all([localIfaces(), localLinkMacs()]);
  for (const c of cidrs) {
    for (const i of ifs) {
      for (const a of i.addrs) {
        if (!inCidr(a.ip, c) || live.some((h) => h.ip === a.ip)) continue;
        live.push({ ip: a.ip, mac: links.get(i.dev) || null, names: [], ports: [], up: true, source: 'arp' });
      }
    }
  }
  live.sort((a, b) => (ipToInt(a.ip) || 0) - (ipToInt(b.ip) || 0));
  log(`✔ ${live.length} live host(s) from ARP — probing ports: ${COMMON_PORTS.length} ports`);
  const ports = await probePortsLocal(live.map((h) => h.ip), { log });
  for (const h of live) h.ports = ports.get(h.ip) || [];
  return live;
}

// remote (over SSH) sweep + arp, used when the source has no nmap and can't install it
async function fallbackScanRemote(conn, cidrs, { log }) {
  const ipList = [...new Set(cidrs.flatMap((c) => cidrIps(c)))];
  const inner =
    `{ ` + ipList.map((ip) => `ping -c1 -W1 ${ip} >/dev/null 2>&1 &`).join(' ') + ` ; wait ; } ; ` +
    `echo '##NEIGH'; ip -j neigh show 2>/dev/null || arp -an 2>/dev/null`;
  log(`▶ host sweep on target: ${ipList.length} addresses`);
  const res = await ssh.exec(conn, inner, { timeoutMs: 180000, onData: (l) => log(`   ${l}`) });
  const after = res.output.split('##NEIGH')[1] || '';
  let entries = [];
  try { entries = JSON.parse(after.trim() || '[]'); } catch {
    for (const l of after.split('\n')) {
      const m = l.match(/^\? \((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]{17})/i);
      if (m) entries.push({ dst: m[1], lladdr: m[2] });
    }
  }
  const live = entries
    .filter((n) => n.dst && n.lladdr && cidrs.some((c) => inCidr(n.dst, c)))
    .map((n) => ({ ip: n.dst, mac: n.lladdr.toLowerCase(), names: [], ports: [], up: true, source: 'arp' }))
    .sort((a, b) => (ipToInt(a.ip) || 0) - (ipToInt(b.ip) || 0));
  log(`✔ ${live.length} live host(s) from ARP on target`);
  return live;
}

// nmap on the local machine
async function scanLocalNmap(cidrs, { log, mode, privileged }) {
  const opts = nmapOpts(mode, privileged);
  const xmlPath = path.join(os.tmpdir(), `cb_net_${Date.now()}.xml`);
  log(`▶ nmap ${opts.join(' ')} ${cidrs.join(' ')}`);
  const res = await runLocal('nmap', [...opts, '-oX', xmlPath, ...cidrs], {
    onData: (l) => log(`   ${l}`),
    timeoutMs: mode === 'ports' ? 900000 : 240000,
  }).catch((e) => { log(`✖ nmap: ${e.message}`); return null; });
  if (!res) return null;
  let xml = '';
  try { xml = fs.readFileSync(xmlPath, 'utf8'); } catch { /* parse below reports empty */ }
  try { fs.unlinkSync(xmlPath); } catch { /* ignore */ }
  if (!xml) { log('✖ nmap produced no XML output'); return null; }
  return parseNmapXml(xml);
}

// nmap on a remote system over SSH
async function scanRemoteNmap(conn, facts, cidrs, { log, mode }) {
  const privileged = facts.isRoot;
  const opts = nmapOpts(mode, privileged);
  const f = `/tmp/cb_net_${Date.now()}.xml`;
  const inner =
    `rm -f ${f}; nmap ${opts.join(' ')} -oX ${f} ${cidrs.join(' ')} 2>&1; ` +
    `echo '##XMLB##'; base64 ${f} 2>/dev/null || base64 -w0 ${f}; echo; echo '##XMLE##'; rm -f ${f}`;
  log(`▶ nmap on ${facts.hostLabel || 'target'}: ${opts.join(' ')} ${cidrs.join(' ')}`);
  let inXml = false;
  const res = await provision.execPriv(ssh, conn, facts, inner, {
    timeoutMs: mode === 'ports' ? 1500000 : 420000,
    onData: (l) => {
      if (l.startsWith('##XMLB##')) { inXml = true; return; }
      if (l.startsWith('##XMLE##')) { inXml = false; return; }
      if (!inXml) log(`   ${l}`);
    },
  });
  const m = res.output.match(/##XMLB##\s*([\s\S]*?)##XMLE##/);
  if (!m) { log(`✖ no scan XML returned (exit ${res.code}): ${res.output.slice(0, 300)}`); return null; }
  const xml = Buffer.from(m[1].replace(/\s+/g, ''), 'base64').toString('utf8');
  if (!xml.includes('<nmaprun')) { log('✖ scan XML invalid'); return null; }
  return parseNmapXml(xml);
}

function nmapOpts(mode, privileged) {
  const o = [privileged ? '-sS' : '-sT', '-T4', '--max-retries', '1', '--initial-rtt-timeout', '300ms',
    '--max-rtt-timeout', '1s', '--host-timeout', mode === 'ports' ? '90s' : '20s'];
  if (mode === 'ports') o.push('-F', '-PS22,80,443,8006,3389,445,22,8080');
  else o.push('-sn', '-PS22,80,443,8006,3389,445,8080');
  return o;
}

// ---------- Proxmox inventory (pvesh over SSH) ----------
async function pveshJson(conn, facts, apiPath, { log } = {}) {
  const inner = `pvesh get ${apiPath} --output-format json 2>&1`;
  let out = '';
  try {
    const r = facts.isRoot || facts.sudo
      ? await provision.execPriv(ssh, conn, facts, inner, { timeoutMs: 60000 })
      : await ssh.exec(conn, inner, { timeoutMs: 60000 });
    out = r.output;
  } catch (e) { return null; }
  const start = out.search(/[[{]/);
  if (start < 0) return null;
  try { return JSON.parse(out.slice(start)); } catch { return null; }
}

async function collectProxmox(hostRow, { log } = {}) {
  const say = (l) => { if (log) log(l); };
  let conn;
  try {
    conn = await ssh.connect(hostRow);
    const facts = await provision.detectFacts(ssh, conn, hostRow);
    facts.hostLabel = `${hostRow.name} (${hostRow.hostname})`;
    const probe = await ssh.exec(conn, `command -v pvesh >/dev/null 2>&1 && echo PVE_YES || echo PVE_NO; hostname -s`, { timeoutMs: 20000 });
    if (!probe.output.includes('PVE_YES')) return null;
    const nodeName = (probe.output.replace('PVE_YES', '').trim().split('\n')[0] || '').trim();
    say(`◆ Proxmox node ${nodeName || hostRow.name} (${facts.hostLabel})`);

    const nodes = await pveshJson(conn, facts, '/nodes');
    const resources = await pveshJson(conn, facts, '/cluster/resources');
    if (!resources) { say(`   ✖ cannot read /cluster/resources (user needs PVE audit rights)`); return null; }
    const vms = resources.filter((r) => r.type === 'qemu' || r.type === 'lxc');
    const nodeList = (nodes || []).map((n) => n.node).filter(Boolean);
    if (nodeName && !nodeList.includes(nodeName)) nodeList.push(nodeName);
    say(`   ${nodeList.length} node(s): ${nodeList.join(', ')} · ${vms.length} VM/CT(s)`);

    // per-node interfaces (bridges, vlans, IPs) straight from pvesh
    const networks = {};
    for (const n of nodeList) {
      const arr = await pveshJson(conn, facts, `/nodes/${n}/network`);
      if (!Array.isArray(arr)) continue;
      networks[n] = arr
        .filter((i) => i.iface && i.exists !== 0)
        .map((i) => ({
          iface: i.iface, type: i.type || 'eth',
          ip: i.address || '', cidr: i.cidr || '', prefixlen: i.netmask != null ? +i.netmask : null,
          gateway: i.gateway || '', mac: (i.hwaddr || i.mac || '').toLowerCase(),
          bridgePorts: typeof i.bridge_ports === 'string' ? i.bridge_ports.split(/\s+/).filter((x) => x && x !== 'off') : [],
          vlanAware: ['1', 'yes', true].includes(i.bridge_vlan_aware),
          vlan: /^([\w.-]+)\.(\d+)$/.test(i.iface) ? +i.iface.split('.')[1] : null,
          active: !!i.active, local: n === nodeName,
        }));
    }

    // cluster node IPs: corosync ring addresses (works even without a DNS entry)
    const nodeIps = {};
    try {
      const r = await ssh.exec(conn, `grep -E '^[[:space:]]*(name|ring0_addr|ring1_addr)[[:space:]]' /etc/pve/corosync.conf 2>/dev/null`, { timeoutMs: 20000 });
      let pending = null;
      for (const line of r.output.split('\n')) {
        const m = line.trim().match(/^(name|ring0_addr|ring1_addr)\s+(\S+)$/);
        if (!m) continue;
        if (m[1] === 'name') pending = m[2];
        else if (pending && /^\d+\.\d+\.\d+\.\d+$/.test(m[2])) nodeIps[pending] = m[2];
      }
    } catch { /* optional */ }

    // /etc/network/interfaces adds bridge membership if pvesh left it out
    let bridgePorts = {};
    try {
      const f = await ssh.exec(conn, `cat /etc/network/interfaces 2>/dev/null`, { timeoutMs: 20000 });
      bridgePorts = parseIfupdown(f.output);
    } catch { /* optional */ }

    // VM/CT configs (MAC + bridge). pvesh proxies GETs to the owning node.
    const configs = [];
    if (vms.length) {
      const parts = vms.map((r) => `echo '##CFG ${r.id}'; pvesh get /nodes/${r.node}/${r.type}/${r.id.split('/')[1]}/config --output-format json 2>/dev/null`);
      try {
        const res = facts.isRoot || facts.sudo
          ? await provision.execPriv(ssh, conn, facts, parts.join('; '), { timeoutMs: 240000 })
          : await ssh.exec(conn, parts.join('; '), { timeoutMs: 240000 });
        for (const seg of res.output.split('##CFG ').slice(1)) {
          const id = seg.split('\n')[0].trim();
          const body = seg.slice(seg.indexOf('\n') + 1);
          const start = body.search(/[[{]/);
          if (start < 0) continue;
          try { configs.push({ id, config: JSON.parse(body.slice(start)) }); } catch { /* skip */ }
        }
      } catch (e) { say(`   (vm configs unavailable: ${e.message})`); }
    }
    say(`   ${configs.length} VM/CT configs · ${Object.keys(networks).length} node network(s) read`);

    return { hostId: hostRow.id, hostName: hostRow.name, node: nodeName || hostRow.hostname, nodes, resources, vms, configs, networks, nodeIps, bridgePorts };
  } catch (e) {
    say(`   (no Proxmox data from ${hostRow.name}: ${e.message})`);
    return null;
  } finally {
    if (conn) try { conn.end(); } catch { /* ignore */ }
  }
}

// /etc/network/interfaces -> { vmbr0: { bridge_ports:'ens18', vlanAware:true, vlans:['vmbr0.20'] } }
function parseIfupdown(text) {
  const out = {};
  let cur = null;
  for (const raw of String(text || '').split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^(auto|allow-hotplug|iface)\s+(\S+)/);
    if (m) {
      const iface = m[2];
      out[iface] = out[iface] || { iface };
      if (m[1] === 'iface') {
        const mm = line.match(/^iface\s+(\S+)\s+(inet|inet6)\s+(static|dhcp|manual)/);
        if (mm) {
          out[iface].family = mm[2];
          out[iface].method = mm[3];
          cur = iface;
        }
      }
      continue;
    }
    if (!cur) continue;
    const kv = line.match(/^(\S+)\s+(.+)$/);
    if (!kv) continue;
    const [, key, val] = kv;
    if (key === 'bridge_ports') out[cur].bridgePorts = val.split(/\s+/).filter((v) => v !== 'off');
    else if (key === 'bridge_vlan_aware') out[cur].vlanAware = val === 'yes';
    else if (key === 'address') out[cur].address = val.split('/')[0], out[cur].prefixlen = val.includes('/') ? +val.split('/')[1] : null;
    else if (key === 'vlan-raw-device') out[cur].vlanRawDevice = val;
  }
  // vlans derived from dotted iface names (vmbr0.20)
  for (const iface of Object.keys(out)) {
    const m = /^([\w.-]+)\.(\d+)$/.exec(iface);
    if (m) {
      out[m[1]] = out[m[1]] || { iface: m[1] };
      out[m[1]].vlans = [...new Set([...(out[m[1]].vlans || []), iface])];
      out[iface].bridge = m[1];
      out[iface].vlan = +m[2];
    }
  }
  return out;
}

// net0 strings -> {mac, bridge} for qemu and lxc configs
// qemu: "virtio=BC2411D6DD60,bridge=vmbr0,firewall=1"   lxc: "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:..,ip=dhcp"
function normalizeMac(s) {
  const t = String(s || '').toLowerCase();
  if (/^[0-9a-f]{12}$/.test(t)) return t.match(/../g).join(':');
  if (/^[0-9a-f:]{17}$/.test(t)) return t;
  return '';
}
function netsFromConfig(config) {
  const out = [];
  for (const [k, v] of Object.entries(config || {})) {
    if (!/^net\d+$/.test(k) || typeof v !== 'string') continue;
    const parts = v.split(',');
    const kv = (name) => {
      const p = parts.find((x) => x.startsWith(`${name}=`));
      return p ? p.slice(name.length + 1) : '';
    };
    const first = /^([a-z0-9]+)(?:=([0-9a-f:]{12,17}))?$/i.exec(parts[0] || '');
    const mac = normalizeMac((first && first[2]) || kv('hwaddr') || parts.find((p) => /^[0-9a-fA-F:]{17}$/.test(p)) || '');
    const bridge = kv('bridge') || kv('bridge_name') || '';
    const rawIp = kv('ip');
    const ip = rawIp && rawIp !== '0.0.0.0' && rawIp !== 'dhcp' ? rawIp.split('/')[0] : '';
    const model = first ? first[1] : '';
    if (mac || bridge || ip) out.push({ mac, bridge, ip, model });
  }
  return out;
}

// ---------- source selection ----------
async function pickSource(sourceHostId, { log }) {
  const hosts = stmt.hostList.all().filter((h) => h.enabled);
  if (sourceHostId === 'local' || (sourceHostId == null && !hosts.length)) return { kind: 'local' };
  if (sourceHostId && sourceHostId !== 'auto' && sourceHostId !== 'local') {
    const h = stmt.hostGet.get(Number(sourceHostId));
    if (!h) throw new Error('scan source host not found');
    return { kind: 'host', host: h };
  }
  // auto: prefer a root/PVE source (best host discovery), else first enabled host
  const withPve = hosts.find((h) => /proxmox|pve/i.test(h.tags || ''));
  const pick = withPve || hosts.find((h) => h.username === 'root') || hosts[0];
  if (!pick) return { kind: 'local' };
  log && log(`▶ scan source (auto): ${pick.name} (${pick.hostname})`);
  return { kind: 'host', host: pick };
}

async function ensureNmapOn({ kind, host, conn, facts }, { log, subnets }) {
  if (kind === 'local') {
    try {
      const { output, code } = await runLocal('sh', ['-c', 'command -v nmap >/dev/null 2>&1 && nmap --version | head -1 || echo NMAP_MISSING']);
      if (!output.includes('NMAP_MISSING')) { log(`✔ nmap on the CrossBench host: ${output.trim()}`); return true; }
    } catch { /* no nmap */ }
    return false;
  }
  const probe = await ssh.exec(conn, `command -v nmap >/dev/null 2>&1 && echo HAVE_NMAP`, { timeoutMs: 20000 });
  if (probe.output.includes('HAVE_NMAP')) { log(`✔ nmap already present on ${host.name}`); return true; }
  if (!facts.canInstall || !['1', 'true'].includes(getSetting('auto_provision', '1'))) {
    log(`✖ ${host.name} has no nmap${facts.canInstall ? '' : ' and cannot install it (no root/sudo password)'} — using ARP sweep instead`);
    return false;
  }
  log(`▶ installing nmap on ${host.name} (auto-provision)`);
  const caps = await ssh.detectCapabilities(conn);
  const r = await provision.installTools(ssh, conn, facts, ['nmap'], { onLog: log, caps });
  if (r.installed.includes('nmap')) { log(`✔ nmap installed on ${host.name}`); return true; }
  log(`✖ nmap install failed on ${host.name} — using ARP sweep`);
  return false;
}

async function sourceSubnets(kind, conn) {
  if (kind === 'local') {
    const ifs = await localIfaces();
    return ifs.flatMap((i) => i.addrs.map((a) => `${a.ip}/${a.prefixlen}`)).filter((c) => parseCidr(c) && parseCidr(c).bits >= 8 && parseCidr(c).bits <= 28);
  }
  const { output } = await ssh.exec(conn, `ip -j addr show 2>/dev/null || ifconfig -a`, { timeoutMs: 20000 });
  try {
    const list = JSON.parse(output || '[]');
    return list.flatMap((i) => (i.addr_info || []).filter((a) => a.family === 'inet')
      .map((a) => `${a.address || a.local}/${a.prefixlen}`))
      .filter((c) => parseCidr(c) && parseCidr(c).bits >= 8 && parseCidr(c).bits <= 28);
  } catch {
    const m = output.match(/inet (\d+\.\d+\.\d+\.\d+) netmask (\d+\.\d+\.\d+\.\d+)/);
    if (!m) return [];
    const bits = 32 - Math.log2((~ipToInt(m[2]) >>> 0) + 1);
    return [`${m[1]}/${bits}`];
  }
}

async function sourceGateways(conn) {
  const { output } = await ssh.exec(conn, `ip -j route show default 2>/dev/null || ip route show default`, { timeoutMs: 20000 });
  const out = new Set();
  try {
    for (const r of JSON.parse(output || '[]')) if (r.gateway) out.add(r.gateway);
  } catch {
    for (const m of output.matchAll(/via (\d+\.\d+\.\d+\.\d+)/g)) out.add(m[1]);
  }
  return [...out];
}

// ---------- topology builder ----------
function buildTopology({ cidrs, devices, proxmox, cbHosts, sourceLabel, method, gatewayIps = [] }) {
  const nodes = [];
  const links = [];
  const byId = new Map();
  const add = (n) => { if (!byId.has(n.id)) { byId.set(n.id, n); nodes.push(n); } else Object.assign(byId.get(n.id), n); return byId.get(n.id); };
  const link = (from, to, kind, label) => {
    if (!from || !to || from === to) return;
    if (!links.some((l) => l.from === from && l.to === to)) links.push({ from, to, kind, label: label || '' });
  };
  const segId = (cidr) => `seg:${cidr}`;

  // segments
  const gwIps = [...new Set(gatewayIps)];
  for (const c of cidrs) {
    const info = parseCidr(c);
    if (!info) continue;
    add({ id: segId(info.cidr), label: info.cidr, kind: 'segment', sub: `${Math.max(info.size - 2, 0)} addresses`, ips: [] });
  }

  // Proxmox: node + VM/CT inventories
  const pveNodes = [];
  const pveMacs = new Set();
  const vmByMac = new Map();
  const px = proxmox.filter(Boolean);
  for (const p of px) {
    const nodeNames = Object.keys(p.networks || {});
    for (const n of (p.nodes || [])) if (n.node && !nodeNames.includes(n.node)) nodeNames.push(n.node);
    if (!nodeNames.includes(p.node)) nodeNames.push(p.node);
    for (const nn of nodeNames) {
      const ifs = p.networks[nn] || [];
      const ips = [...new Set([
        ...(p.nodeIps && p.nodeIps[nn] ? [p.nodeIps[nn]] : []),
        ...ifs.filter((i) => i.ip && !i.ip.startsWith('127.') && !i.ip.startsWith('169.254.')).map((i) => i.ip),
      ])];
      const nicMacs = ifs.filter((i) => i.type === 'physical' || i.type === 'bond').map((i) => i.mac).filter(Boolean);
      const n = add({
        id: `pve:${nn}`, label: nn, kind: 'pve-node', ip: ips[0] || null, ips,
        mac: nicMacs[0] || null, sub: `Proxmox node${p.node === nn ? ` · ${p.hostName}` : ''}`,
        hostId: p.hostId, managed: true,
      });
      pveNodes.push({ name: nn, id: n.id, ip: n.ip, ips });
      for (const m of nicMacs) pveMacs.add(m);
    }
    // bridges / vlans / bonds — they tell us which segment a VM hangs off
    for (const [nn, ifs] of Object.entries(p.networks || {})) {
      for (const i of ifs) {
        if (!['bridge', 'vlan', 'bond'].includes(i.type)) continue;
        const bp = (p.bridgePorts || {})[i.iface] || {};
        const ports = i.bridgePorts?.length ? i.bridgePorts : (bp.bridgePorts || []);
        const id = `br:${nn}:${i.iface}`;
        add({
          id, label: `${nn}:${i.iface}`, kind: 'bridge', node: nn, ip: i.ip || null,
          sub: i.type === 'vlan' ? `VLAN ${i.vlan ?? ''} on ${bp.vlanRawDevice || i.iface.split('.')[0]}`
            : `${i.type}${(i.vlanAware || bp.vlanAware) ? ' · vlan-aware' : ''}${ports.length ? ` · ${ports.join(',')}` : ''}`,
        });
        link(`pve:${nn}`, id, 'physical');
      }
    }
    for (const r of p.resources || []) {
      if (r.type === 'node') {
        const n = byId.get(`pve:${r.node}`);
        if (n) n.status = r.status;
      }
    }
    for (const v of p.vms || []) {
      const cfgEntry = (p.configs || []).find((c) => c.id === v.id);
      const nets = netsFromConfig(cfgEntry && cfgEntry.config);
      const kind = v.type === 'qemu' ? 'vm' : 'container';
      const vmNode = `pve:${v.node}`;
      const ip = (v.ip || nets.find((x) => x.ip)?.ip || '').split('/')[0] || null;
      const mac = (nets.find((x) => x.mac)?.mac) || null;
      const bridge = nets.find((x) => x.bridge)?.bridge || null;
      const id = ip ? `ip:${ip}` : `pve-obj:${v.id}`;
      const n = add({
        id, label: v.name || v.id, kind, vmid: v.id, node: v.node, ip, mac, bridge,
        sub: `${v.id} on ${v.node}${v.status ? ` · ${v.status}` : ''}${v.maxcpu ? ` · ${v.maxcpu}c/${Math.round((v.maxmem || 0) / 1073741824)}G` : ''}`,
        status: v.status, pve: true, proxmoxType: v.type,
      });
      if (mac) vmByMac.set(mac, n);
      if (bridge) link(`br:${v.node}:${bridge}`, id, 'virtual');
      link(vmNode, id, 'virtual', 'hosts');
      for (const nt of nets) if (nt.mac) pveMacs.add(nt.mac);
    }
    for (const nn of (p.nodes || [])) {
      const n = byId.get(`pve:${nn.node}`);
      if (n && nn.status) n.status = nn.status;
    }
  }

  // discovered devices (merge into existing PVE nodes instead of duplicating them)
  for (const d of devices) {
    const seg = cidrs.find((c) => inCidr(d.ip, c));
    const segKey = seg ? segId(parseCidr(seg).cidr) : null;
    const mac = (d.mac || '').toLowerCase();
    const vmMatch = mac ? vmByMac.get(mac) : null;
    const pveMatch = pveNodes.find((x) => (x.ips || []).includes(d.ip));
    const id = vmMatch ? vmMatch.id : pveMatch ? pveMatch.id : `ip:${d.ip}`;
    const vendor = d.nmapVendor || vendorOf(mac) || null;
    const existing = byId.get(id);
    const linked = cbHosts.find((h) => h.hostname === d.ip);

    if (!existing) {
      const kind = classify({ ip: d.ip, mac, ports: d.ports || [], gatewayIps: gwIps, pveNodes, pveMacs, vendor });
      add({
        id, label: d.names[0] || d.ip, kind, ip: d.ip, mac: mac || null, vendor,
        os: d.os || null, ports: (d.ports || []).slice(0, 14), names: d.names || [],
        sources: [d.source || 'scan'], hint: !!d.hint, segment: segKey, discovered: true,
        hostId: linked ? linked.id : undefined, managed: !!linked,
      });
    } else {
      if (!existing.mac && mac) existing.mac = mac;
      if (!existing.vendor && vendor) existing.vendor = vendor;
      if (!existing.os && d.os) existing.os = d.os;
      if (!existing.ip) existing.ip = d.ip;
      existing.ports = (d.ports || []).slice(0, 14);
      existing.names = [...new Set([...(existing.names || []), ...(d.names || [])])];
      existing.sources = [...new Set([...(existing.sources || []), d.source || 'scan', 'nmap'])];
      existing.discovered = true;
      if (!existing.segment && segKey) existing.segment = segKey;
      if (linked && !existing.hostId) { existing.hostId = linked.id; existing.managed = true; }
    }
    const node = byId.get(id);
    if (node.mac && !node.vendor && OUI[ouiOf(node.mac)]) node.vendor = OUI[ouiOf(node.mac)].vendor;
    if (segKey) {
      link(segKey, id, 'lan');
      const segNode = byId.get(segKey);
      if (segNode) segNode.ips.push(d.ip);
    }
  }

  // router nodes own a segment; routers that are gateways get an internet edge
  for (const n of nodes) {
    if ((n.kind === 'router' || n.kind === 'switch') && n.ip && !n.segment) {
      const own = cidrs.filter((c) => inCidr(n.ip, c)).map((c) => segId(parseCidr(c).cidr));
      for (const s of own) { n.segment = s; link(s, n.id, 'wan', 'gateway'); }
    }
  }
  if (gwIps.length) {
    add({ id: 'wan', label: 'Internet / uplink', kind: 'wan', sub: gwIps.join(', ') });
    for (const n of nodes.filter((x) => x.kind === 'router')) link('wan', n.id, 'wan');
  }

  // PVE nodes attach to their segment by IP
  for (const n of nodes.filter((x) => x.kind === 'pve-node')) {
    for (const c of cidrs) {
      if ((n.ips || []).some((ip) => inCidr(ip, c))) {
        link(segId(parseCidr(c).cidr), n.id, 'lan');
        n.segment = segId(parseCidr(c).cidr);
      }
    }
  }
  // VMs/CTs with no scan match still hang off their bridge -> segment
  for (const n of nodes.filter((x) => x.kind === 'vm' || x.kind === 'container')) {
    if (!n.segment && n.bridge) {
      const owner = nodes.find((p) => p.kind === 'pve-node' && p.label === n.node);
      const segOfNode = owner && owner.segment;
      if (segOfNode) { n.segment = segOfNode; link(segOfNode, n.id, 'lan', 'offline'); }
    }
  }

  const counts = {};
  for (const n of nodes) counts[n.kind] = (counts[n.kind] || 0) + 1;
  return {
    generatedAt: new Date().toISOString(),
    method, source: sourceLabel,
    segments: cidrs.map((c) => parseCidr(c).cidr),
    nodes: nodes.map((n) => { delete n.ips; return n; }),
    links,
    counts,
  };
}

// ---------- orchestration ----------
let running = false;

async function scan({ subnets, source, mode } = {}, { onLog } = {}) {
  if (running) throw new Error('a network scan is already running');
  running = true;
  const log = (l) => { if (onLog) onLog(l); bus.broadcast({ type: 'net.log', line: l }); };
  const t0 = Date.now();
  let conn = null;
  try {
    const src = await pickSource(source || getSetting('net_scan_source', 'auto'), { log });
    const srcLabel = src.kind === 'local' ? 'CrossBench host (local)' : `${src.host.name} (${src.host.hostname})`;
    let facts = null;
    if (src.kind === 'host') {
      log(`▶ connecting to scan source ${srcLabel}`);
      conn = await ssh.connect(src.host);
      facts = await provision.detectFacts(ssh, conn, src.host);
      facts.hostLabel = srcLabel;
    }

    // subnets: explicit (settings or request) or the source's own /nics
    const rawSubnets = Array.isArray(subnets) ? subnets.join(',') : (subnets || getSetting('net_scan_subnets', '') || '');
    let cidrs = String(rawSubnets).split(/[,\s;]+/).map((s) => s.trim()).filter(Boolean);
    const own = src.kind === 'local'
      ? (await localIfaces()).flatMap((i) => i.addrs.map((a) => `${a.ip}/${a.prefixlen}`)).filter((c) => parseCidr(c) && parseCidr(c).bits <= 28)
      : await sourceSubnets(src.kind, conn);
    const gwIps = src.kind === 'local'
      ? (await localRoutes()).filter((r) => r.gateway).map((r) => r.gateway)
      : await sourceGateways(conn);
    const autoOwn = [...new Set(own.map((c) => parseCidr(c).cidr))];
    if (!cidrs.length) {
      cidrs = autoOwn;
      log(`▶ subnets: ${cidrs.join(', ')} (from ${src.kind === 'local' ? 'local interfaces' : 'scan source interfaces'})`);
    } else {
      cidrs = cidrs.map((c) => (parseCidr(c.includes('/') ? c : `${c}/24`) || {}).cidr).filter(Boolean);
      const extra = autoOwn.filter((c) => !cidrs.includes(c));
      cidrs = [...new Set([...cidrs, ...extra])];
      log(`▶ subnets: ${cidrs.join(', ')} (configured + source interfaces)`);
    }
    if (!cidrs.length) throw new Error('no subnets to scan — set them on the Map tab');

    // Proxmox first: its bridges/VLAN interfaces reveal extra subnets worth scanning
    log('▶ Proxmox inventory: checking systems for pvesh…');
    const hosts = stmt.hostList.all().filter((h) => h.enabled);
    const proxmox = await Promise.all(hosts.map((h) => collectProxmox(h, { log })));
    const pveCount = proxmox.filter(Boolean).length;
    const pveIfaces = proxmox.filter(Boolean).flatMap((p) => Object.values(p.networks || {}).flat());
    const pveSubnets = [...new Set(pveIfaces
      .filter((i) => (i.cidr && /\//.test(i.cidr)) || (i.ip && i.prefixlen))
      .map((i) => (parseCidr(i.cidr || `${i.ip}/${i.prefixlen}`) || {}).cidr).filter(Boolean))];
    const pveExtra = pveSubnets.filter((c) => !cidrs.includes(c));
    if (pveExtra.length) { cidrs = [...cidrs, ...pveExtra]; log(`▶ extra subnets from Proxmox bridges/VLANs: ${pveExtra.join(', ')}`); }
    for (const g of pveIfaces.map((i) => i.gateway).filter(Boolean)) if (!gwIps.includes(g)) gwIps.push(g);
    log(`✔ Proxmox: ${pveCount} node(s) contributing cluster data`);

    cidrs = cidrs.filter((c) => {
      const p = parseCidr(c);
      return p && p.bits >= 16 && p.bits <= 28 && !c.startsWith('127.') && !c.startsWith('169.254.');
    });
    if (!cidrs.length) throw new Error('no scannable subnets (only loopback/link-local found) — add your VLANs above');
    log(`▶ scanning ${cidrs.length} subnet(s): ${cidrs.join(', ')}`);

    const scanMode = mode || getSetting('net_scan_mode', 'ports');
    let devices = null, method = null;
    const hasNmap = await ensureNmapOn({ ...src, conn, facts }, { log });
    if (hasNmap) {
      const priv = src.kind === 'local' ? (process.getuid && process.getuid() === 0) : facts.isRoot;
      if (!priv) log(`   note: scan source is not root — host discovery is connect-based; a root PVE source sweeps the whole L2`);
      devices = src.kind === 'local'
        ? await scanLocalNmap(cidrs, { log, mode: scanMode, privileged: priv })
        : await scanRemoteNmap(conn, facts, cidrs, { log, mode: scanMode });
      method = devices ? (scanMode === 'ports' ? 'nmap (discovery + top-100 ports)' : 'nmap (host discovery)') : null;
    }
    if (!devices) {
      devices = src.kind === 'local'
        ? await fallbackScanLocal(cidrs, { log })
        : await fallbackScanRemote(conn, cidrs, { log });
      method = 'arp sweep + tcp probes (no nmap on source)';
    }
    log(`✔ discovery complete: ${devices.length} device(s) in ${((Date.now() - t0) / 1000).toFixed(1)}s`);

    const cbHosts = stmt.hostList.all().map((h) => ({ id: h.id, hostname: h.hostname, name: h.name }));
    const topo = buildTopology({
      cidrs, devices, proxmox, cbHosts, gatewayIps: gwIps,
      sourceLabel: `${srcLabel} · ${method}`, method,
    });

    const res = stmt.netScanInsert.run(
      srcLabel, topo.segments.join(','), topo.nodes.length,
      (topo.counts.vm || 0) + (topo.counts.container || 0),
      'ok', null, JSON.stringify(topo)
    );
    topo.scanId = Number(res.lastInsertRowid);
    log(`✔ map built: ${topo.nodes.length} nodes, ${topo.links.length} links (${Object.entries(topo.counts).map(([k, v]) => `${k}:${v}`).join(' ')})`);
    bus.broadcast({ type: 'net.topology', scanId: topo.scanId, counts: topo.counts });
    return topo;
  } catch (e) {
    try { stmt.netScanInsert.run(String(source || 'auto'), (subnets || '').toString(), 0, 0, 'error', e.message, JSON.stringify({ nodes: [], links: [] })); } catch { /* ignore */ }
    log(`✖ ${e.message}`);
    bus.broadcast({ type: 'net.error', error: e.message });
    throw e;
  } finally {
    running = false;
    if (conn) try { conn.end(); } catch { /* ignore */ }
  }
}

function latestTopology() {
  const row = stmt.netScanLatest.get();
  if (!row) return null;
  let topo = null;
  try { topo = JSON.parse(row.topology_json || 'null'); } catch { /* ignore */ }
  if (!topo) return null;
  topo.scanId = row.id;
  topo.source = row.source;
  topo.generatedAt = row.created_at;
  return topo;
}

function scanHistory() {
  return stmt.netScanList.all().map((r) => ({
    id: r.id, createdAt: r.created_at, source: r.source, subnets: r.subnets,
    nodes: r.nodes, guests: r.guests, status: r.status, error: r.error,
  }));
}

// local machine facts for the Map tab's "what I can see from here" panel
async function localFacts() {
  const [ifs, neigh, routes] = await Promise.all([localIfaces(), localNeigh(), localRoutes()]);
  let nmap = null;
  try {
    const { output } = await runLocal('sh', ['-c', 'command -v nmap >/dev/null 2>&1 && nmap --version | head -1 || echo MISSING'], { timeoutMs: 15000 });
    nmap = output.includes('MISSING') ? null : output.trim();
  } catch { nmap = null; }
  const pveLocal = await runLocal('sh', ['-c', 'command -v pvesh >/dev/null 2>&1 && echo YES || echo NO'], { timeoutMs: 10000 })
    .then((r) => r.output.includes('YES')).catch(() => false);
  const self = ifs.flatMap((i) => i.addrs.map((a) => a.ip));
  return {
    hostname: os.hostname(),
    interfaces: ifs.map((i) => ({ dev: i.dev, addrs: i.addrs.map((a) => `${a.ip}/${a.prefixlen}`) })),
    gateways: [...new Set(routes.filter((r) => r.gateway).map((r) => r.gateway))],
    arp: neigh.filter((n) => /^\d+\.\d+\.\d+\.\d+$/.test(n.dst || '')).slice(0, 60)
      .map((n) => ({ ip: n.dst, mac: n.lladdr, dev: n.dev, state: (n.state || []).join(',') })),
    self, nmap, pveLocal,
  };
}

module.exports = { scan, latestTopology, scanHistory, localFacts, collectProxmox, buildTopology, parseNmapXml, netsFromConfig, cidrIps, inCidr };

// Benchmark catalog. Each benchmark type is a list of "probes" tried in order of
// accuracy. Every probe that has its required tool available is run; all results are
// stored with the probe name as source, so comparisons stay apples-to-apples over time.
// Probes degrade gracefully so BusyBox firewalls / limited devices still produce numbers.

const MB = 1e6;
const UNIT_TO_MB = { GB: 1000, MB: 1, kB: 0.001, GiB: 1073.741824, MiB: 1.048576, KiB: 0.001048576 };

function parseDDThroughput(output) {
  // GNU: "... copied, 2.09 s, 256 MB/s"   BusyBox: "... copied, 0.5 seconds, 1.0GB/s"
  const m = output.match(/copied,?\s+[\d.]+\s+s(?:econds)?,?\s+([\d.]+)\s+(GB|MB|kB|GiB|MiB|KiB)\/s/);
  if (!m) return null;
  return parseFloat(m[1]) * (UNIT_TO_MB[m[2]] || 1); // MB/s (decimal)
}

function buildProbes(type, caps, ctx) {
  // ctx: { diskSizeMB, memSizeMB, networkTarget, settings }
  const probes = [];

  if (type === 'cpu') {
    if (caps.sysbench) {
      probes.push({
        name: 'sysbench-cpu',
        cmd: `sysbench cpu --threads=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN) --cpu-max-prime=20000 --time=10 run`,
        parse(out) {
          const m = out.match(/events per second:\s*([\d.]+)/);
          return m ? [{ name: 'cpu.sysbench_events_per_s', value: parseFloat(m[1]), unit: 'events/s' }] : [];
        },
      });
    }
    if (caps.openssl) {
      probes.push({
        name: 'openssl-sha256',
        cmd: `openssl speed -seconds 3 sha256`,
        parse(out) {
          // Row 'sha256' or 'TLSv1/SSLv3(sha256)', columns in kB/s; last column = 1 MiB blocks.
          const line = out.split('\n').find((l) => /^\s*(sha256|TLSv1\/SSLv3\(sha256\))/.test(l));
          if (!line) return [];
          const nums = (line.match(/[\d,]+\.\d+/g) || []).map((n) => parseFloat(n.replace(/,/g, '')));
          if (nums.length < 2) return [];
          return [{ name: 'cpu.openssl_sha256_mb_s', value: nums[nums.length - 1] / 1024, unit: 'MB/s' }];
        },
      });
    }
    if (caps.sha256sum) {
      const bytes = 1024; // 1 GiB
      probes.push({
        name: 'sha256-pipe',
        cmd: `dd if=/dev/zero bs=1M count=${bytes} 2>/dev/null | sha256sum > /dev/null`,
        timed: { bytes: bytes * MB, name: 'cpu.sha256_pipe_mb_s' },
      });
    }
  }

  if (type === 'memory') {
    if (caps.sysbench) {
      probes.push({
        name: 'sysbench-memory',
        cmd: `sysbench memory --memory-total-size=1G run`,
        parse(out) {
          const m = out.match(/memory throughput:\s*([\d.]+)\s+(GiB|MiB|KiB)\/s/);
          if (!m) return [];
          return [{ name: 'mem.sysbench_mb_s', value: parseFloat(m[1]) * (UNIT_TO_MB[m[2]] || 1), unit: 'MB/s' }];
        },
      });
    }
    if (caps.dev_shm) {
      const mb = Math.max(32, Math.min(ctx.memSizeMB || 128, 1024));
      probes.push({
        name: 'shm-write',
        cmd: `dd if=/dev/zero of=/dev/shm/.crossbench bs=1M count=${mb} 2>/dev/null`,
        timed: { bytes: mb * MB, name: 'mem.shm_write_mb_s' },
      });
      probes.push({
        name: 'shm-read',
        cmd: `dd if=/dev/shm/.crossbench of=/dev/null bs=1M count=${mb} 2>/dev/null; rm -f /dev/shm/.crossbench`,
        timed: { bytes: mb * MB, name: 'mem.shm_read_mb_s' },
      });
    }
  }

  if (type === 'disk') {
    const mb = Math.max(64, Math.min(ctx.diskSizeMB || 512, 4096));
    if (caps.fio) {
      probes.push({
        name: 'fio-mixed',
        cmd: `fio --name=crossbench --filename=/var/tmp/.crossbench_fio --size=${Math.min(mb, 256)}M --rw=rw --bs=128k ` +
             `--ioengine=sync --numjobs=1 --runtime=15 --time_based --group_reporting --output-format=json`,
        parse(out) {
          const start = out.indexOf('{');
          if (start < 0) return [];
          try {
            const j = JSON.parse(out.slice(start));
            const jobs = j.jobs || [];
            const rd = jobs.reduce((s, x) => s + (x.read?.bw || 0), 0) / 1024; // KB/s -> MB/s
            const wr = jobs.reduce((s, x) => s + (x.write?.bw || 0), 0) / 1024;
            const lat = jobs.map((x) => x.write?.clat?.mean || x.write?.lat?.mean).filter(Boolean);
            const res = [];
            if (rd > 0) res.push({ name: 'disk.fio_read_mb_s', value: rd / 1000, unit: 'MB/s' });
            if (wr > 0) res.push({ name: 'disk.fio_write_mb_s', value: wr / 1000, unit: 'MB/s' });
            if (lat.length) res.push({ name: 'disk.fio_write_lat_ms', value: lat.reduce((a, b) => a + b, 0) / lat.length / 1000, unit: 'ms' });
            return res;
          } catch { return []; }
        },
      });
    }
    // dd write: prefer fdatasync (honest), fall back to plain (cache-boosted, still comparable per host)
    probes.push({
      name: 'dd-write',
      cmd: `dd if=/dev/zero of=/var/tmp/.crossbench_disk bs=1M count=${mb} conv=fdatasync 2>&1 || dd if=/dev/zero of=/var/tmp/.crossbench_disk bs=1M count=${mb} 2>&1`,
      parse(out) {
        const v = parseDDThroughput(out);
        return v ? [{ name: 'disk.dd_write_mb_s', value: v, unit: 'MB/s' }] : [];
      },
    });
    probes.push({
      name: 'dd-read',
      cmd: `sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; sysctl -q vfs.bufsize >/dev/null 2>&1; ` +
           `dd if=/var/tmp/.crossbench_disk of=/dev/null bs=1M count=${mb} 2>&1; rm -f /var/tmp/.crossbench_disk`,
      parse(out) {
        const v = parseDDThroughput(out);
        return v ? [{ name: 'disk.dd_read_mb_s', value: v, unit: 'MB/s' }] : [];
      },
    });
  }

  if (type === 'network') {
    const target = ctx.networkTarget; // resolved by runner: { hostname, hasIperf3 }
    if (target) {
      probes.push({
        name: `ping-${target.hostname}`,
        cmd: `ping -c 15 -i 0.4 ${target.hostname} 2>&1`,
        parse(out) {
          const res = [];
          const rtt = out.match(/=\s*([\d.]+)\/([\d.]+)\/([\d.]+)/);
          if (rtt) res.push({ name: 'net.ping_avg_ms', value: parseFloat(rtt[2]), unit: 'ms' });
          const loss = out.match(/([\d.]+)%\s*packet loss/);
          if (loss) res.push({ name: 'net.ping_loss_pct', value: parseFloat(loss[1]), unit: '%' });
          return res;
        },
      });
      if (caps.iperf3 && target.hasIperf3) {
        probes.push({ special: 'iperf3', target, name: 'iperf3' });
      }
    }
    const url = ctx.settings.speedtest_url || 'https://speed.cloudflare.com/__down?bytes=25000000';
    if (caps.curl) {
      probes.push({
        name: 'http-download',
        cmd: `curl -s -o /dev/null --max-time 30 -w '%{speed_download}' '${url}'`,
        parse(out) {
          const m = out.match(/([\d.]+)\s*$/);
          return m ? [{ name: 'net.http_download_mb_s', value: parseFloat(m[1]) / 1e6, unit: 'MB/s' }] : [];
        },
      });
    }
  }

  if (type === 'gpu') {
    if (caps['gpu-burn']) {
      probes.push({
        name: 'gpu-burn',
        cmd: `gpu-burn 20 2>&1`,
        timeoutMs: 120000,
        parse(out) {
          const tf = out.match(/TFLOPS\s*=?\s*([\d.]+)/g);
          if (tf && tf.length) {
            const last = parseFloat(tf[tf.length - 1].match(/([\d.]+)$/)[1]);
            return [{ name: 'gpu.tflops', value: last, unit: 'TFLOPS' }];
          }
          const gf = out.match(/([\d.]+)\s*GFLOPS/);
          return gf ? [{ name: 'gpu.tflops', value: parseFloat(gf[1]) / 1000, unit: 'TFLOPS' }] : [];
        },
      });
    }
    if (caps['nvidia-smi']) {
      probes.push({
        name: 'nvidia-smi',
        cmd: `nvidia-smi --query-gpu=name,driver_version,memory.total,temperature.gpu,utilization.gpu,power.draw --format=csv,noheader`,
        parse(out) {
          const line = out.split('\n').find((l) => l.includes(','));
          if (!line) return [];
          const parts = line.split(',').map((s) => s.trim());
          ctx.meta = { gpu_name: parts[0], gpu_driver: parts[1], gpu_mem: parts[2] };
          const res = [];
          if (parts[3]) res.push({ name: 'gpu.temp_c', value: parseFloat(parts[3]), unit: '°C' });
          if (parts[4]) res.push({ name: 'gpu.util_pct', value: parseFloat(parts[4]), unit: '%' });
          if (parts[5] && parseFloat(parts[5])) res.push({ name: 'gpu.power_w', value: parseFloat(parts[5]), unit: 'W' });
          return res;
        },
      });
    }
  }

  return probes;
}

module.exports = { buildProbes };

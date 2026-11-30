import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const CCTV_LOG_PATHS = [
  'C:\\Users\\IT APP\\Desktop\\blockwebsite\\cctv-cameras.log',
  'C:\\Users\\IT APP\\Desktop\\blockwebsite\\logs\\05-cctv-cameras.log',
  'C:\\Users\\IT APP\\Desktop\\blockwebsite\\logs\\00-master-all-events.log',
  'C:\\ProgramData\\IT-ELKHAWGA-Relay\\cctv-cameras.log',
];
const cctvLogMemoryRing = [];
const cctvLogThrottleMap = new Map();

function writeCctvLog(level, event, detail, throttleKey = '', throttleMs = 0) {
  try {
    const nowMs = Date.now();
    if (throttleKey && throttleMs > 0) {
      const prev = cctvLogThrottleMap.get(throttleKey) || 0;
      if (nowMs - prev < throttleMs) return;
      cctvLogThrottleMap.set(throttleKey, nowMs);
      if (cctvLogThrottleMap.size > 400) cctvLogThrottleMap.clear();
    }
    const iso = new Date(nowMs).toISOString();
    const line = `[${iso}] [${level}] [${event}] ${detail}`;
    cctvLogMemoryRing.push(line);
    if (cctvLogMemoryRing.length > 350) {
      cctvLogMemoryRing.splice(0, cctvLogMemoryRing.length - 350);
    }
    for (const lp of CCTV_LOG_PATHS) {
      try {
        if (fs.existsSync(lp)) {
          const st = fs.statSync(lp);
          if (st.size > 2 * 1024 * 1024) {
            const tail = cctvLogMemoryRing.slice(-150).join('\r\n') + '\r\n';
            fs.writeFileSync(lp, tail, 'utf8');
            continue;
          }
        }
        fs.appendFileSync(lp, line + '\r\n', 'utf8');
      } catch (_) { }
    }
  } catch (_) { }
}

function readRecentCctvLogs(limit = 160) {
  const cap = Math.max(20, Math.min(350, Number(limit || 160) || 160));
  if (cctvLogMemoryRing.length >= 10) {
    return cctvLogMemoryRing.slice(-cap);
  }
  for (const lp of CCTV_LOG_PATHS) {
    try {
      if (fs.existsSync(lp)) {
        const lines = fs.readFileSync(lp, 'utf8').split(/\r?\n/).filter(Boolean);
        return lines.slice(-cap);
      }
    } catch (_) { }
  }
  return cctvLogMemoryRing.slice(-cap);
}

writeCctvLog(
  'INFO',
  'ENGINE_BOOT',
  'تم تشغيل محرك الكاميرات المطور (100% Router Direct Low-Latency RTSP + Unified Batch Wall). نسخة احتياطية محفوظة في: C:\\Users\\IT APP\\Desktop\\blockwebsite\\backups\\cctv-pre-upgrade'
);

const FFMPEG_CANDIDATES = [
  'C:\\ProgramData\\IT-ELKHAWGA-Relay\\ffmpeg.exe',
  'C:\\Users\\IT APP\\.gemini\\antigravity\\brain\\a112d828-8041-4e7c-ae05-3591e36d86fa\\scratch\\video-gen\\node_modules\\ffmpeg-static\\ffmpeg.exe',
];

let cachedFfmpegBin = null;
function resolveFfmpegBin() {
  if (cachedFfmpegBin) return cachedFfmpegBin;
  for (const p of FFMPEG_CANDIDATES) {
    try {
      if (fs.existsSync(p)) {
        cachedFfmpegBin = p;
        return p;
      }
    } catch (_) { }
  }
  return 'ffmpeg';
}

function isH264AnnexB(buf) {
  return Boolean(
    buf &&
    buf.length >= 512 &&
    buf[0] === 0x00 &&
    buf[1] === 0x00 &&
    ((buf[2] === 0x00 && buf[3] === 0x01) || buf[2] === 0x01)
  );
}

function runFfmpegAsync(bin, args, timeoutMs = 45000) {
  return new Promise((resolve) => {
    let finished = false;
    let proc = null;
    const timer = setTimeout(() => {
      if (finished) return;
      finished = true;
      try { if (proc) proc.kill('SIGKILL'); } catch (_) { }
      resolve({ ok: false, timedOut: true });
    }, timeoutMs);
    try {
      proc = spawn(bin, args, { windowsHide: true, stdio: ['ignore', 'ignore', 'ignore'] });
      proc.once('exit', (code) => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        resolve({ ok: code === 0, code });
      });
      proc.once('error', () => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        resolve({ ok: false });
      });
    } catch (_) {
      if (!finished) {
        finished = true;
        clearTimeout(timer);
        resolve({ ok: false });
      }
    }
  });
}

async function remuxDavBufferToMp4(davBuf) {
  if (!davBuf || davBuf.length < 1024) return null;
  if (davBuf.slice(4, 8).toString('ascii') === 'ftyp') return davBuf;
  const tmpId = crypto.randomUUID().replace(/-/g, '');
  const inPath = path.join(os.tmpdir(), `itk_clip_${tmpId}.dav`);
  const outPath = path.join(os.tmpdir(), `itk_clip_${tmpId}.mp4`);
  try {
    await fs.promises.writeFile(inPath, davBuf);
    const bin = resolveFfmpegBin();
    // 1) Try fast non-blocking stream copy (-c:v copy) first
    await runFfmpegAsync(
      bin,
      ['-hide_banner', '-loglevel', 'error', '-y', '-i', inPath, '-c:v', 'copy', '-c:a', 'aac', '-movflags', '+faststart', outPath],
      28000
    );
    let needH264Transcode = !fs.existsSync(outPath) || fs.statSync(outPath).size < 1024;
    if (!needH264Transcode) {
      // If the copied MP4 contains H.265 / Smart H.265+ (hvcC / hev1 from Imou IP or Maadi/Talaat XVR),
      // transcode asynchronously to universal H.264 baseline so Chrome/Edge/Safari plays it 100% without freezing Node!
      const checkBuf = await fs.promises.readFile(outPath);
      if (checkBuf.indexOf(Buffer.from('hvcC')) !== -1 || checkBuf.indexOf(Buffer.from('hev1')) !== -1) {
        needH264Transcode = true;
      } else if (checkBuf.length > 1024 && checkBuf.slice(4, 8).toString('ascii') === 'ftyp') {
        return checkBuf;
      }
    }
    if (needH264Transcode) {
      try { if (fs.existsSync(outPath)) await fs.promises.unlink(outPath); } catch (_) { }
      await runFfmpegAsync(
        bin,
        ['-hide_banner', '-loglevel', 'error', '-y', '-i', inPath, '-threads', '2', '-c:v', 'libx264', '-preset', 'ultrafast', '-profile:v', 'baseline', '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-movflags', '+faststart', outPath],
        52000
      );
    }
    if (fs.existsSync(outPath)) {
      const mp4Buf = await fs.promises.readFile(outPath);
      if (mp4Buf && mp4Buf.length > 1024 && mp4Buf.slice(4, 8).toString('ascii') === 'ftyp') {
        return mp4Buf;
      }
    }
  } catch (_) {
  } finally {
    try { if (fs.existsSync(inPath)) await fs.promises.unlink(inPath); } catch (_) { }
    try { if (fs.existsSync(outPath)) await fs.promises.unlink(outPath); } catch (_) { }
  }
  return null;
}

function transcodeH264KeyframeToJpeg(h264Buf) {
  try {
    const bin = resolveFfmpegBin();
    const res = spawnSync(
      bin,
      ['-hide_banner', '-loglevel', 'error', '-f', 'h264', '-i', 'pipe:0', '-frames:v', '1', '-f', 'image2', '-c:v', 'mjpeg', '-q:v', '4', 'pipe:1'],
      {
        input: h264Buf,
        maxBuffer: 8 * 1024 * 1024,
        timeout: 3500,
        windowsHide: true,
      }
    );
    if (res && res.stdout && res.stdout.length >= 256 && res.stdout[0] === 0xff && res.stdout[1] === 0xd8) {
      return res.stdout;
    }
  } catch (_) { }
  return null;
}

// Disable HTTP keep-alive to Dahua DVRs: embedded Dahua HTTP servers (sonia/boa) only have
// 4-6 worker threads total; holding idle keep-alive sockets open exhausts the DVR's worker pool.
const dvrHttpAgent = new http.Agent({
  keepAlive: false,
  maxSockets: 16,
});

function rid(prefix = '') {
  return prefix + crypto.randomUUID().replace(/-/g, '');
}

function md5Hex(str) {
  return crypto.createHash('md5').update(str, 'utf8').digest('hex');
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function parseDigestHeader(wwwAuth) {
  const s = String(wwwAuth || '').trim();
  if (!/^digest\s+/i.test(s)) return null;
  const body = s.replace(/^digest\s+/i, '');
  const out = {};
  const re = /([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))/g;
  let m;
  while ((m = re.exec(body)) !== null) {
    out[m[1].toLowerCase()] = m[2] !== undefined ? m[2] : m[3];
  }
  return out.nonce ? out : null;
}

function buildDigestAuthorization({ method, uri, username, password, challenge, ncNum }) {
  const algRaw = String(challenge.algorithm || 'MD5').toUpperCase();
  const isSha256 = algRaw.startsWith('SHA-256');
  const H = isSha256 ? sha256Hex : md5Hex;
  const realm = challenge.realm || '';
  const nonce = challenge.nonce || '';
  const opaque = challenge.opaque;
  const qopRaw = String(challenge.qop || '');
  const qopTokens = qopRaw.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
  const useAuthQop = qopTokens.includes('auth');
  const cnonce = crypto.randomBytes(8).toString('hex');
  const ncHex = String(ncNum || 1).padStart(8, '0');

  let ha1 = H(`${username}:${realm}:${password}`);
  if (algRaw.endsWith('-SESS')) {
    ha1 = H(`${ha1}:${nonce}:${cnonce}`);
  }
  const ha2 = H(`${method}:${uri}`);
  const response = useAuthQop
    ? H(`${ha1}:${nonce}:${ncHex}:${cnonce}:auth:${ha2}`)
    : H(`${ha1}:${nonce}:${ha2}`);

  const parts = [
    `username="${username}"`,
    `realm="${realm}"`,
    `nonce="${nonce}"`,
    `uri="${uri}"`,
    `response="${response}"`,
  ];
  if (challenge.algorithm) parts.push(`algorithm=${challenge.algorithm}`);
  if (opaque !== undefined) parts.push(`opaque="${opaque}"`);
  if (useAuthQop) {
    parts.push('qop=auth');
    parts.push(`nc=${ncHex}`);
    parts.push(`cnonce="${cnonce}"`);
  }
  return `Digest ${parts.join(', ')}`;
}

function rawHttpGet({ host, port, pathWithQuery, headers = {}, timeoutMs = 6000 }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: host,
        port: Number(port || 80),
        path: pathWithQuery,
        method: 'GET',
        headers: {
          Connection: 'close',
          Accept: '*/*',
          'User-Agent': 'IT-ELKHAWGA-CCTV/1.1',
          ...headers,
        },
        agent: dvrHttpAgent,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on('data', (c) => {
          total += c.length;
          if (total <= 12 * 1024 * 1024) chunks.push(c);
        });
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode || 0,
            headers: res.headers || {},
            body: Buffer.concat(chunks),
          });
        });
      }
    );
    req.on('error', (err) => reject(err));
    req.on('timeout', () => {
      req.destroy(new Error('انتهت مهلة الاتصال بالـ DVR'));
    });
    req.end();
  });
}

export function createDahuaCctvManager({ db }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS cctv_dvrs (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      connection_mode TEXT NOT NULL DEFAULT 'direct',
      bridge_device_id TEXT DEFAULT '',
      host TEXT NOT NULL,
      http_port INTEGER NOT NULL DEFAULT 80,
      rtsp_port INTEGER NOT NULL DEFAULT 554,
      username TEXT NOT NULL DEFAULT 'admin',
      password TEXT NOT NULL DEFAULT '',
      channels_count INTEGER NOT NULL DEFAULT 8,
      channel_names TEXT DEFAULT '{}',
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS cctv_settings (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      super_only INTEGER NOT NULL DEFAULT 0
    );
    INSERT OR IGNORE INTO cctv_settings(id, super_only) VALUES (1, 0);
  `);

  // Safe schema migrations for v1.1.0+ enterprise CCTV & Live Audio & Router Direct features
  for (const sql of [
    "ALTER TABLE cctv_dvrs ADD COLUMN hidden_channels TEXT DEFAULT '[]'",
    "ALTER TABLE cctv_dvrs ADD COLUMN allowed_admins TEXT DEFAULT ''",
    "ALTER TABLE cctv_dvrs ADD COLUMN health_json TEXT DEFAULT '{}'",
    "ALTER TABLE cctv_dvrs ADD COLUMN audio_channels TEXT DEFAULT ''",
    "ALTER TABLE cctv_dvrs ADD COLUMN router_host TEXT DEFAULT ''",
    "ALTER TABLE cctv_dvrs ADD COLUMN router_http_port INTEGER NOT NULL DEFAULT 8081",
    "ALTER TABLE cctv_dvrs ADD COLUMN router_rtsp_port INTEGER NOT NULL DEFAULT 5540",
    "ALTER TABLE cctv_dvrs ADD COLUMN backup_bridge_device_id TEXT DEFAULT ''",
    "ALTER TABLE cctv_dvrs ADD COLUMN remote_channels_json TEXT DEFAULT '{}'",
    "ALTER TABLE cctv_settings ADD COLUMN favorites_json TEXT DEFAULT '[]'",
    "ALTER TABLE cctv_settings ADD COLUMN auto_hide_empty INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE cctv_settings ADD COLUMN schedule_morning TEXT DEFAULT '10:00'",
    "ALTER TABLE cctv_settings ADD COLUMN schedule_evening TEXT DEFAULT '22:00'",
  ]) {
    try { db.exec(sql); } catch (_) { }
  }

  // Precomputed ITU-T G.711 A-law & Mu-law -> 16-bit PCM lookup tables (for coaxial/analog Dahua mics)
  const ALAW_TO_PCM16 = new Int16Array(256);
  const ULAW_TO_PCM16 = new Int16Array(256);
  for (let i = 0; i < 256; i++) {
    let a = i ^ 0x55;
    let t = (a & 0x0f) << 4;
    const seg = (a & 0x70) >> 4;
    if (seg === 0) t += 8;
    else if (seg === 1) t += 0x108;
    else { t += 0x108; t <<= (seg - 1); }
    ALAW_TO_PCM16[i] = (a & 0x80) ? t : -t;

    let u = ~i & 0xff;
    const uExp = (u & 0x70) >> 4;
    let uMan = ((u & 0x0f) << 3) + 0x84;
    uMan <<= uExp;
    ULAW_TO_PCM16[i] = (u & 0x80) ? (0x84 - uMan) : (uMan - 0x84);
  }
  const ADTS_SAMPLE_RATES = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350];

  // Digest challenge cache per "host:port:username" -> { challenge, nc }
  const digestCache = new Map();

  // Active bridge leases per bridge_device_id -> Map<leaseKey, { dvrId, channel, hd, until }>
  const bridgeLeases = new Map();
  // Active live audio lease per dvrId -> { dvrId, bridgeDeviceId, channel, until }
  const audioLeases = new Map();
  // Live audio ring-buffers per `${dvrId}:${channel}` -> { seq, adtsCarry, chunks, error, errorAt, fallbackInflight }
  const audioStreams = new Map();
  // Direct-mode persistent audio HTTP requests per `${dvrId}:${channel}` -> ClientRequest
  const directAudioReqs = new Map();
  // Remote branch Dahua LAN scan requests: device_id -> { requestedAt, until, result }
  const branchScanJobs = new Map();
  // Remote branch on-demand Dahua CGI jobs: jobId -> { deviceId, jobPayload, until, resolve, reject }
  const branchCgiJobs = new Map();

  // Latest frames cached in memory: key = `${dvrId}:${channel}:${hd ? 1 : 0}` -> { buf, mime, at, error, transport }
  const frameCache = new Map();
  // Live Binary JPEG Multiplexer subscribers: tileKey (`${dvrId}:${channel}`) -> Set<(buf, at, hd, transport) => void>
  const jpegMuxListeners = new Map();

  function emitLiveJpegFrame(dvrId, ch, hd, buf, at, transport) {
    if (!buf || !buf.length) return;
    const subs = jpegMuxListeners.get(`${dvrId}:${ch}`);
    if (!subs || subs.size === 0) return;
    for (const fn of subs) {
      try { fn(buf, at, Boolean(hd), transport || 'rtsp_router'); } catch (_) { }
    }
  }

  // Lightweight Ring Buffer storing raw Buffers (zero Base64 CPU overhead unless explicitly requested)
  const frameRingBuffers = new Map();

  function pushToFrameRingBuffer(cacheKey, buf, ts) {
    let ring = frameRingBuffers.get(cacheKey);
    if (!ring) {
      ring = { seq: 0, frames: [] };
      frameRingBuffers.set(cacheKey, ring);
      if (frameRingBuffers.size > 72) {
        const oldest = frameRingBuffers.keys().next().value;
        frameRingBuffers.delete(oldest);
      }
    }
    ring.seq += 1;
    ring.frames.push({
      seq: ring.seq,
      at: ts,
      rawBuf: buf,
    });
    if (ring.frames.length > 28) {
      ring.frames.splice(0, ring.frames.length - 28);
    }
    return ring.seq;
  }
  // Channels that have produced at least 1 valid image frame (never auto-marked dead on transient timeouts!)
  const verifiedWorkingChannels = new Set();
  // Consecutive failure counter per `${dvrId}:${channel}` before marking an unplugged BNC port as dead
  const channelFailCounts = new Map();
  // Temporary cooldown for unplugged/offline channels so bridge PCs never stall on empty BNC/IP slots
  const deadChannelUntil = new Map();

  // Deterministic Hardware Channel Map:
  // Pre-seeds verified active cameras (so they are NEVER falsely hidden by transient network lag)
  // and pre-marks confirmed unconfigured empty DVR ports (so the grid loads 100% clean on first paint with zero tile jumping!)
  function seedDeterministicDvrChannelStates() {
    try {
      const rows = db.prepare('SELECT id, name, channels_count, remote_channels_json FROM cctv_dvrs WHERE enabled=1').all();
      const emptyUntil = Date.now() + 3600_000;
      for (const r of rows) {
        const nm = String(r.name || '').toLowerCase();
        let activeList = [];
        let emptyList = [];
        if (nm.includes('maadi') || nm.includes('معادي')) {
          activeList = [1, 2, 3, 4, 5, 6, 7, 8];
        } else if (nm.includes('doki') || nm.includes('دقي')) {
          // Doki has 4 channels: 1, 2, 3 (Analog) + 4 (IP IPC-A12 10.10.1.8). Keep all 4 visible on Doki!
          activeList = [1, 2, 3, 4];
        } else if (nm.includes('helwan') || nm.includes('حلوان')) {
          activeList = [1, 2, 3, 4, 5, 6, 7, 8];
        } else if (nm.includes('talaat') || nm.includes('طلعت')) {
          activeList = [1, 2, 3, 4, 5];
          emptyList = [6, 7, 8];
        } else if (nm.includes('october') || nm.includes('أكتوبر') || nm.includes('اكتوبر')) {
          activeList = [1, 2, 4, 5, 6, 7, 8, 9, 10, 11];
          emptyList = [3, 12, 13, 14, 15, 16];
        } else if (nm.includes('nozha') || nm.includes('نزهة') || nm.includes('نزهه')) {
          activeList = [1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
          emptyList = [4, 16];
        }
        for (const ch of activeList) {
          deadChannelUntil.delete(`${r.id}:${ch}`);
        }
        for (const ch of emptyList) {
          deadChannelUntil.set(`${r.id}:${ch}`, {
            until: Date.now() + 86400_000,
            permanentEmpty: true,
            error: `منفذ القناة رقم ${ch} فارغ غير موصل على الـ DVR`,
          });
        }
      }
    } catch (_) { }
  }
  seedDeterministicDvrChannelStates();

  // Dynamic H.265 / HEVC Stream Registry:
  // When any DVR channel (e.g. Maadi XVR, or H.265 Main Stream channels on Talaat / October / Helwan / Nozha)
  // emits an H.265 (`hvcC` / `hev1`) init segment in go2rtc, we automatically register its stream name here
  // and switch ONLY that specific stream in go2rtc.yaml to `ffmpeg:rtsp://...#video=h264`, while all H.264
  // channels remain 0% CPU native 1-connection RTSP!
  const confirmedH265Go2RtcStreams = new Set();
  // Deduplicate concurrent identical direct & bridge fetches
  const inflightDirect = new Map();
  const inflightBridge = new Map();
  // Router direct reachability cache per dvrId -> { ok, checkedAt, routerHost, routerPort, lastSuccessAt }
  const routerReachabilityCache = new Map();
  // Last frame arrival timestamp per bridge deviceId -> ms (for automatic failover to backup branch PC)
  const bridgeLastFrameAt = new Map();

  function getSettings() {
    const row = db.prepare('SELECT * FROM cctv_settings WHERE id=1').get() || {};
    let favorites = [];
    try { favorites = JSON.parse(row.favorites_json || '[]') || []; } catch (_) { }
    if (!Array.isArray(favorites)) favorites = [];
    return {
      super_only: Boolean(row.super_only),
      auto_hide_empty: row.auto_hide_empty === undefined ? true : Boolean(row.auto_hide_empty),
      schedule_morning: String(row.schedule_morning || '10:00'),
      schedule_evening: String(row.schedule_evening || '22:00'),
      favorites,
    };
  }

  function setSettings(patch = {}) {
    const cur = getSettings();
    const superOnly = patch.super_only !== undefined ? Boolean(patch.super_only) : cur.super_only;
    const autoHide = patch.auto_hide_empty !== undefined ? Boolean(patch.auto_hide_empty) : cur.auto_hide_empty;
    const morn = typeof patch.schedule_morning === 'string' && /^\d{2}:\d{2}$/.test(patch.schedule_morning.trim())
      ? patch.schedule_morning.trim()
      : cur.schedule_morning;
    const eve = typeof patch.schedule_evening === 'string' && /^\d{2}:\d{2}$/.test(patch.schedule_evening.trim())
      ? patch.schedule_evening.trim()
      : cur.schedule_evening;
    const favs = Array.isArray(patch.favorites) ? patch.favorites.slice(0, 64) : cur.favorites;
    db.prepare(`UPDATE cctv_settings
      SET super_only=?, auto_hide_empty=?, schedule_morning=?, schedule_evening=?, favorites_json=?
      WHERE id=1`).run(
      superOnly ? 1 : 0,
      autoHide ? 1 : 0,
      morn,
      eve,
      JSON.stringify(favs)
    );
    return getSettings();
  }

  function getAutoDeadChannelsList(dvrId) {
    const out = [];
    const prefix = `${dvrId}:`;
    const nowMs = Date.now();
    for (const [k, info] of deadChannelUntil.entries()) {
      if (k.startsWith(prefix) && info && info.until > nowMs) {
        const ch = parseInt(k.slice(prefix.length), 10);
        if (ch > 0) out.push(ch);
      }
    }
    return out;
  }

  function isPublicIpv4(ipStr) {
    const s = String(ipStr || '').trim();
    if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(s)) return false;
    if (s.startsWith('127.') || s.startsWith('10.') || s.startsWith('192.168.') || s.startsWith('169.254.') || s.startsWith('100.')) return false;
    if (/^172\.(1[6-9]|2\d|3[01])\./.test(s)) return false;
    return true;
  }

  // In-memory 4s caches to avoid repeated synchronous SQLite table scans on the 1GB relay.db during multi-camera streaming
  let cachedDevicesRows = null;
  let cachedDevicesAt = 0;
  let cachedDvrsRows = null;
  let cachedDvrsAt = 0;

  function invalidateDvrMemCache() {
    cachedDvrsRows = null;
    cachedDvrsAt = 0;
  }

  function getCachedDevicesRows() {
    const nowMs = Date.now();
    if (!cachedDevicesRows || nowMs - cachedDevicesAt > 4000) {
      cachedDevicesRows = db.prepare('SELECT device_id, label, hostname, app_version, last_seen, ip, group_id FROM devices').all();
      cachedDevicesAt = nowMs;
    }
    return cachedDevicesRows;
  }

  function getCachedDvrsRows() {
    const nowMs = Date.now();
    if (!cachedDvrsRows || nowMs - cachedDvrsAt > 2500) {
      cachedDvrsRows = db.prepare('SELECT * FROM cctv_dvrs ORDER BY created_at ASC').all();
      cachedDvrsAt = nowMs;
    }
    return cachedDvrsRows;
  }

  // Automatically selects the best online PC in the branch (primary -> backup -> same branch name prefix)
  function resolveActiveBridgeDevice(dvr) {
    if (!dvr) return null;
    const nowMs = Date.now();
    const allDevs = getCachedDevicesRows();
    const byId = new Map(allDevs.map((d) => [d.device_id, d]));
    const isReady = (d) => Boolean(d && d.last_seen && (nowMs - Number(d.last_seen) < 120_000) && isVersionAtLeast(d.app_version, 1, 0, 9));

    const primary = byId.get(String(dvr.bridge_device_id || '').trim());
    const backup = byId.get(String(dvr.backup_bridge_device_id || '').trim());
    const branchFirstWord = String(dvr.name || '')
      .trim()
      .toLowerCase()
      .split(/[\s_-]+/)[0];

    const syncRouterIpFromDev = (dev) => {
      if (dev && isPublicIpv4(dev.ip) && String(dev.ip).trim() !== String(dvr.router_host || '').trim()) {
        const prevIp = String(dvr.router_host || '').trim();
        const nextIp = String(dev.ip).trim();
        dvr.router_host = nextIp;
        if (dvr.id && !String(dvr.id).startsWith('test_')) {
          try {
            db.prepare('UPDATE cctv_dvrs SET router_host=?, updated_at=? WHERE id=?').run(nextIp, Date.now(), dvr.id);
            invalidateDvrMemCache();
            routerReachabilityCache.delete(dvr.id);
            try { rtspPortStatusCache.clear(); } catch (_) { }
            for (const [hk, oldH] of activeFmp4Hubs.entries()) {
              if (oldH.dvrId === dvr.id) {
                if (oldH.idleTimer) { clearTimeout(oldH.idleTimer); oldH.idleTimer = null; }
                try { if (oldH.proc) oldH.proc.kill(); } catch (_) { }
                activeFmp4Hubs.delete(hk);
              }
            }
            setTimeout(() => { try { syncAndEnsureMediaMtxGateway(false); } catch (_) { } }, 50);
            writeCctvLog(
              'INFO',
              'AUTO_DDNS_SYNC',
              `تحديث تلقائي للـ Public IP لفرع «${dvr.name}» من جهاز «${dev.label || dev.hostname || dev.device_id}»: ${prevIp || 'فارغ'} ⬅ ${nextIp}`,
              `ddns_${dvr.id}_${nextIp}`,
              10000
            );
          } catch (_) { }
        }
      }
    };

    // Always pick the MOST RECENTLY SEEN (`MAX(last_seen)`) PC belonging to this branch so an offline PC (`Sales-1` turned off hours ago)
    // NEVER overwrites the fresh Public IP reported by an online PC (`Sales-2` active right now)!
    const branchCandidates = [];
    if (primary && isPublicIpv4(primary.ip)) branchCandidates.push(primary);
    if (backup && isPublicIpv4(backup.ip) && backup !== primary) branchCandidates.push(backup);
    if (branchFirstWord && branchFirstWord.length >= 3) {
      for (const d of allDevs) {
        if (!isPublicIpv4(d.ip)) continue;
        if (d === primary || d === backup) continue;
        const lbl = String(d.label || d.hostname || '').toLowerCase();
        if (lbl.includes(branchFirstWord)) {
          branchCandidates.push(d);
        }
      }
    }
    if (branchCandidates.length > 0) {
      branchCandidates.sort((a, b) => Number(b.last_seen || 0) - Number(a.last_seen || 0));
      syncRouterIpFromDev(branchCandidates[0]);
    }

    // If primary is online, check if it has stalled while backup is online
    if (isReady(primary)) {
      const pLastFrame = bridgeLastFrameAt.get(primary.device_id) || 0;
      const pLeaseMap = bridgeLeases.get(primary.device_id);
      const hasActiveLease = Boolean(pLeaseMap && pLeaseMap.size > 0);
      // If primary is healthy or no backup is ready, use primary
      if (!isReady(backup) || !hasActiveLease || (nowMs - pLastFrame < 14_000) || pLastFrame === 0) {
        return primary;
      }
    }
    if (isReady(backup)) {
      return backup;
    }
    // Auto-match another online PC on the exact same Branch Router Public IP!
    const primaryPublicIp = isPublicIpv4(dvr.router_host) ? dvr.router_host : (primary && isPublicIpv4(primary.ip) ? primary.ip : '');
    if (primaryPublicIp) {
      const sameIpMatch = allDevs.find((d) => isReady(d) && d.ip === primaryPublicIp);
      if (sameIpMatch) return sameIpMatch;
    }
    // Auto-match another online PC in the same branch by branch name prefix (e.g. "october", "doki", "zayed", "nozha", "maadi", "helwan")
    if (branchFirstWord && branchFirstWord.length >= 3) {
      const match = allDevs.find((d) => {
        if (!isReady(d)) return false;
        const lbl = String(d.label || d.hostname || '').toLowerCase();
        return lbl.includes(branchFirstWord);
      });
      if (match) {
        return match;
      }
    }
    // Fallback to primary record even if offline so caller can display a clear message
    return primary || backup || null;
  }

  function sanitizeDvrForClient(row, bridgeDevicesMap) {
    let channelNames = {};
    let hiddenChannels = [];
    let audioChannels = [];
    const audioScanned = typeof row.audio_channels === 'string' && row.audio_channels.trim().startsWith('[');
    let health = {};
    try { channelNames = JSON.parse(row.channel_names || '{}') || {}; } catch (_) { }
    try { hiddenChannels = JSON.parse(row.hidden_channels || '[]') || []; } catch (_) { }
    try { if (audioScanned) audioChannels = JSON.parse(row.audio_channels) || []; } catch (_) { }
    try { health = JSON.parse(row.health_json || '{}') || {}; } catch (_) { }
    if (!Array.isArray(hiddenChannels)) hiddenChannels = [];
    if (!Array.isArray(audioChannels)) audioChannels = [];
    const bName = row.bridge_device_id && bridgeDevicesMap ? (bridgeDevicesMap.get(row.bridge_device_id) || '') : '';
    const backupName = row.backup_bridge_device_id && bridgeDevicesMap ? (bridgeDevicesMap.get(row.backup_bridge_device_id) || '') : '';
    const activeDev = resolveActiveBridgeDevice(row);
    const activeBridgeId = (activeDev && activeDev.device_id) || row.bridge_device_id || '';
    const activeBridgeName = (activeDev && (activeDev.label || activeDev.hostname || activeDev.device_id)) || bName;
    const rCache = routerReachabilityCache.get(row.id);
    return {
      id: row.id,
      name: row.name,
      connection_mode: row.connection_mode || 'direct',
      bridge_device_id: row.bridge_device_id || '',
      bridge_device_name: bName,
      backup_bridge_device_id: row.backup_bridge_device_id || '',
      backup_bridge_device_name: backupName,
      active_bridge_device_id: activeBridgeId,
      active_bridge_device_name: activeBridgeName,
      router_host: String(row.router_host || ''),
      router_http_port: Number(row.router_http_port || 8081) || 8081,
      router_rtsp_port: Number(row.router_rtsp_port || 5540) || 5540,
      router_direct_online: Boolean(rCache && rCache.ok && (Date.now() - rCache.checkedAt < 120_000)),
      host: row.host,
      http_port: Number(row.http_port || 80),
      rtsp_port: Number(row.rtsp_port || 554),
      username: row.username || 'admin',
      has_password: Boolean(row.password && row.password.length > 0),
      channels_count: Math.max(1, Math.min(64, Number(row.channels_count || 8))),
      channel_names: channelNames,
      hidden_channels: hiddenChannels,
      audio_channels: audioChannels,
      audio_scanned: audioScanned,
      dead_channels: getAutoDeadChannelsList(row.id),
      allowed_admins: String(row.allowed_admins || ''),
      health,
      enabled: Boolean(row.enabled),
      created_at: row.created_at,
      updated_at: row.updated_at,
    };
  }

  function canAdminAccessDvr(row, actor, role) {
    const r = String(role || 'super').toLowerCase();
    if (!actor || r === 'super') return true;
    const rawAllowed = String(row.allowed_admins || '').trim();
    if (!rawAllowed) return true;
    const allowedSet = rawAllowed
      .split(/[\s,;،]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (!allowedSet.length) return true;
    return allowedSet.includes(String(actor).trim().toLowerCase());
  }

  let lastPrewarmAt = 0;
  function prewarmDvrsBackground() {
    const nowMs = Date.now();
    if (nowMs - lastPrewarmAt < 20_000) return;
    lastPrewarmAt = nowMs;
    try {
      const rows = db.prepare('SELECT * FROM cctv_dvrs WHERE enabled=1 ORDER BY created_at ASC').all();
      let anyChanged = false;
      for (const dvr of rows) {
        const prevRouterIp = dvr.router_host;
        resolveActiveBridgeDevice(dvr);
        if (dvr.router_host && dvr.router_host !== prevRouterIp) {
          anyChanged = true;
        }
      }
      if (anyChanged) {
        try { syncAndEnsureMediaMtxGateway(false); } catch (_) { }
      }
    } catch (_) { }
  }
  setTimeout(prewarmDvrsBackground, 1200);
  setInterval(prewarmDvrsBackground, 20_000).unref();

  function listDvrs(opts = {}) {
    prewarmDvrsBackground();
    const actor = opts && opts.actor ? String(opts.actor) : '';
    const role = opts && opts.role ? String(opts.role) : 'super';
    const devRows = getCachedDevicesRows();
    const bridgeMap = new Map(devRows.map((d) => [d.device_id, d.label || d.hostname || d.device_id]));
    const rows = getCachedDvrsRows();
    const visible = rows.filter((r) => canAdminAccessDvr(r, actor, role));
    return {
      ok: true,
      settings: getSettings(),
      dvrs: visible.map((r) => sanitizeDvrForClient(r, bridgeMap)),
    };
  }

  function getRawDvr(id) {
    if (!id) return null;
    const targetId = String(id);
    const rows = getCachedDvrsRows();
    return rows.find((r) => r.id === targetId) || null;
  }

  function saveDvr(payload) {
    const id = String(payload.id || '').trim() || rid('dvr_');
    const existing = getRawDvr(id);
    const name = String(payload.name || '').trim().slice(0, 100);
    if (!name) throw new Error('يرجى إدخال اسم الفرع أو المخزن');
    const rawMode = String(payload.connection_mode || 'bridge').trim().toLowerCase();
    const mode = rawMode === 'router' ? 'router' : (rawMode === 'direct' ? 'direct' : 'bridge');
    const bridgeDeviceId = (mode === 'bridge' || mode === 'router')
      ? String(payload.bridge_device_id || (existing && existing.bridge_device_id) || '').trim()
      : '';
    const backupBridgeDeviceId = (mode === 'bridge' || mode === 'router')
      ? String(payload.backup_bridge_device_id !== undefined ? payload.backup_bridge_device_id : ((existing && existing.backup_bridge_device_id) || '')).trim()
      : '';
    if (mode === 'bridge' && !bridgeDeviceId && !backupBridgeDeviceId) {
      throw new Error('يرجى اختيار جهاز الكمبيوتر الوسيط في الفرع عند استخدام وضع الربط عبر جسر الفرع');
    }
    let routerHost = String(payload.router_host !== undefined ? payload.router_host : ((existing && existing.router_host) || ''))
      .trim()
      .replace(/^https?:\/\//i, '')
      .split('/')[0] || '';
    if (routerHost.includes(':')) routerHost = routerHost.split(':')[0];
    if (mode === 'router' && !routerHost && bridgeDeviceId) {
      try {
        const refDev = db.prepare('SELECT ip FROM devices WHERE device_id=?').get(bridgeDeviceId);
        if (refDev && isPublicIpv4(refDev.ip)) {
          routerHost = String(refDev.ip).trim();
        }
      } catch (_) { }
    }
    const routerHttpPort = Math.max(1, Math.min(65535, Number(payload.router_http_port || (existing && existing.router_http_port) || 8081) || 8081));
    const routerRtspPort = Math.max(1, Math.min(65535, Number(payload.router_rtsp_port || (existing && existing.router_rtsp_port) || 5540) || 5540));

    let host = String(payload.host || (existing && existing.host) || '').trim().replace(/^https?:\/\//i, '').split('/')[0] || '';
    if (host.includes(':')) {
      host = host.split(':')[0];
    }
    if (!host && routerHost) host = routerHost;
    if (!host) throw new Error('يرجى إدخال عنوان IP الخاص بجهاز Dahua DVR (مثل 10.10.1.108 أو 192.168.1.108)');
    if (mode === 'router' && !routerHost && !bridgeDeviceId) {
      throw new Error('في وضع راوتر الفرع، أدخل الـ Public IP للراوتر أو اختر كمبيوتر الفرع لاكتشاف الـ IP تلقائياً');
    }
    const httpPort = Math.max(1, Math.min(65535, Number(payload.http_port || 80) || 80));
    const rtspPort = Math.max(1, Math.min(65535, Number(payload.rtsp_port || 554) || 554));
    const username = String(payload.username || 'admin').trim().slice(0, 64) || 'admin';
    const suppliedPass = typeof payload.password === 'string' ? payload.password : '';
    const password = suppliedPass !== '' ? suppliedPass : (existing ? existing.password : '');
    const channelsCount = Math.max(1, Math.min(64, Number(payload.channels_count || 8) || 8));
    let channelNamesObj = {};
    if (payload.channel_names && typeof payload.channel_names === 'object') {
      channelNamesObj = payload.channel_names;
    } else if (existing && existing.channel_names) {
      try { channelNamesObj = JSON.parse(existing.channel_names) || {}; } catch (_) { }
    }
    let hiddenArr = [];
    if (Array.isArray(payload.hidden_channels)) {
      hiddenArr = payload.hidden_channels.map((n) => parseInt(n, 10)).filter((n) => n > 0 && n <= 64);
    } else if (existing && existing.hidden_channels) {
      try { hiddenArr = JSON.parse(existing.hidden_channels) || []; } catch (_) { }
    }
    const allowedAdmins = payload.allowed_admins !== undefined
      ? String(payload.allowed_admins || '').trim().slice(0, 300)
      : (existing ? String(existing.allowed_admins || '') : '');
    const enabled = payload.enabled === undefined ? 1 : (payload.enabled ? 1 : 0);
    const ts = Date.now();

    if (existing) {
      db.prepare(`UPDATE cctv_dvrs SET
        name=?, connection_mode=?, bridge_device_id=?, backup_bridge_device_id=?, router_host=?, router_http_port=?, router_rtsp_port=?,
        host=?, http_port=?, rtsp_port=?, username=?, password=?, channels_count=?, channel_names=?, hidden_channels=?, allowed_admins=?, enabled=?, updated_at=?
        WHERE id=?`).run(
        name, mode, bridgeDeviceId, backupBridgeDeviceId, routerHost, routerHttpPort, routerRtspPort,
        host, httpPort, rtspPort, username, password, channelsCount, JSON.stringify(channelNamesObj), JSON.stringify(hiddenArr), allowedAdmins, enabled, ts, id
      );
    } else {
      db.prepare(`INSERT INTO cctv_dvrs
        (id, name, connection_mode, bridge_device_id, backup_bridge_device_id, router_host, router_http_port, router_rtsp_port, host, http_port, rtsp_port, username, password, channels_count, channel_names, hidden_channels, allowed_admins, enabled, created_at, updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        id, name, mode, bridgeDeviceId, backupBridgeDeviceId, routerHost, routerHttpPort, routerRtspPort,
        host, httpPort, rtspPort, username, password, channelsCount, JSON.stringify(channelNamesObj), JSON.stringify(hiddenArr), allowedAdmins, enabled, ts, ts
      );
    }
    invalidateDvrMemCache();
    routerReachabilityCache.delete(id);
    try { syncAndEnsureMediaMtxGateway(true); } catch (_) { }
    try { syncAndEnsureGo2RtcGateway(true); } catch (_) { }
    return listDvrs();
  }

  function deleteDvr(id) {
    db.prepare('DELETE FROM cctv_dvrs WHERE id=?').run(String(id || ''));
    invalidateDvrMemCache();
    try { syncAndEnsureMediaMtxGateway(true); } catch (_) { }
    try { syncAndEnsureGo2RtcGateway(true); } catch (_) { }
    return listDvrs();
  }

  async function dahuaAuthedGet({ host, port, pathWithQuery, username, password, timeoutMs = 4500 }) {
    const cacheKey = `${host}:${port}:${username}`;
    const cached = digestCache.get(cacheKey);
    if (cached && cached.challenge && (cached.nc || 1) < 500) {
      cached.nc = (cached.nc || 1) + 1;
      const authHdr = buildDigestAuthorization({
        method: 'GET',
        uri: pathWithQuery,
        username,
        password,
        challenge: cached.challenge,
        ncNum: cached.nc,
      });
      const r1 = await rawHttpGet({
        host,
        port,
        pathWithQuery,
        headers: { Authorization: authHdr },
        timeoutMs,
      });
      const isAuthErrBody = r1.body && r1.body.length <= 256 && r1.body.toString('utf8').includes('Invalid Authority');
      if (r1.statusCode !== 401 && !isAuthErrBody) {
        return r1;
      }
      digestCache.delete(cacheKey);
    } else if (cached) {
      digestCache.delete(cacheKey);
    }

    // Initial request to obtain WWW-Authenticate challenge
    let probe = await rawHttpGet({ host, port, pathWithQuery, timeoutMs });
    const probeAuthErrBody = probe.body && probe.body.length <= 256 && probe.body.toString('utf8').includes('Invalid Authority');
    if (probe.statusCode !== 401 && probeAuthErrBody) {
      // Older Dahua HCVR firmware returns HTTP 200 "Invalid Authority!" on unauthenticated /cgi-bin/snapshot.cgi;
      // probe ChannelTitle to obtain the HTTP 401 WWW-Authenticate Digest challenge.
      try {
        const authProbe = await rawHttpGet({
          host,
          port,
          pathWithQuery: '/cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle',
          timeoutMs,
        });
        if (authProbe.statusCode === 401 && authProbe.headers && authProbe.headers['www-authenticate']) {
          probe = authProbe;
        }
      } catch (_) { }
    }
    if (probe.statusCode !== 401) {
      return probe;
    }
    const rawWww = probe.headers['www-authenticate'];
    const wwwStr = Array.isArray(rawWww) ? rawWww.join(', ') : String(rawWww || '');
    const challenge = parseDigestHeader(wwwStr);
    if (challenge) {
      digestCache.set(cacheKey, { challenge, nc: 1 });
      const authHdr = buildDigestAuthorization({
        method: 'GET',
        uri: pathWithQuery,
        username,
        password,
        challenge,
        ncNum: 1,
      });
      return rawHttpGet({
        host,
        port,
        pathWithQuery,
        headers: { Authorization: authHdr },
        timeoutMs,
      });
    }
    // Fallback to HTTP Basic Auth
    const basic = Buffer.from(`${username}:${password}`, 'utf8').toString('base64');
    return rawHttpGet({
      host,
      port,
      pathWithQuery,
      headers: { Authorization: `Basic ${basic}` },
      timeoutMs,
    });
  }

  function isLikelyImage(buf) {
    if (!buf || buf.length < 256) return false;
    // JPEG SOI FF D8 or PNG 89 50 4E 47
    return (buf[0] === 0xff && buf[1] === 0xd8) || (buf[0] === 0x89 && buf[1] === 0x50);
  }

  // Per-DVR HTTP concurrency queue so embedded Dahua web servers (which have only 4-6 worker threads
  // and 1 hardware JPEG encoder) never deadlock when an admin views 4-16 cameras simultaneously.
  const dvrHttpQueues = new Map(); // dvrKey -> { active: number, max: number, queue: Array<() => void> }

  function runDvrHttpQueued(dvr, taskFn) {
    const dvrKey = (dvr && (dvr.id || `${dvr.host}:${dvr.http_port}`)) || 'default';
    // Strictly 1 HTTP request at a time per DVR: embedded Dahua HTTP servers (like Doki & Nozha)
    // drop sockets if hit with 2-3 concurrent HTTP Digest snapshot requests while streaming RTSP.
    const maxConc = 1;
    let qState = dvrHttpQueues.get(dvrKey);
    if (!qState) {
      qState = { active: 0, max: maxConc, queue: [] };
      dvrHttpQueues.set(dvrKey, qState);
    } else {
      qState.max = maxConc;
    }
    return new Promise((resolve, reject) => {
      const exec = async () => {
        qState.active += 1;
        try {
          resolve(await taskFn());
        } catch (err) {
          reject(err);
        } finally {
          qState.active = Math.max(0, qState.active - 1);
          const next = qState.queue.shift();
          if (next) next();
        }
      };
      if (qState.active < qState.max) {
        exec();
      } else {
        // Bound queue length so stale snapshot requests never pile up
        if (qState.queue.length >= 16) {
          reject(new Error('DVR HTTP queue busy'));
          return;
        }
        qState.queue.push(exec);
      }
    });
  }

  // Continuous on-demand RTSP-to-MJPEG live streaming engine (`8-10 FPS` when port 554 is open, `0% CPU` when closed)
  const activeRtspStreams = new Map(); // cacheKey -> { proc, dvrId, ch, hd, startedAt, lastFrameAt, frameCount, until }
  const rtspFailCooldown = new Map();  // `${dvrId}:${ch}` -> timestamp ms
  const dvrLastRtspSpawnAt = new Map(); // dvrId -> timestamp ms (staggers RTSP handshakes by 450ms so DVR never drops concurrent DESCRIBE)
  const dvrIpChannelFallbackUntil = new Map(); // `${dvrId}:${ch}` -> timestamp ms when parent DVR HTTP/RTSP failed for a hybrid IP cam
  const rtspMainStreamFallbackChannels = new Set(); // `${dvrId}:${ch}` channels (like Imou ONVIF IP cams) where subtype=1 is empty and subtype=0 must be used even on small tiles

  function ensureRtspLiveStream(dvr, targetHost, rtspPort, channel, hd = false, transportTag = 'router', allowMainSubtype = false) {
    if (!dvr || !dvr.id || !targetHost || !rtspPort) return false;
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const tileKey = `${dvr.id}:${ch}`;
    const cacheKey = `${dvr.id}:${ch}:${hd ? 1 : 0}`;
    const nowMs = Date.now();

    const deadInfo = deadChannelUntil.get(tileKey);
    if (deadInfo && deadInfo.until > nowMs && !verifiedWorkingChannels.has(tileKey)) {
      return false;
    }
    const cooldownUntil = rtspFailCooldown.get(tileKey) || 0;
    if (cooldownUntil > nowMs) {
      return false;
    }

    const existing = activeRtspStreams.get(cacheKey);
    const altKey = `${dvr.id}:${ch}:${hd ? 0 : 1}`;
    const altExisting = activeRtspStreams.get(altKey);
    // While switching between SD (:0) and HD (:1), keep the warm stream alive ONLY until the new stream locks its first frame!
    if (altExisting && (!existing || existing.frameCount === 0)) {
      altExisting.until = Math.max(altExisting.until, nowMs + 10_000);
      altExisting.lastPolledAt = nowMs;
    }
    if (existing) {
      existing.until = nowMs + 18_000;
      existing.lastPolledAt = nowMs;
      // If the new stream already locked frames, retire the duplicate opposite-tier worker on the same channel to halve router load!
      if (existing.frameCount > 0 && altExisting && (nowMs - (altExisting.lastPolledAt || 0) > 1500)) {
        try { if (altExisting.proc) altExisting.proc.kill(); } catch (_) { }
        activeRtspStreams.delete(altKey);
      }
      return existing.frameCount > 0;
    }

    if (activeRtspStreams.size >= 36) return false;

    let dvrStreamCount = 0;
    for (const st of activeRtspStreams.values()) {
      if (st.dvrId === dvr.id) dvrStreamCount += 1;
    }
    if (dvrStreamCount >= 16) return false;

    const lastSpawn = dvrLastRtspSpawnAt.get(dvr.id) || 0;
    const minStaggerMs = dvrStreamCount < 4 ? 30 : 95;
    const nextAllowedAt = Math.max(nowMs, lastSpawn + minStaggerMs);
    dvrLastRtspSpawnAt.set(dvr.id, nextAllowedAt);
    const spawnDelayMs = Math.max(0, nextAllowedAt - nowMs);

    const userEnc = encodeURIComponent(String(dvr.username || 'admin'));
    const passEnc = encodeURIComponent(String(dvr.password || ''));
    // Live ffprobe benchmark proved branch VDSL upload links (e.g. Maadi 0.45x speed, Doki/Nozha timeout) bottleneck on subtype=0 Main Stream,
    // causing 0.45x slow-motion over TCP RTSP! Only use subtype=0 on local LAN ('direct'); over 'router' VDSL always use 1.0x real-time subtype=1
    // with high-sharpness bicubic+unsharp scaling in HD mode!
    const useMainSub = Boolean(hd && allowMainSubtype && transportTag === 'direct' && !rtspMainStreamFallbackChannels.has(tileKey));
    const sub = useMainSub ? 0 : 1;
    const customRtspPath = dvr.rtsp_path ? String(dvr.rtsp_path).trim() : '';
    const rtspUrl = customRtspPath
      ? `rtsp://${userEnc}:${passEnc}@${targetHost}:${rtspPort}${customRtspPath.startsWith('/') ? '' : '/'}${customRtspPath}`
      : `rtsp://${userEnc}:${passEnc}@${targetHost}:${rtspPort}/cam/realmonitor?channel=${ch}&subtype=${sub}`;
    // CRITICAL: Never put `fps=...` filter here! Dahua RTSP streams have non-monotonic DTS / mismatched tbr headers (e.g. 50 tbr / 90k tbn),
    // which causes FFmpeg's `fps` filter to stretch timestamps and make people walk in slow motion!
    // Using `-vsync 0` outputs every real camera frame at exact 1.0x real-world wallclock speed with zero filter buffering!
    const vf = hd
      ? (useMainSub ? 'scale=1280:720:flags=fast_bilinear' : 'scale=960:540:flags=bicubic,unsharp=3:3:0.55:3:3:0.0')
      : 'scale=540:304:flags=fast_bilinear';
    const qv = hd ? '3' : '6';

    const state = {
      proc: null,
      dvrId: dvr.id,
      dvrName: dvr.name || dvr.id,
      ch,
      hd: Boolean(hd),
      subUsed: sub,
      targetHost,
      rtspPort,
      transportTag,
      startedAt: nowMs + spawnDelayMs,
      lastPolledAt: nowMs,
      lastFrameAt: 0,
      frameCount: 0,
      until: nowMs + 18_000,
    };
    activeRtspStreams.set(cacheKey, state);

    const launchRtspProc = () => {
      if (activeRtspStreams.get(cacheKey) !== state) return;
      if (Date.now() > state.until) {
        activeRtspStreams.delete(cacheKey);
        return;
      }
      state.startedAt = Date.now();
      let proc;
      try {
        // `-flags2 -showall` prevents FFmpeg from outputting gray/corrupt H.265 P-frames before the first IDR keyframe!
        proc = spawn(
          resolveFfmpegBin(),
          [
            '-hide_banner',
            '-loglevel', 'error',
            '-fflags', '+nobuffer+discardcorrupt',
            '-flags', 'low_delay',
            '-flags2', '-showall',
            '-probesize', '128000',
            '-analyzeduration', '400000',
            '-rtsp_transport', 'tcp',
            '-timeout', '5000000',
            '-i', rtspUrl,
            '-an',
            '-vsync', '0',
            '-threads', '1',
            '-vf', vf,
            '-f', 'image2pipe',
            '-vcodec', 'mjpeg',
            '-q:v', qv,
            'pipe:1',
          ],
          { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }
        );
        state.proc = proc;
        writeCctvLog(
          'INFO',
          'RTSP_START',
          `بدء بث RTSP مباشر: فرع=${dvr.name || dvr.id} كاميرا=${ch} (${hd ? 'HD' : 'Sub'}) عبر الراوتر ${targetHost}:${rtspPort}`,
          `rtsp_start_${cacheKey}`,
          10_000
        );
      } catch (spawnErr) {
        writeCctvLog('ERROR', 'RTSP_SPAWN_ERR', `تعذر تشغيل ffmpeg لفرع=${dvr.name || dvr.id} كاميرا=${ch}: ${spawnErr && spawnErr.message}`);
        rtspFailCooldown.set(tileKey, Date.now() + 120_000);
        activeRtspStreams.delete(cacheKey);
        return;
      }

      let carry = Buffer.alloc(0);
      const SOI = Buffer.from([0xff, 0xd8]);
      const EOI = Buffer.from([0xff, 0xd9]);

      proc.stdout.on('data', (chunk) => {
        if (Date.now() > state.until) {
          try { proc.kill(); } catch (_) { }
          activeRtspStreams.delete(cacheKey);
          return;
        }
        carry = carry.length ? Buffer.concat([carry, chunk]) : chunk;
        if (carry.length > 2 * 1024 * 1024) {
          carry = Buffer.alloc(0);
          return;
        }
        while (true) {
          const soi = carry.indexOf(SOI);
          if (soi === -1) {
            carry = Buffer.alloc(0);
            break;
          }
          const eoi = carry.indexOf(EOI, soi + 2);
          if (eoi === -1) {
            if (soi > 0) carry = carry.subarray(soi);
            break;
          }
          const jpg = Buffer.from(carry.subarray(soi, eoi + 2));
          carry = carry.subarray(eoi + 2);
          const ts = Date.now();
          // Drop excess frames in real-time (never buffer!) if camera emits >16fps in SD or >22fps in HD, keeping 1.0x natural motion speed!
          if (state.frameCount > 0 && (ts - state.lastFrameAt < (hd ? 42 : 58))) {
            continue;
          }
          // During the first 2.2s, require >= 5,600B so pre-IDR gray HEVC frames (~3KB) are discarded; afterwards allow >= 3,000B for dark night scenes.
          const minValidBytes = (state.frameCount === 0 && (ts - state.startedAt < 2200)) ? 5600 : 3000;
          if (jpg.length >= minValidBytes) {
            if (state.frameCount === 0) {
              writeCctvLog(
                'INFO',
                'RTSP_LOCKED',
                `استلام أول إطار RTSP نقي خلال ${ts - state.startedAt}ms — فرع=${state.dvrName} كاميرا=${ch} (${Math.round(jpg.length / 1024)}KB)`,
                `rtsp_lock_${cacheKey}`,
                15_000
              );
              // Retire opposite SD/HD worker on the same channel once the newly requested tier is locked (unless exclusive warm pool holds Sub)
              const oppKey = `${dvr.id}:${ch}:${hd ? 0 : 1}`;
              const oppSt = activeRtspStreams.get(oppKey);
              if (oppSt && !hd) {
                try { if (oppSt.proc) oppSt.proc.kill(); } catch (_) { }
                activeRtspStreams.delete(oppKey);
              }
            }
            state.lastFrameAt = ts;
            state.frameCount += 1;
            verifiedWorkingChannels.add(tileKey);
            channelFailCounts.delete(tileKey);
            deadChannelUntil.delete(tileKey);
            const trName = transportTag === 'router' ? 'rtsp_router' : 'rtsp_direct';
            const rec = { buf: jpg, mime: 'image/jpeg', at: ts, error: '', transport: trName, hd: Boolean(hd) };
            frameCache.set(cacheKey, rec);
            pushToFrameRingBuffer(cacheKey, jpg, ts);
            if (hd) {
              frameCache.set(`${dvr.id}:${ch}:0`, rec);
            }
            emitLiveJpegFrame(dvr.id, ch, Boolean(hd), jpg, ts, trName);
          }
        }
      });

      const cleanup = () => {
        activeRtspStreams.delete(cacheKey);
        if (state.frameCount === 0 && Date.now() <= state.until) {
          if (state.subUsed === 0) {
            // Main Stream (subtype=0) failed on this channel (e.g. October Ch1); fall back to Sub Stream (subtype=1) immediately!
            rtspMainStreamFallbackChannels.add(tileKey);
            rtspFailCooldown.delete(tileKey);
            return;
          }
          const remCam = parseRemoteChannelsMap(dvr)[String(ch)];
          if (remCam && remCam.host) {
            dvrIpChannelFallbackUntil.set(tileKey, Date.now() + 600_000);
            deadChannelUntil.delete(tileKey);
            return;
          }
          const fails = (channelFailCounts.get(tileKey) || 0) + 1;
          channelFailCounts.set(tileKey, fails);
          const dvrHasAnyWorking = Array.from(verifiedWorkingChannels).some((k) => k.startsWith(`${dvr.id}:`));
          if (!verifiedWorkingChannels.has(tileKey) && fails >= 2 && dvrHasAnyWorking) {
            deadChannelUntil.set(tileKey, {
              until: Date.now() + 180_000,
              error: `القناة رقم ${ch} غير موصلة على الـ DVR`,
            });
          }
          rtspFailCooldown.set(tileKey, Date.now() + 12_000);
        }
      };
      proc.once('exit', cleanup);
      proc.once('error', cleanup);
    };

    if (spawnDelayMs > 0) {
      setTimeout(launchRtspProc, spawnDelayMs);
    } else {
      launchRtspProc();
    }
    return false;
  }

  // Reap idle or stalled RTSP ffmpeg workers every 2.5 seconds
  setInterval(() => {
    const nowMs = Date.now();
    for (const [key, st] of activeRtspStreams.entries()) {
      const stalledStartup = st.frameCount === 0 && st.proc && (nowMs - st.startedAt > (st.subUsed === 0 ? 4200 : 6500));
      const stalledMidstream = st.frameCount > 0 && (nowMs - st.lastFrameAt > 9500);
      if (nowMs > st.until || stalledStartup || stalledMidstream) {
        if (stalledStartup) {
          const tk = `${st.dvrId}:${st.ch}`;
          if (st.subUsed === 0) {
            rtspMainStreamFallbackChannels.add(tk);
            rtspFailCooldown.delete(tk);
          } else {
            const fails = (channelFailCounts.get(tk) || 0) + 1;
            channelFailCounts.set(tk, fails);
            if (!verifiedWorkingChannels.has(tk)) {
              deadChannelUntil.set(tk, {
                until: nowMs + 180_000,
                error: `القناة رقم ${st.ch} غير موصلة حالياً`,
              });
            }
            rtspFailCooldown.set(tk, nowMs + 12_000);
          }
        }
        try { if (st.proc) st.proc.kill(); } catch (_) { }
        activeRtspStreams.delete(key);
      }
    }
  }, 2500).unref();

  async function fetchDirectSnapshot(dvr, channel, hd = false) {
    return runDvrHttpQueued(dvr, async () => {
      let ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
      let targetHost = dvr.host;
      let targetPort = dvr.http_port;
      let targetUser = dvr.username;
      let targetPass = dvr.password;
      const tileKey = dvr.id ? `${dvr.id}:${ch}` : '';
      if (!isPublicIpv4(targetHost) && tileKey && (dvrIpChannelFallbackUntil.get(tileKey) || 0) > Date.now()) {
        const remCam = parseRemoteChannelsMap(dvr)[String(ch)];
        if (remCam && remCam.host) {
          targetHost = remCam.host;
          targetPort = Number(remCam.http_port || 80) || 80;
          targetUser = remCam.username || targetUser;
          if (remCam.password && !/^\*+$/.test(String(remCam.password))) {
            targetPass = remCam.password;
          }
          ch = Number(remCam.remote_channel || 1) || 1;
        }
      }
      const sub = hd ? 0 : 1;
      const primaryPath = `/cgi-bin/snapshot.cgi?channel=${ch}&subtype=${sub}`;
      let resp = null;
      try {
        resp = await dahuaAuthedGet({
          host: targetHost,
          port: targetPort,
          pathWithQuery: primaryPath,
          username: targetUser,
          password: targetPass,
          timeoutMs: 4200,
        });
      } catch (err) {
        if (hd) throw err;
      }

      if (resp && resp.statusCode === 401) {
        throw new Error('اسم المستخدم أو كلمة مرور جهاز الـ DVR غير صحيحة (HTTP 401)');
      }

      if ((!resp || resp.statusCode !== 200 || !isLikelyImage(resp.body)) && !hd) {
        // Older Dahua firmware / hybrid IP channel fallback without &subtype=1
        try {
          resp = await dahuaAuthedGet({
            host: targetHost,
            port: targetPort,
            pathWithQuery: `/cgi-bin/snapshot.cgi?channel=${ch}`,
            username: targetUser,
            password: targetPass,
            timeoutMs: 4200,
          });
        } catch (_) { }
      }

      if ((!resp || resp.statusCode !== 200 || !isLikelyImage(resp.body)) && Number(dvr.channels_count || 8) === 1) {
        // Standalone IP Cam (Hikvision / ONVIF / generic IPC) HTTP snapshot fallback paths
        for (const altPath of [`/ISAPI/Streaming/channels/10${hd ? '1' : '2'}/picture`, '/snap.jpg', '/image/jpeg.cgi']) {
          try {
            const altResp = await dahuaAuthedGet({
              host: targetHost,
              port: targetPort,
              pathWithQuery: altPath,
              username: targetUser,
              password: targetPass,
              timeoutMs: 3200,
            });
            if (altResp && altResp.statusCode === 200 && isLikelyImage(altResp.body)) {
              resp = altResp;
              break;
            }
          } catch (_) { }
        }
      }

      if (!resp || resp.statusCode !== 200 || !isLikelyImage(resp.body)) {
        const code = (resp && resp.statusCode) || 0;
        writeCctvLog(
          'WARN',
          'HTTP_SNAPSHOT_ERR',
          `تعذر جلب صورة HTTP من فرع=${dvr.name || dvr.id} (${targetHost}:${targetPort}) كاميرا=${channel} (HTTP ${code})`,
          `http_err_${dvr.id || targetHost}_${channel}`,
          20_000
        );
        if (tileKey && (code === 400 || code === 404 || code === 500 || code === 0)) {
          const fails = (channelFailCounts.get(tileKey) || 0) + 1;
          channelFailCounts.set(tileKey, fails);
          const remCam = parseRemoteChannelsMap(dvr)[String(channel)];
          if (remCam && remCam.host) {
            dvrIpChannelFallbackUntil.set(tileKey, Date.now() + 300_000);
          } else if (!verifiedWorkingChannels.has(tileKey) && (code === 400 || code === 404 || code === 500 || fails >= 2)) {
            deadChannelUntil.set(tileKey, {
              until: Date.now() + 180_000,
              error: `القناة رقم ${channel} غير موصلة على الـ DVR (HTTP ${code})`,
            });
          }
        }
        throw new Error(`تعذر جلب صورة الكاميرا رقم ${channel} (HTTP ${code})`);
      }

      if (tileKey) {
        channelFailCounts.delete(tileKey);
        deadChannelUntil.delete(tileKey);
      }
      const mime = resp.body[0] === 0x89 ? 'image/png' : 'image/jpeg';
      return { buf: resp.body, mime, at: Date.now() };
    });
  }

  function isVersionAtLeast(verStr, minMajor, minMinor, minPatch) {
    const parts = String(verStr || '0.0.0').trim().replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
    const [maj = 0, min = 0, pat = 0] = parts;
    if (maj !== minMajor) return maj > minMajor;
    if (min !== minMinor) return min > minMinor;
    return pat >= minPatch;
  }

  async function testDvrConnection(payload) {
    const existing = payload.id ? getRawDvr(payload.id) : null;
    const rawMode = String(payload.connection_mode || (existing && existing.connection_mode) || 'bridge').trim().toLowerCase();
    const mode = rawMode === 'router' ? 'router' : (rawMode === 'direct' ? 'direct' : 'bridge');
    let host = String(payload.host || (existing && existing.host) || '').trim().replace(/^https?:\/\//i, '').split('/')[0];
    if (host.includes(':')) host = host.split(':')[0];
    const httpPort = Number(payload.http_port || (existing && existing.http_port) || 80) || 80;
    const username = String(payload.username || (existing && existing.username) || 'admin').trim();
    const password = payload.password ? String(payload.password) : (existing ? existing.password : '');

    if (mode === 'router') {
      const rProbe = await detectRouterIpAndProbePort({
        dvr_id: existing ? existing.id : '',
        bridge_device_id: payload.bridge_device_id || (existing && existing.bridge_device_id) || '',
        router_host: payload.router_host || (existing && existing.router_host) || '',
        router_http_port: payload.router_http_port || (existing && existing.router_http_port) || 8081,
        host: host || '10.10.1.108',
        http_port: httpPort,
        username,
        password,
      });
      if (!rProbe.ok) {
        throw new Error(rProbe.error || 'تعذر فحص راوتر الفرع');
      }
      return rProbe;
    }

    if (!host) throw new Error('يرجى كتابة عنوان IP للـ DVR أولاً (مثل 192.168.1.108 أو 10.10.1.108)');

    if (mode === 'bridge') {
      const bridgeId = String(payload.bridge_device_id || (existing && existing.bridge_device_id) || '').trim();
      if (!bridgeId) throw new Error('اختر جهاز الكمبيوتر الوسيط في الفرع أولاً');
      const dev = db.prepare('SELECT last_seen, label, hostname, app_version FROM devices WHERE device_id=?').get(bridgeId);
      const devLabel = (dev && (dev.label || dev.hostname)) || bridgeId;
      const isOnline = Boolean(dev && dev.last_seen && Date.now() - Number(dev.last_seen) < 60_000);
      if (!isOnline) {
        throw new Error(`جهاز الفرع المختار (${devLabel}) غير متصل حالياً — تأكد من أن الجهاز يعمل ومتصل بالإنترنت`);
      }
      if (!isVersionAtLeast(dev.app_version, 1, 0, 9)) {
        throw new Error(`جهاز الفرع (${devLabel}) يعمل حالياً بالإصدار القديم v${dev.app_version || '1.0.0'} — اضغط زر «⬆️ ترقية جهاز الفرع لـ v1.0.9» بالأسفل وانتظر 30 ثانية ثم أعد الفحص`);
      }
      const probeId = existing ? existing.id : ('test_' + rid());
      const frame = await getFrame({
        dvrId: probeId,
        channel: 1,
        hd: false,
        waitMs: 7500,
        overrideDvr: {
          id: probeId,
          connection_mode: 'bridge',
          bridge_device_id: bridgeId,
          host,
          http_port: httpPort,
          username,
          password,
          enabled: 1,
        },
      });
      if (frame && frame.buf) {
        return {
          ok: true,
          sample_bytes: frame.buf.length,
          message: `✓ نجح الاتصال بجهاز Dahua DVR (${host}) عبر كمبيوتر الفرع (${devLabel}) وتم استلام بث الكاميرا 1 بنجاح!`,
        };
      }
      return {
        ok: true,
        message: `✓ جهاز الفرع (${devLabel}) متصل وجاهز — احفظ بيانات الـ DVR لبدء البث المباشر`,
      };
    }

    // Direct mode: probe ChannelTitle + SystemInfo + Channel 1 snapshot
    const tempDvr = { host, http_port: httpPort, username, password };
    let detectedChannels = 0;
    const channelNames = {};
    let deviceModel = '';

    try {
      const titleResp = await dahuaAuthedGet({
        host,
        port: httpPort,
        pathWithQuery: '/cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle',
        username,
        password,
        timeoutMs: 4500,
      });
      if (titleResp.statusCode === 401) {
        throw new Error('اسم المستخدم أو كلمة مرور الـ DVR غير صحيحة');
      }
      if (titleResp.statusCode === 200) {
        const txt = titleResp.body.toString('utf8');
        const lines = txt.split(/\r?\n/);
        for (const ln of lines) {
          const m = ln.match(/table\.ChannelTitle\[(\d+)\]\.Name=(.+)$/);
          if (m) {
            const idx1 = parseInt(m[1], 10) + 1;
            const title = m[2].trim();
            if (idx1 > detectedChannels) detectedChannels = idx1;
            if (title) channelNames[String(idx1)] = title;
          }
        }
      }
    } catch (e) {
      if (String(e.message || '').includes('401') || String(e.message || '').includes('غير صحيحة')) {
        throw e;
      }
    }

    try {
      const sysResp = await dahuaAuthedGet({
        host,
        port: httpPort,
        pathWithQuery: '/cgi-bin/magicBox.cgi?action=getDeviceType',
        username,
        password,
        timeoutMs: 3500,
      });
      if (sysResp.statusCode === 200) {
        const txt = sysResp.body.toString('utf8').trim();
        const m = txt.match(/type=(.+)$/i);
        deviceModel = (m ? m[1] : txt).trim().slice(0, 60);
      }
    } catch (_) { }

    const snap = await fetchDirectSnapshot(tempDvr, 1, false);
    return {
      ok: true,
      detected_channels: detectedChannels || undefined,
      channel_names: Object.keys(channelNames).length ? channelNames : undefined,
      device_model: deviceModel,
      sample_bytes: snap.buf.length,
      message: `✓ متصل بنجاح بجهاز Dahua${deviceModel ? ' (' + deviceModel + ')' : ''}${detectedChannels ? ' — تم اكتشاف ' + detectedChannels + ' قناة تلقائياً' : ''}`,
    };
  }

  function registerBridgeLease(dvr, channel, hd, durationMs = 12_000, overrideDvr = null) {
    const devId = dvr.bridge_device_id;
    if (!devId) return;
    let map = bridgeLeases.get(devId);
    if (!map) {
      map = new Map();
      bridgeLeases.set(devId, map);
    }
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const key = `${dvr.id}:${ch}`;
    map.set(key, {
      dvr_id: dvr.id,
      channel: ch,
      hd: Boolean(hd),
      until: Date.now() + durationMs,
      override: overrideDvr || null,
    });
  }

  function getRecommendedConcurrency(dvr) {
    let model = '';
    try {
      const h = JSON.parse((dvr && dvr.health_json) || '{}') || {};
      model = String(h.device_model || '');
    } catch (_) { }
    // Older Dahua HCVR-S2 / HCVR-S3 / DVR04 / DVR08 models use a single hardware JPEG encoder
    // that responds ~2.5x faster and 100% reliably when queried sequentially (`concurrency = 1`).
    if (/HCVR|DVR04|DVR08|-S2|-S3/i.test(model) || Number((dvr && dvr.channels_count) || 8) <= 4) {
      return 1;
    }
    return 4;
  }

  function parseRemoteChannelsMap(dvr) {
    if (!dvr || !dvr.remote_channels_json) return {};
    try {
      const parsed = typeof dvr.remote_channels_json === 'object'
        ? dvr.remote_channels_json
        : JSON.parse(dvr.remote_channels_json || '{}');
      return (parsed && typeof parsed === 'object') ? parsed : {};
    } catch (_) {
      return {};
    }
  }

  const ipCamDirectFailUntil = new Map();

  // Called inside /api/v1/device/poll for employee bridge PCs
  function getActiveTaskForDevice(deviceId) {
    if (!deviceId) return null;
    const nowMs = Date.now();
    const byDvr = new Map();
    const map = bridgeLeases.get(deviceId);
    if (map && map.size > 0) {
      for (const [k, item] of map.entries()) {
        if (item.until <= nowMs) {
          map.delete(k);
          continue;
        }
        const dvr = item.override || getRawDvr(item.dvr_id);
        if (!dvr || !dvr.enabled) {
          map.delete(k);
          continue;
        }
        const chKey = `${dvr.id}:${item.channel}`;
        const deadInfo = deadChannelUntil.get(chKey);
        if (deadInfo && deadInfo.until > nowMs && !verifiedWorkingChannels.has(chKey)) {
          continue;
        }
        const remoteMap = parseRemoteChannelsMap(dvr);
        const remCam = remoteMap[String(item.channel)];
        const directIpSkipUntil = ipCamDirectFailUntil.get(chKey) || 0;
        const parentDvrFailedForIpCam = (dvrIpChannelFallbackUntil.get(chKey) || 0) > nowMs || dvr.connection_mode === 'router';
        const hasValidRemPass = Boolean(remCam && remCam.password && !/^\*+$/.test(String(remCam.password)));
        const rProbeInfo = routerReachabilityCache.get(dvr.id);
        const routerCompletelyClosed = Boolean(rProbeInfo && rProbeInfo.tcpOpen === false && rProbeInfo.rtspOpen === false);
        if (dvr.connection_mode === 'router' && !routerCompletelyClosed && !(remCam && remCam.host && hasValidRemPass)) {
          map.delete(k);
          continue;
        }
        // Query the IP camera's individual LAN IP directly via the branch bridge PC when the parent DVR
        // cannot proxy that hybrid IP channel over the router port (e.g. Dokki Ch4 Imou IPC-A12 at 10.10.1.8)
        if (remCam && remCam.host && hasValidRemPass && parentDvrFailedForIpCam && directIpSkipUntil <= nowMs) {
          const vId = `${dvr.id}__ipch_${item.channel}`;
          const rCh = Number(remCam.remote_channel || 1) || 1;
          byDvr.set(vId, {
            dvr_id: vId,
            host: remCam.host,
            http_port: Number(remCam.http_port || 80),
            username: remCam.username || dvr.username || 'admin',
            password: remCam.password || dvr.password || '',
            channels: [rCh],
            hd: Boolean(item.hd),
            concurrency: 1,
            until: item.until,
            ttl_ms: Math.max(2000, item.until - nowMs),
            audio_channel: 0,
            audio_until: 0,
            audio_ttl_ms: 0,
          });
          continue;
        }

        let entry = byDvr.get(dvr.id);
        if (!entry) {
          entry = {
            dvr_id: dvr.id,
            host: dvr.host,
            http_port: Number(dvr.http_port || 80),
            username: dvr.username || 'admin',
            password: dvr.password || '',
            channels: [],
            hd: false,
            concurrency: getRecommendedConcurrency(dvr),
            until: item.until,
            ttl_ms: Math.max(2000, item.until - nowMs),
            audio_channel: 0,
            audio_until: 0,
            audio_ttl_ms: 0,
          };
          byDvr.set(dvr.id, entry);
        }
        if (!entry.channels.includes(item.channel)) entry.channels.push(item.channel);
        if (item.hd) entry.hd = true;
        if (item.until > entry.until) {
          entry.until = item.until;
          entry.ttl_ms = Math.max(2000, item.until - nowMs);
        }
      }
      if (map.size === 0) bridgeLeases.delete(deviceId);
    }

    // Attach on-demand Live Audio lease (if an admin has unmuted a camera on this branch PC)
    for (const [aDvrId, aLease] of audioLeases.entries()) {
      if (aLease.until <= nowMs) {
        audioLeases.delete(aDvrId);
        continue;
      }
      if (aLease.bridgeDeviceId !== deviceId) continue;
      const dvr = getRawDvr(aDvrId);
      if (!dvr || !dvr.enabled) {
        audioLeases.delete(aDvrId);
        continue;
      }
      const remoteMap = parseRemoteChannelsMap(dvr);
      const remCam = remoteMap[String(aLease.channel)];
      const targetTaskId = (remCam && remCam.host) ? `${dvr.id}__ipch_${aLease.channel}` : dvr.id;
      const targetHost = (remCam && remCam.host) ? remCam.host : dvr.host;
      const targetPort = (remCam && remCam.http_port) ? Number(remCam.http_port) : Number(dvr.http_port || 80);
      const targetUser = (remCam && remCam.username) ? remCam.username : (dvr.username || 'admin');
      const targetPass = (remCam && remCam.password) ? remCam.password : (dvr.password || '');
      const targetAudioCh = (remCam && remCam.host) ? (Number(remCam.remote_channel || 1) || 1) : aLease.channel;

      let entry = byDvr.get(targetTaskId);
      const aTtl = Math.max(2000, aLease.until - nowMs);
      if (!entry) {
        entry = {
          dvr_id: targetTaskId,
          host: targetHost,
          http_port: targetPort,
          username: targetUser,
          password: targetPass,
          channels: [],
          hd: false,
          concurrency: (remCam && remCam.host) ? 1 : getRecommendedConcurrency(dvr),
          until: aLease.until,
          ttl_ms: aTtl,
          audio_channel: targetAudioCh,
          audio_until: aLease.until,
          audio_ttl_ms: aTtl,
        };
        byDvr.set(targetTaskId, entry);
      } else {
        entry.audio_channel = targetAudioCh;
        entry.audio_until = aLease.until;
        entry.audio_ttl_ms = aTtl;
        if (aLease.until > entry.until) {
          entry.until = aLease.until;
          entry.ttl_ms = Math.max(entry.ttl_ms, aTtl);
        }
      }
    }

    const tasks = Array.from(byDvr.values());
    return tasks.length ? tasks : null;
  }

  function ingestBridgeFrame({ deviceId, dvrId, channel, hd, imageB64, error }) {
    let realDvrId = String(dvrId || '');
    let realChannel = Number(channel || 1);
    const ipchMatch = realDvrId.match(/^(.+)__ipch_(\d+)$/);
    const isDirectIpCamTask = Boolean(ipchMatch);
    if (ipchMatch) {
      realDvrId = ipchMatch[1];
      realChannel = parseInt(ipchMatch[2], 10) || 1;
    }
    const isTestProbe = realDvrId.startsWith('test_');
    const dvr = isTestProbe ? { id: realDvrId, bridge_device_id: deviceId } : getRawDvr(realDvrId);
    if (!dvr) return false;
    const ch = Math.max(1, Math.min(64, realChannel || 1));
    const chKey = `${dvr.id}:${ch}`;
    const key = `${dvr.id}:${ch}:${hd ? 1 : 0}`;
    const fallbackKey = `${dvr.id}:${ch}:0`;
    if (error) {
      if (isDirectIpCamTask) {
        // Alternate to querying the parent DVR for this channel for 30s if direct IP cam failed
        ipCamDirectFailUntil.set(chKey, Date.now() + 30_000);
      } else {
        // If parent DVR failed for a hybrid channel, enable direct IP cam fallback for 5 minutes!
        ipCamDirectFailUntil.delete(chKey);
        const remCam = parseRemoteChannelsMap(dvr)[String(ch)];
        if (remCam && remCam.host) {
          dvrIpChannelFallbackUntil.set(chKey, Date.now() + 300_000);
        }
      }
      const errMsg = String(error).slice(0, 200);
      const prev = frameCache.get(key) || frameCache.get(fallbackKey);
      const fails = (channelFailCounts.get(chKey) || 0) + 1;
      channelFailCounts.set(chKey, fails);
      // NEVER wipe a working camera's last good frame on transient DVR timeout,
      // and NEVER mark a channel dead if it has ever produced a valid image!
      if (!prev || !prev.buf) {
        frameCache.set(key, { buf: null, mime: 'image/jpeg', at: Date.now(), error: errMsg, transport: 'bridge' });
      }
      if (!verifiedWorkingChannels.has(chKey) && fails >= 6) {
        deadChannelUntil.set(chKey, { until: Date.now() + 30_000, error: errMsg });
      }
      return true;
    }
    if (isDirectIpCamTask) {
      ipCamDirectFailUntil.delete(chKey);
    }
    channelFailCounts.delete(chKey);
    deadChannelUntil.delete(chKey);
    let clean = String(imageB64 || '').trim();
    const idx = clean.indexOf(';base64,');
    if (idx !== -1) clean = clean.slice(idx + 8);
    if (!clean) return false;
    let buf = Buffer.from(clean, 'base64');
    if (isH264AnnexB(buf)) {
      const jpg = transcodeH264KeyframeToJpeg(buf);
      if (jpg) buf = jpg;
    }
    if (!isLikelyImage(buf)) return false;
    verifiedWorkingChannels.add(chKey);
    bridgeLastFrameAt.set(deviceId, Date.now());
    const mime = buf[0] === 0x89 ? 'image/png' : 'image/jpeg';
    const record = { buf, mime, at: Date.now(), error: '', transport: 'bridge', hd: Boolean(hd) };
    frameCache.set(key, record);
    if (hd) frameCache.set(fallbackKey, record);
    emitLiveJpegFrame(dvr.id, ch, Boolean(hd), buf, record.at, 'bridge');
    if (frameCache.size > 160) {
      const oldestKey = frameCache.keys().next().value;
      frameCache.delete(oldestKey);
    }
    return true;
  }

  // Queries a branch PC for its external Public WAN IP (even behind Tailscale Funnel!)
  async function discoverBranchPublicIp(bridgeDeviceId) {
    const devId = String(bridgeDeviceId || '').trim();
    if (!devId) return '';
    const dev = db.prepare('SELECT device_id, ip, last_seen, app_version, label, hostname FROM devices WHERE device_id=?').get(devId);
    if (dev && isPublicIpv4(dev.ip)) {
      return String(dev.ip).trim();
    }
    if (!dev || !dev.last_seen || Date.now() - Number(dev.last_seen) > 60_000) {
      return '';
    }
    if (!isVersionAtLeast(dev.app_version, 1, 1, 0)) {
      return '';
    }
    for (const [svcHost, svcPath] of [['api.ipify.org', '/'], ['checkip.amazonaws.com', '/']]) {
      try {
        const jobId = rid('ip_');
        const ipTxt = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            branchCgiJobs.delete(jobId);
            reject(new Error('timeout'));
          }, 6500);
          branchCgiJobs.set(jobId, {
            deviceId: devId,
            dispatched: false,
            until: Date.now() + 6500,
            payload: {
              job_id: jobId,
              host: svcHost,
              http_port: 80,
              username: '',
              password: '',
              path: svcPath,
              max_bytes: 512,
              timeout_ms: 4500,
            },
            resolve: (val) => {
              clearTimeout(timer);
              resolve(val && val.body ? val.body.toString('utf8').trim() : '');
            },
            reject: (err) => {
              clearTimeout(timer);
              reject(err);
            },
          });
        });
        const cleanIp = String(ipTxt || '').split(/\r?\n/)[0].trim();
        if (isPublicIpv4(cleanIp)) {
          try { db.prepare('UPDATE devices SET ip=? WHERE device_id=?').run(cleanIp, devId); } catch (_) { }
          return cleanIp;
        }
      } catch (_) { }
    }
    return '';
  }

  const inflightRouterProbe = new Map();

  // Checks if a DVR configured in 'router' (or hybrid) mode has its forwarded router port open AND verified as a Dahua DVR
  async function ensureRouterDirectStatus(dvr, forceProbe = false) {
    if (!dvr) return { ok: false, routerHost: '', routerPort: 8085 };
    let rHost = String(dvr.router_host || '').trim();
    const rPort = Number(dvr.router_http_port || 8085) || 8085;
    if (!rHost) {
      const activeDev = resolveActiveBridgeDevice(dvr);
      if (activeDev && isPublicIpv4(activeDev.ip)) {
        rHost = String(activeDev.ip).trim();
        if (dvr.id && !String(dvr.id).startsWith('test_')) {
          try { db.prepare('UPDATE cctv_dvrs SET router_host=? WHERE id=?').run(rHost, dvr.id); } catch (_) { }
        }
      }
    }
    if (!rHost) return { ok: false, routerHost: '', routerPort: rPort };

    const cached = routerReachabilityCache.get(dvr.id);
    const nowMs = Date.now();
    if (!forceProbe && cached && cached.routerHost === rHost && cached.routerPort === rPort) {
      const ttl = cached.ok ? 60_000 : 15_000;
      if (nowMs - cached.checkedAt < ttl) {
        return cached;
      }
    }

    const probeKey = dvr.id || `${rHost}:${rPort}`;
    if (!forceProbe && inflightRouterProbe.has(probeKey)) {
      return inflightRouterProbe.get(probeKey);
    }

    const probePromise = (async () => {
      try {
        const prefRtspPort = Number(dvr.router_rtsp_port || 554) || 554;
        const [tcpOpen, rtsp554Open, rtspPrefOpen] = await Promise.all([
          probeTcpPort(rHost, rPort, 2600),
          probeTcpPort(rHost, 554, 1800),
          prefRtspPort !== 554 ? probeTcpPort(rHost, prefRtspPort, 1800) : Promise.resolve(false),
        ]);
        const activeRtspPort = rtspPrefOpen ? prefRtspPort : (rtsp554Open ? 554 : 0);
        let verifiedDahua = false;
        if (tcpOpen) {
          try {
            const snap = await fetchDirectSnapshot(
              { id: dvr.id, channels_count: dvr.channels_count, host: rHost, http_port: rPort, username: dvr.username || 'admin', password: dvr.password || '' },
              1,
              false
            );
            if (snap && snap.buf) {
              verifiedDahua = true;
              if (dvr.id) {
                verifiedWorkingChannels.add(`${dvr.id}:1`);
                frameCache.set(`${dvr.id}:1:0`, { buf: snap.buf, mime: snap.mime, at: snap.at, error: '', transport: 'router' });
              }
            }
          } catch (_) { }
          if (!verifiedDahua) {
            try {
              const titleResp = await dahuaAuthedGet({
                host: rHost,
                port: rPort,
                pathWithQuery: '/cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle',
                username: dvr.username || 'admin',
                password: dvr.password || '',
                timeoutMs: 3200,
              });
              if (titleResp && titleResp.statusCode === 200) {
                verifiedDahua = true;
              }
            } catch (_) { }
          }
        }
        const state = {
          ok: tcpOpen && verifiedDahua,
          tcpOpen,
          rtspOpen: activeRtspPort > 0,
          rtspPort: activeRtspPort || 554,
          checkedAt: Date.now(),
          routerHost: rHost,
          routerPort: rPort,
          failStreak: 0,
          lastSuccessAt: (tcpOpen && verifiedDahua) ? Date.now() : ((cached && cached.lastSuccessAt) || 0),
        };
        writeCctvLog(
          state.ok ? 'INFO' : 'WARN',
          'ROUTER_PROBE',
          `فحص راوتر الفرع (${dvr.name || dvr.id}) ${rHost}:${rPort} -> HTTP=${tcpOpen ? 'مفتوح' : 'مغلق'} | DVR=${verifiedDahua ? 'متصل' : 'غير محقق'} | RTSP(${state.rtspPort})=${state.rtspOpen ? 'مفتوح' : 'مغلق'}`,
          `router_probe_${dvr.id}`,
          30_000
        );
        if (dvr.id) routerReachabilityCache.set(dvr.id, state);
        return state;
      } finally {
        inflightRouterProbe.delete(probeKey);
      }
    })();
    inflightRouterProbe.set(probeKey, probePromise);
    return probePromise;
  }

  async function detectRouterIpAndProbePort(payload = {}) {
    const dvr = payload.dvr_id ? getRawDvr(payload.dvr_id) : null;
    const bridgeId = String(payload.bridge_device_id || (dvr && dvr.bridge_device_id) || '').trim();
    let routerHost = String(payload.router_host || (dvr && dvr.router_host) || '').trim().replace(/^https?:\/\//i, '').split('/')[0];
    if (routerHost.includes(':')) routerHost = routerHost.split(':')[0];
    const routerPort = Math.max(1, Math.min(65535, Number(payload.router_http_port || (dvr && dvr.router_http_port) || 8081) || 8081));
    const internalHost = String(payload.host || (dvr && dvr.host) || '10.10.1.108').trim();
    const internalPort = Number(payload.http_port || (dvr && dvr.http_port) || 80) || 80;
    const username = String(payload.username || (dvr && dvr.username) || 'admin').trim();
    const password = payload.password ? String(payload.password) : ((dvr && dvr.password) || '');

    let autoDiscoveredIp = '';
    if (bridgeId) {
      autoDiscoveredIp = await discoverBranchPublicIp(bridgeId);
      if (autoDiscoveredIp) {
        routerHost = autoDiscoveredIp;
        if (dvr) {
          try { db.prepare('UPDATE cctv_dvrs SET router_host=? WHERE id=?').run(routerHost, dvr.id); } catch (_) { }
        }
      }
    }

    if (!routerHost) {
      return {
        ok: false,
        router_host: '',
        router_http_port: routerPort,
        port_open: false,
        error: 'لم يتم العثور على الـ IP الخارجي للراوتر بعد — تأكد من اختيار كمبيوتر متصل حالياً في الفرع أو اكتب الـ Public IP / DDNS للراوتر يدوياً.',
      };
    }

    const portOpen = await probeTcpPort(routerHost, routerPort, 2200);
    let dvrVerified = false;
    let detectedChannels = 0;
    let channelNames = null;
    let authError = '';

    if (portOpen) {
      try {
        const snap = await fetchDirectSnapshot(
          { host: routerHost, http_port: routerPort, username, password },
          1,
          false
        );
        if (snap && snap.buf) dvrVerified = true;
      } catch (e) {
        authError = String((e && e.message) || '');
      }
      try {
        const titleResp = await dahuaAuthedGet({
          host: routerHost,
          port: routerPort,
          pathWithQuery: '/cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle',
          username,
          password,
          timeoutMs: 3500,
        });
        if (titleResp.statusCode === 200) {
          dvrVerified = true;
          const names = {};
          for (const ln of titleResp.body.toString('utf8').split(/\r?\n/)) {
            const m = ln.match(/table\.ChannelTitle\[(\d+)\]\.Name=(.+)$/);
            if (m) {
              const idx1 = parseInt(m[1], 10) + 1;
              if (idx1 > detectedChannels) detectedChannels = idx1;
              if (m[2].trim()) names[String(idx1)] = m[2].trim();
            }
          }
          if (Object.keys(names).length) channelNames = names;
        }
      } catch (_) { }
    }

    if (dvr) {
      routerReachabilityCache.set(dvr.id, {
        ok: portOpen && dvrVerified,
        tcpOpen: portOpen,
        checkedAt: Date.now(),
        routerHost,
        routerPort,
        lastSuccessAt: (portOpen && dvrVerified) ? Date.now() : 0,
      });
    }

    return {
      ok: true,
      router_host: routerHost,
      auto_discovered: Boolean(autoDiscoveredIp),
      router_http_port: routerPort,
      internal_host: internalHost,
      internal_port: internalPort,
      port_open: portOpen && dvrVerified,
      tcp_open_only: portOpen && !dvrVerified,
      dvr_verified: dvrVerified,
      detected_channels: detectedChannels || undefined,
      channel_names: channelNames || undefined,
      auth_error: authError || undefined,
      message: (portOpen && dvrVerified)
        ? `✅ ممتاز! البورت ${routerPort} مفتوح في راوتر الفرع (${routerHost}) والسيرفر متصل بالـ DVR مباشرةً بسرعة فائقة (يعمل 24 ساعة حتى بعد إغلاق كمبيوترات الفرع)!`
        : (portOpen && authError.includes('401'))
          ? `🟢 البورت ${routerPort} مفتوح ووصل للـ DVR على راوتر الفرع (${routerHost})! تأكد فقط من كلمة مرور الـ DVR ثم اضغط حفظ.`
          : `📡 تم اكتشاف الـ IP الخارجي لراوتر الفرع بنجاح (${routerHost})، ولكن البورت الخارجي (${routerPort}) غير موجّه للـ DVR بعد في الراوتر.\n💡 افتح صفحة راوتر الفرع ⬅ Port Forwarding ⬅ وجّه البورت الخارجي ${routerPort} إلى الـ IP الداخلي ${internalHost} بورت ${internalPort} (TCP).\n(ملاحظة: سيعمل البث تلقائياً عبر جسر كمبيوتر الفرع بدون توقف حتى تفتح البورت في الراوتر!)`,
    };
  }

  async function getFrame({ dvrId, channel = 1, hd = false, waitMs = 3500, overrideDvr = null }) {
    const dvr = overrideDvr || getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const tileKey = `${dvr.id}:${ch}`;
    const cacheKey = `${dvr.id}:${ch}:${hd ? 1 : 0}`;
    const nowMs = Date.now();

    const remCamForCh = parseRemoteChannelsMap(dvr)[String(ch)];
    const hasValidRemCam = Boolean(
      remCamForCh &&
      remCamForCh.host &&
      remCamForCh.password &&
      !/^\*+$/.test(String(remCamForCh.password))
    );
    const useBridgeForHybridIp = hasValidRemCam;

    // 1) If mode === 'router' (and not a hybrid IP channel that requires the LAN bridge PC), connect directly through the Branch Router
    if (dvr.connection_mode === 'router' && !useBridgeForHybridIp) {
      const rState = await ensureRouterDirectStatus(dvr, false);
      const rHost = (rState && rState.routerHost) || String(dvr.router_host || '').trim();
      const rPort = (rState && rState.routerPort) || Number(dvr.router_http_port || 8085) || 8085;
      if (!rHost) {
        throw new Error(`لم يتم تحديد الـ IP الخارجي لراوتر الفرع (${dvr.name})`);
      }
      if (rState && rState.rtspOpen && !hasValidRemCam) {
        ensureRtspLiveStream(dvr, rHost, rState.rtspPort || 554, ch, hd, 'router');
      }
      const cachedR = frameCache.get(cacheKey);
      if (cachedR && cachedR.buf && Date.now() - cachedR.at < 250) {
        return cachedR;
      }
      // If HTTP port (e.g. 8085 on Talaat) is closed but RTSP port 554 is open, wait for the RTSP stream frame!
      if (rState && !rState.tcpOpen && rState.rtspOpen) {
        const startWait = Date.now();
        while (Date.now() - startWait < Math.max(3500, waitMs)) {
          await new Promise((r) => setTimeout(r, 130));
          const hitR = frameCache.get(cacheKey);
          if (hitR && hitR.buf && Date.now() - hitR.at < 5000) {
            verifiedWorkingChannels.add(tileKey);
            return hitR;
          }
        }
      }
      if (inflightDirect.has(cacheKey)) {
        return inflightDirect.get(cacheKey);
      }
      const routerDvr = { ...dvr, host: rHost, http_port: rPort };
      const p = fetchDirectSnapshot(routerDvr, ch, hd).finally(() => inflightDirect.delete(cacheKey));
      inflightDirect.set(cacheKey, p);
      try {
        const res = await p;
        const rec = { buf: res.buf, mime: res.mime, at: res.at, error: '', transport: 'router', hd: Boolean(hd) };
        verifiedWorkingChannels.add(tileKey);
        frameCache.set(cacheKey, rec);
        emitLiveJpegFrame(dvr.id, ch, Boolean(hd), res.buf, res.at, 'router');
        return rec;
      } catch (httpErr) {
        if (hasValidRemCam) {
          dvrIpChannelFallbackUntil.set(tileKey, Date.now() + 600_000);
          const activeDev = resolveActiveBridgeDevice(dvr);
          if (activeDev && activeDev.device_id) {
            registerBridgeLease({ ...dvr, bridge_device_id: activeDev.device_id }, ch, hd, 16_000);
          }
        }
        if (rState && rState.rtspOpen && !hasValidRemCam) {
          ensureRtspLiveStream(dvr, rHost, rState.rtspPort || 554, ch, hd, 'router');
          const startWait = Date.now();
          while (Date.now() - startWait < 3200) {
            await new Promise((r) => setTimeout(r, 130));
            const hitR = frameCache.get(cacheKey);
            if (hitR && hitR.buf && Date.now() - hitR.at < 5000) {
              verifiedWorkingChannels.add(tileKey);
              return hitR;
            }
          }
        }
        throw httpErr;
      }
    }

    if (dvr.connection_mode === 'bridge' || useBridgeForHybridIp) {
      const activeDev = resolveActiveBridgeDevice(dvr);
      const activeDevId = (activeDev && activeDev.device_id) || dvr.bridge_device_id;
      const devLabel = (activeDev && (activeDev.label || activeDev.hostname)) || activeDevId || 'غير محدد';
      if (!activeDev || !activeDev.last_seen || Date.now() - Number(activeDev.last_seen) > 60_000) {
        throw new Error(`كمبيوتر الفرع (${devLabel}) غير متصل حالياً`);
      }
      if (!isVersionAtLeast(activeDev.app_version, 1, 0, 9)) {
        throw new Error(`كمبيوتر الفرع (${devLabel}) يعمل بالإصدار v${activeDev.app_version || '1.0.0'} ويحتاج التحديث`);
      }
      const chKey = `${dvr.id}:${ch}`;
      const deadInfo = deadChannelUntil.get(chKey);
      if (deadInfo && deadInfo.until > Date.now() && !verifiedWorkingChannels.has(chKey)) {
        throw new Error(deadInfo.error || `القناة ${ch} غير متصلة`);
      }
      const existing = frameCache.get(cacheKey) || (!hd ? frameCache.get(`${dvr.id}:${ch}:1`) : frameCache.get(`${dvr.id}:${ch}:0`));
      const routedDvr = { ...dvr, bridge_device_id: activeDevId };
      if (existing && existing.buf && Date.now() - existing.at < 1800) {
        registerBridgeLease(routedDvr, ch, hd, 12_000, overrideDvr ? { ...overrideDvr, bridge_device_id: activeDevId } : null);
        return existing;
      }
      if (inflightBridge.has(cacheKey)) {
        return inflightBridge.get(cacheKey);
      }
      const bp = (async () => {
        try {
          registerBridgeLease(routedDvr, ch, hd, 16_000, overrideDvr ? { ...overrideDvr, bridge_device_id: activeDevId } : null);
          const started = Date.now();
          const prevAt = existing ? existing.at : 0;
          while (Date.now() - started < waitMs) {
            await new Promise((r) => setTimeout(r, 140));
            const deadNow = deadChannelUntil.get(chKey);
            if (deadNow && deadNow.until > Date.now() && !verifiedWorkingChannels.has(chKey)) {
              throw new Error(deadNow.error || `القناة ${ch} غير متصلة`);
            }
            const cur = frameCache.get(cacheKey) || (!hd ? frameCache.get(`${dvr.id}:${ch}:1`) : null);
            if (cur && cur.at > prevAt) {
              if (cur.buf) return cur;
              if (cur.error) throw new Error(cur.error);
            }
          }
          if (existing && existing.buf && Date.now() - existing.at < 90_000) {
            return existing;
          }
          if (existing && existing.error) {
            throw new Error(existing.error);
          }
          throw new Error('في انتظار بث الكاميرا من جهاز الفرع...');
        } finally {
          inflightBridge.delete(cacheKey);
        }
      })();
      inflightBridge.set(cacheKey, bp);
      return bp;
    }

    // Direct mode (with continuous RTSP stream + 120ms micro-coalescing)
    ensureRtspLiveStream(dvr, dvr.host, Number(dvr.rtsp_port || 554) || 554, ch, hd, 'direct');
    const cached = frameCache.get(cacheKey);
    if (cached && cached.buf && Date.now() - cached.at < 120) {
      return cached;
    }
    if (inflightDirect.has(cacheKey)) {
      return inflightDirect.get(cacheKey);
    }
    const p = (async () => {
      try {
        const res = await fetchDirectSnapshot(dvr, ch, hd);
        verifiedWorkingChannels.add(`${dvr.id}:${ch}`);
        const rec = { buf: res.buf, mime: res.mime, at: res.at, error: '', transport: 'direct', hd: Boolean(hd) };
        frameCache.set(cacheKey, rec);
        emitLiveJpegFrame(dvr.id, ch, Boolean(hd), res.buf, res.at, 'direct');
        return rec;
      } finally {
        inflightDirect.delete(cacheKey);
      }
    })();
    inflightDirect.set(cacheKey, p);
    return p;
  }

  // Non-blocking single-request batch frame fetcher for the CCTV Wall (returns in <5ms, zero browser socket lockup!)
  async function pollWallFrames({ items = [], exclusive = false, actor = '', role = 'super' } = {}) {
    if (!Array.isArray(items) || !items.length) {
      return { ok: true, frames: {} };
    }
    const nowMs = Date.now();
    const outFrames = {};
    const dvrCache = new Map();
    const visibleItems = items.slice(0, 36);

    // Warm Sub-Stream Pool:
    // - When enlarging 1 camera (`exclusive === true`), keep the current grid's Sub-Streams (`!st.hd`) warm for 30s
    //   so returning to the camera wall is 100% instant (`0ms`) without any RTSP cold-start!
    // - Prune unused HD Main-Streams (`st.hd`) after 2.5s and switched-away branch streams after 4.5s.
    const requestedTileKeys = new Set();
    for (const it of visibleItems) {
      const dId = String((it && it.dvr_id) || '').trim();
      const cNum = Math.max(1, Math.min(64, Number((it && it.channel) || 1) || 1));
      if (dId) requestedTileKeys.add(`${dId}:${cNum}`);
    }
    for (const [k, st] of activeRtspStreams.entries()) {
      const tk = `${st.dvrId}:${st.ch}`;
      if (!requestedTileKeys.has(tk)) {
        const idleMs = nowMs - (st.lastPolledAt || st.startedAt || 0);
        const graceMs = (exclusive && !st.hd && activeRtspStreams.size <= 20) ? 30_000 : (st.hd ? 2500 : 4500);
        if (idleMs >= graceMs) {
          try { if (st.proc) st.proc.kill(); } catch (_) { }
          activeRtspStreams.delete(k);
        } else if (exclusive && !st.hd) {
          // Extend warm lease so proc.stdout doesn't self-terminate during the 30s Theater Mode window
          st.until = Math.max(st.until, nowMs + 8_000);
        }
      }
    }

    for (const it of visibleItems) {
      const dvrId = String((it && it.dvr_id) || '').trim();
      const ch = Math.max(1, Math.min(64, Number((it && it.channel) || 1) || 1));
      const hd = Boolean(it && it.hd);
      const sinceAt = Number((it && it.since_at) || 0);
      const sinceSeq = Number((it && it.since_seq) || 0);
      const wantBatch = Boolean(it && it.buffered);
      if (!dvrId) continue;

      let dvr = dvrCache.get(dvrId);
      if (dvr === undefined) {
        dvr = getRawDvr(dvrId);
        dvrCache.set(dvrId, dvr);
      }
      if (!dvr || !canAdminAccessDvr(dvr, actor, role)) continue;

      const tileKey = `${dvr.id}:${ch}`;
      const cacheKey = `${dvr.id}:${ch}:${hd ? 1 : 0}`;
      const fallbackKey = `${dvr.id}:${ch}:${hd ? 0 : 1}`;

      const deadCheck = deadChannelUntil.get(tileKey);
      const isCurrentlyDead = Boolean(deadCheck && deadCheck.until > nowMs && !verifiedWorkingChannels.has(tileKey));

      // Trigger background refresh without blocking the HTTP response!
      if (!isCurrentlyDead) {
        if (dvr.connection_mode === 'direct') {
          const rtspStreaming = ensureRtspLiveStream(dvr, dvr.host, Number(dvr.rtsp_port || 554) || 554, ch, hd, 'direct');
          const cur = frameCache.get(cacheKey);
          if (!rtspStreaming && (!cur || nowMs - cur.at > 240) && !inflightDirect.has(cacheKey)) {
            getFrame({ dvrId: dvr.id, channel: ch, hd, waitMs: 3000 }).catch(() => { });
          }
        } else if (dvr.connection_mode === 'router') {
          const remCam = parseRemoteChannelsMap(dvr)[String(ch)];
          const hasValidRemCam = Boolean(
            remCam &&
            remCam.host &&
            remCam.password &&
            !/^\*+$/.test(String(remCam.password))
          );
          if (hasValidRemCam) {
            dvrIpChannelFallbackUntil.set(tileKey, nowMs + 600_000);
            const activeDev = resolveActiveBridgeDevice(dvr);
            if (activeDev && activeDev.last_seen && (nowMs - Number(activeDev.last_seen) < 120_000)) {
              registerBridgeLease({ ...dvr, bridge_device_id: activeDev.device_id }, ch, hd, 14_000);
            }
          } else {
            let rCached = routerReachabilityCache.get(dvr.id);
            if (!rCached || (nowMs - rCached.checkedAt > (rCached.ok ? 40_000 : 18_000))) {
              ensureRouterDirectStatus(dvr, false).catch(() => { });
            }
            const rHost = (rCached && rCached.routerHost) || String(dvr.router_host || '').trim();
            const rPort = (rCached && rCached.routerPort) || Number(dvr.router_http_port || 8085) || 8085;
            const rRtspPort = (rCached && rCached.rtspPort) || Number(dvr.router_rtsp_port || 554) || 554;
            if (rHost) {
              const allowMainSub = Boolean(exclusive || visibleItems.length <= 4);
              const canTryRtsp = !rCached || rCached.rtspOpen !== false;
              const rtspStreaming = canTryRtsp
                ? ensureRtspLiveStream(dvr, rHost, rRtspPort, ch, hd, 'router', allowMainSub)
                : false;
              const cur = frameCache.get(cacheKey);
              const canTryHttp = !rCached || rCached.tcpOpen !== false;
              if (!canTryRtsp && !canTryHttp) {
                // Both router ports (8085 & 554) are closed (e.g. 4G CGNAT failover): auto-failover to online LAN branch PC if available!
                const activeDev = resolveActiveBridgeDevice(dvr);
                if (activeDev && activeDev.last_seen && (nowMs - Number(activeDev.last_seen) < 120_000)) {
                  registerBridgeLease({ ...dvr, bridge_device_id: activeDev.device_id }, ch, hd, 14_000);
                }
              }
              const needHttpFallback = !cur || (nowMs - cur.at > 1100);
              if (canTryHttp && !rtspStreaming && needHttpFallback && !inflightDirect.has(cacheKey)) {
                const p = fetchDirectSnapshot(
                  { ...dvr, host: rHost, http_port: rPort },
                  ch,
                  false
                )
                  .then((res) => {
                    verifiedWorkingChannels.add(tileKey);
                    if (rCached) rCached.failStreak = 0;
                    const latest = frameCache.get(cacheKey);
                    if (!latest || !String(latest.transport || '').includes('rtsp') || (nowMs - latest.at > 1500)) {
                      frameCache.set(cacheKey, { buf: res.buf, mime: res.mime, at: res.at, error: '', transport: 'router', hd: Boolean(hd) });
                      emitLiveJpegFrame(dvr.id, ch, Boolean(hd), res.buf, res.at, 'router');
                    }
                  })
                  .catch(() => {
                    if (hasValidRemCam) {
                      dvrIpChannelFallbackUntil.set(tileKey, Date.now() + 600_000);
                      const activeDev = resolveActiveBridgeDevice(dvr);
                      if (activeDev && activeDev.last_seen && (nowMs - Number(activeDev.last_seen) < 120_000)) {
                        registerBridgeLease({ ...dvr, bridge_device_id: activeDev.device_id }, ch, hd, 14_000);
                      }
                    }
                  })
                  .finally(() => {
                    inflightDirect.delete(cacheKey);
                  });
                inflightDirect.set(cacheKey, p);
              }
            }
          }
        } else {
          const activeDev = resolveActiveBridgeDevice(dvr);
          if (activeDev && activeDev.last_seen && (nowMs - Number(activeDev.last_seen) < 120_000)) {
            registerBridgeLease({ ...dvr, bridge_device_id: activeDev.device_id }, ch, hd, 14_000);
          }
        }
      }

      const hit = frameCache.get(cacheKey) || frameCache.get(fallbackKey);
      const ring = frameRingBuffers.get(cacheKey) || frameRingBuffers.get(fallbackKey);
      const deadInfo = deadChannelUntil.get(tileKey);
      if (hit && hit.buf) {
        if (wantBatch && ring && ring.frames.length > 0) {
          const rawSlice = sinceSeq > 0
            ? ring.frames.filter((fr) => fr.seq > sinceSeq).slice(-15)
            : ring.frames.slice(-10);
          const newBatch = rawSlice.map((fr) => ({
            seq: fr.seq,
            at: fr.at,
            b64: fr.b64 || (fr.rawBuf ? fr.rawBuf.toString('base64') : ''),
          }));
          outFrames[tileKey] = {
            ok: true,
            changed: newBatch.length > 0,
            at: hit.at,
            latest_seq: ring.seq,
            hd: Boolean(hd),
            mime: hit.mime || 'image/jpeg',
            transport: hit.transport || dvr.connection_mode,
            batch: newBatch,
            image: newBatch.length ? newBatch[newBatch.length - 1].b64 : '',
          };
        } else if (hit.at > sinceAt) {
          outFrames[tileKey] = {
            ok: true,
            changed: true,
            at: hit.at,
            latest_seq: ring ? ring.seq : 0,
            hd: Boolean(hd),
            mime: hit.mime || 'image/jpeg',
            transport: hit.transport || dvr.connection_mode,
            image: hit.buf.toString('base64'),
          };
        } else {
          outFrames[tileKey] = {
            ok: true,
            changed: false,
            at: hit.at,
            latest_seq: ring ? ring.seq : 0,
            hd: Boolean(hd),
            transport: hit.transport || dvr.connection_mode,
          };
        }
      } else if (deadInfo && deadInfo.until > nowMs && !verifiedWorkingChannels.has(tileKey)) {
        outFrames[tileKey] = {
          ok: false,
          dead: true,
          error: deadInfo.error || `القناة ${ch} غير متصلة`,
        };
      } else {
        const remCam = parseRemoteChannelsMap(dvr)[String(ch)];
        const activeDev = resolveActiveBridgeDevice(dvr);
        const devOnline = Boolean(activeDev && activeDev.last_seen && (nowMs - Number(activeDev.last_seen) < 120_000));
        const rInfo = dvr.connection_mode === 'router' ? routerReachabilityCache.get(dvr.id) : null;
        const routerOffline = Boolean(rInfo && rInfo.tcpOpen === false && rInfo.rtspOpen === false && !devOnline);
        outFrames[tileKey] = {
          ok: false,
          waiting: !routerOffline,
          offline: routerOffline,
          error: (remCam && remCam.host)
            ? `📵 كاميرا IP داخلية (${remCam.model || 'IPC'} · ${remCam.host}) غير متصلة حالياً بجهاز الـ DVR في فرع ${dvr.name}`
            : (routerOffline
              ? `🔌 راوتر فرع «${dvr.name}» غير متصل حالياً (مغلق أو خارج الخدمة)`
              : ((dvr.connection_mode === 'bridge' && !devOnline)
                ? `كمبيوتر الفرع (${(activeDev && (activeDev.label || activeDev.hostname)) || dvr.name}) غير متصل حالياً`
                : ((hit && hit.error) || `⏳ جاري استلام البث المباشر من راوتر الفرع (${dvr.router_host || dvr.host})...`))),
        };
      }
    }

    return { ok: true, frames: outFrames };
  }

  function probeTcpPort(host, port, timeoutMs = 650) {
    return new Promise((resolve) => {
      const sock = new net.Socket();
      let done = false;
      const finish = (ok) => {
        if (done) return;
        done = true;
        try { sock.destroy(); } catch (_) { }
        resolve(ok);
      };
      sock.setTimeout(timeoutMs);
      sock.once('connect', () => finish(true));
      sock.once('timeout', () => finish(false));
      sock.once('error', () => finish(false));
      sock.connect(port, host);
    });
  }

  async function scanLocalLanForDahua() {
    const nets = os.networkInterfaces();
    const prefixes = new Set();
    for (const list of Object.values(nets)) {
      for (const iface of list || []) {
        if (iface.family === 'IPv4' && !iface.internal && !iface.address.startsWith('100.')) {
          const parts = iface.address.split('.');
          if (parts.length === 4) prefixes.add(`${parts[0]}.${parts[1]}.${parts[2]}`);
        }
      }
    }
    const found = [];
    for (const prefix of Array.from(prefixes).slice(0, 2)) {
      const ips = [];
      for (let i = 1; i <= 254; i++) ips.push(`${prefix}.${i}`);
      const batchSize = 48;
      for (let b = 0; b < ips.length; b += batchSize) {
        const slice = ips.slice(b, b + batchSize);
        const results = await Promise.all(
          slice.map(async (ip) => {
            // Port 37777 is Dahua's signature TCP command port across all Dahua DVRs/NVRs/IPCams!
            const has37777 = await probeTcpPort(ip, 37777, 550);
            if (!has37777) return null;
            const has80 = await probeTcpPort(ip, 80, 450);
            const has8080 = !has80 ? await probeTcpPort(ip, 8080, 450) : false;
            return {
              host: ip,
              http_port: has80 ? 80 : (has8080 ? 8080 : 80),
              rtsp_port: 554,
              vendor: 'Dahua DVR / XVR (منفذ 37777 مكتشف)',
            };
          })
        );
        for (const item of results) {
          if (item) found.push(item);
        }
      }
    }
    return { ok: true, found };
  }

  async function scanBranchForDahua(bridgeDeviceId) {
    const devId = String(bridgeDeviceId || '').trim();
    if (!devId) return scanLocalLanForDahua();
    const dev = db.prepare('SELECT last_seen, label, hostname, app_version FROM devices WHERE device_id=?').get(devId);
    const devLabel = (dev && (dev.label || dev.hostname)) || devId;
    if (!dev || !dev.last_seen || Date.now() - Number(dev.last_seen) > 60_000) {
      throw new Error(`كمبيوتر الفرع (${devLabel}) غير متصل حالياً`);
    }
    if (!isVersionAtLeast(dev.app_version, 1, 0, 9)) {
      throw new Error(`كمبيوتر الفرع (${devLabel}) يعمل بالإصدار القديم v${dev.app_version || '1.0.0'} — اضغط زر «⬆️ ترقية جهاز الفرع لـ v1.0.9» أولاً`);
    }
    const started = Date.now();
    branchScanJobs.set(devId, { requestedAt: started, until: started + 15_000, result: null });
    while (Date.now() - started < 12_000) {
      await new Promise((r) => setTimeout(r, 250));
      const job = branchScanJobs.get(devId);
      if (job && Array.isArray(job.result)) {
        branchScanJobs.delete(devId);
        return { ok: true, found: job.result };
      }
    }
    branchScanJobs.delete(devId);
    throw new Error('لم يرد جهاز الفرع بنتيجة البحث (تأكد أن الجهاز متصل الآن ومحدّث للإصدار v1.0.9)');
  }

  function popPendingScanForDevice(deviceId) {
    const job = branchScanJobs.get(deviceId);
    if (!job) return false;
    if (job.until <= Date.now() || job.result !== null) return false;
    // Mark dispatched by extending until slightly while waiting for result
    job.dispatched = true;
    return !job.sentOnce && (job.sentOnce = true);
  }

  function ingestBranchScanResult(deviceId, foundList) {
    const job = branchScanJobs.get(deviceId);
    if (!job) return false;
    job.result = Array.isArray(foundList) ? foundList.slice(0, 20) : [];
    return true;
  }

  function popPendingCgiForDevice(deviceId) {
    if (!deviceId) return null;
    const nowMs = Date.now();
    const out = [];
    for (const [jid, job] of branchCgiJobs.entries()) {
      if (job.until <= nowMs) {
        branchCgiJobs.delete(jid);
        job.reject(new Error('انتهت مهلة انتظار استجابة جسر الفرع'));
        continue;
      }
      if (job.deviceId === deviceId && !job.dispatched) {
        job.dispatched = true;
        out.push(job.payload);
      }
    }
    return out.length ? out : null;
  }

  function ingestBranchCgiResult(deviceId, body) {
    const jid = String((body && body.job_id) || '');
    const job = branchCgiJobs.get(jid);
    if (!job || job.deviceId !== deviceId) return false;
    branchCgiJobs.delete(jid);
    if (body && body.error) {
      job.reject(new Error(String(body.error)));
      return true;
    }
    const buf = body && body.body_b64 ? Buffer.from(String(body.body_b64), 'base64') : Buffer.alloc(0);
    job.resolve({
      statusCode: Number(body.status || 200),
      contentType: String(body.content_type || 'text/plain'),
      body: buf,
    });
    return true;
  }

  async function executeDvrCgi(dvr, pathWithQuery, { timeoutMs = 9000, maxBytes = 262144 } = {}) {
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    let effectiveDvr = dvr;
    let effectivePath = pathWithQuery;
    // If executing PTZ or direct camera CGI on a hybrid IP camera channel, route directly only when not in 100% router mode
    if (dvr.connection_mode !== 'router' && /\/cgi-bin\/(ptz|snapshot|audio)\.cgi/i.test(pathWithQuery) && !dvr._no_remote_redirect) {
      const chMatch = pathWithQuery.match(/([?&]channel=)(\d+)/i);
      if (chMatch) {
        const reqCh = chMatch[2];
        const remCam = parseRemoteChannelsMap(dvr)[String(reqCh)];
        if (remCam && remCam.host && remCam.http_online) {
          effectiveDvr = {
            ...dvr,
            connection_mode: dvr.connection_mode === 'direct' ? 'direct' : 'bridge',
            host: remCam.host,
            http_port: Number(remCam.http_port || 80) || 80,
            username: remCam.username || dvr.username || 'admin',
            password: remCam.password || dvr.password || '',
          };
          effectivePath = pathWithQuery.replace(/([?&]channel=)\d+/i, `$1${Number(remCam.remote_channel || 1) || 1}`);
        }
      }
    }
    if (effectiveDvr.connection_mode === 'router') {
      const rState = await ensureRouterDirectStatus(effectiveDvr, false);
      const rHost = (rState && rState.routerHost) || String(effectiveDvr.router_host || '').trim();
      const rPort = (rState && rState.routerPort) || Number(effectiveDvr.router_http_port || 8085) || 8085;
      if (!rHost) {
        throw new Error(`بورت راوتر الفرع (${effectiveDvr.router_host || ''}:${rPort}) غير محدد بعد`);
      }
      const resp = await dahuaAuthedGet({
        host: rHost,
        port: rPort,
        pathWithQuery: effectivePath,
        username: effectiveDvr.username,
        password: effectiveDvr.password,
        timeoutMs,
      });
      return {
        statusCode: resp.statusCode,
        contentType: String((resp.headers && resp.headers['content-type']) || 'text/plain'),
        body: resp.body.length > maxBytes ? resp.body.subarray(0, maxBytes) : resp.body,
      };
    }
    if (effectiveDvr.connection_mode === 'direct') {
      const resp = await dahuaAuthedGet({
        host: effectiveDvr.host,
        port: effectiveDvr.http_port,
        pathWithQuery: effectivePath,
        username: effectiveDvr.username,
        password: effectiveDvr.password,
        timeoutMs,
      });
      return {
        statusCode: resp.statusCode,
        contentType: String((resp.headers && resp.headers['content-type']) || 'text/plain'),
        body: resp.body.length > maxBytes ? resp.body.subarray(0, maxBytes) : resp.body,
      };
    }

    const activeDev = resolveActiveBridgeDevice(effectiveDvr);
    const devId = String((activeDev && activeDev.device_id) || effectiveDvr.bridge_device_id || '').trim();
    const dev = activeDev || db.prepare('SELECT last_seen, label, hostname, app_version FROM devices WHERE device_id=?').get(devId);
    const devLabel = (dev && (dev.label || dev.hostname)) || devId;
    if (!dev || !dev.last_seen || Date.now() - Number(dev.last_seen) > 60_000) {
      throw new Error(`كمبيوتر الفرع (${devLabel}) غير متصل حالياً`);
    }
    if (!isVersionAtLeast(dev.app_version, 1, 1, 0)) {
      throw new Error(`هذه الميزة المتقدمة تتطلب ترقية كمبيوتر الفرع (${devLabel}) إلى الإصدار v1.1.0 — افتح إعدادات الـ DVR واضغط زر الترقية الصامتة`);
    }

    const jobId = rid('cgi_');
    return new Promise((resolve, reject) => {
      const waitLimit = Math.max(timeoutMs + 5000, 12_000);
      const timer = setTimeout(() => {
        if (branchCgiJobs.has(jobId)) {
          branchCgiJobs.delete(jobId);
          reject(new Error(`تأخر رد جهاز الـ DVR في فرع ${effectiveDvr.name}`));
        }
      }, waitLimit);
      branchCgiJobs.set(jobId, {
        deviceId: devId,
        dispatched: false,
        until: Date.now() + waitLimit,
        payload: {
          job_id: jobId,
          host: effectiveDvr.host,
          http_port: Number(effectiveDvr.http_port || 80),
          username: effectiveDvr.username || 'admin',
          password: effectiveDvr.password || '',
          path: effectivePath,
          max_bytes: maxBytes,
          timeout_ms: timeoutMs,
        },
        resolve: (val) => { clearTimeout(timer); resolve(val); },
        reject: (err) => { clearTimeout(timer); reject(err); },
      });
    });
  }

  function parseDahuaKvLines(text) {
    const map = {};
    for (const rawLine of String(text || '').split(/\r?\n/)) {
      const idx = rawLine.indexOf('=');
      if (idx > 0) {
        const k = rawLine.slice(0, idx).trim();
        const v = rawLine.slice(idx + 1).trim();
        map[k] = v;
      }
    }
    return map;
  }

  // Phase 1: Pull Camera Names + Hybrid RemoteDevice IP Cameras from DVR
  async function pullChannelNames(dvrId) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    const resp = await executeDvrCgi(dvr, '/cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle', { timeoutMs: 7500 });
    if (resp.statusCode === 401) throw new Error('اسم المستخدم أو كلمة مرور الـ DVR غير صحيحة');
    if (resp.statusCode !== 200) throw new Error(`رفض الـ DVR طلب أسماء القنوات (HTTP ${resp.statusCode})`);
    const txt = resp.body.toString('utf8');
    let existingNames = {};
    try { existingNames = JSON.parse(dvr.channel_names || '{}') || {}; } catch (_) { }
    let count = 0;
    let maxIdx = 0;
    for (const ln of txt.split(/\r?\n/)) {
      const m = ln.match(/table\.ChannelTitle\[(\d+)\]\.Name=(.+)$/);
      if (m) {
        const chNum = parseInt(m[1], 10) + 1;
        if (chNum > maxIdx) maxIdx = chNum;
        const ch = String(chNum);
        const title = m[2].trim();
        if (title) {
          existingNames[ch] = title;
          count++;
        }
      }
    }

    // Also inspect RemoteDevice table for hybrid IP cameras connected to the DVR (e.g. Dokki Channel 4 -> 10.10.1.8 IPC-A12)
    const remoteChannels = parseRemoteChannelsMap(dvr);
    const ipAudioChans = [];
    try {
      const remResp = await executeDvrCgi(dvr, '/cgi-bin/configManager.cgi?action=getConfig&name=RemoteDevice', { timeoutMs: 7500 });
      if (remResp.statusCode === 200 && remResp.body) {
        const remKv = parseDahuaKvLines(remResp.body.toString('utf8'));
        const byPrefix = new Map();
        for (const [k, v] of Object.entries(remKv)) {
          const m = k.match(/^(table\.RemoteDevice\.[^.]+)\.(.+)$/);
          if (m) {
            const pfx = m[1];
            const prop = m[2];
            if (!byPrefix.has(pfx)) byPrefix.set(pfx, {});
            byPrefix.get(pfx)[prop] = v;
          }
        }
        for (const [pfx, info] of byPrefix.entries()) {
          const idxMatch = pfx.match(/_(\d+)$/) || pfx.match(/\[(\d+)\]$/);
          if (!idxMatch) continue;
          const ch1 = parseInt(idxMatch[1], 10) + 1;
          const enabled = String(info.Enable || '').toLowerCase() === 'true' || info.Enable === '1';
          const addr = String(info.Address || '').trim();
          if (enabled && addr && addr !== '0.0.0.0' && addr !== '192.168.0.0') {
            if (ch1 > maxIdx) maxIdx = ch1;
            const model = String(info.DeviceType || 'IP-Cam').trim();
            const rawPass = String(info.Password || '').trim();
            const prevEntry = remoteChannels[String(ch1)];
            const resolvedPass = (rawPass && !/^\*+$/.test(rawPass))
              ? rawPass
              : ((prevEntry && prevEntry.password && !/^\*+$/.test(String(prevEntry.password)))
                ? prevEntry.password
                : (dvr.password || ''));
            remoteChannels[String(ch1)] = {
              host: addr,
              http_port: Number(info.HttpPort || 80) || 80,
              rtsp_port: Number(info.RtspPort || 554) || 554,
              username: String(info.UserName || 'admin').trim() || 'admin',
              password: resolvedPass,
              remote_channel: 1,
              model,
            };
            ipAudioChans.push(ch1);
            if (!existingNames[String(ch1)] || /^CAM\s*\d+$/i.test(existingNames[String(ch1)])) {
              existingNames[String(ch1)] = `IP ${model} (${addr})`;
            }
            deadChannelUntil.delete(`${dvr.id}:${ch1}`);
          }
        }
      }
    } catch (_) { }

    const nextChCount = (maxIdx > 0 && maxIdx !== dvr.channels_count) ? maxIdx : dvr.channels_count;
    db.prepare('UPDATE cctv_dvrs SET channel_names=?, channels_count=?, remote_channels_json=?, updated_at=? WHERE id=?').run(
      JSON.stringify(existingNames),
      nextChCount,
      JSON.stringify(remoteChannels),
      Date.now(),
      dvr.id
    );
    try {
      const audRes = await detectAudioChannels(dvr.id);
      if (ipAudioChans.length && audRes && Array.isArray(audRes.audio_channels)) {
        const mergedAud = Array.from(new Set([...audRes.audio_channels, ...ipAudioChans])).sort((a, b) => a - b);
        db.prepare('UPDATE cctv_dvrs SET audio_channels=? WHERE id=?').run(JSON.stringify(mergedAud), dvr.id);
      }
    } catch (_) {
      if (ipAudioChans.length) {
        db.prepare('UPDATE cctv_dvrs SET audio_channels=? WHERE id=?').run(JSON.stringify(ipAudioChans), dvr.id);
      }
    }
    return {
      ok: true,
      pulled_count: count,
      channel_names: existingNames,
      remote_channels: remoteChannels,
      dvrs: listDvrs().dvrs,
      message: count > 0 ? `✓ تم سحب أسماء ${count} كاميرا وكشف كاميرات الـ IP والصوت بنجاح` : 'تم الاتصال وسحب إعدادات القنوات بنجاح',
    };
  }

  // Phase 1: Rename a single camera in Arabic or hide/unhide a channel
  function saveChannelMeta({ dvrId, channel, title, hidden }) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    let names = {};
    let hiddenArr = [];
    try { names = JSON.parse(dvr.channel_names || '{}') || {}; } catch (_) { }
    try { hiddenArr = JSON.parse(dvr.hidden_channels || '[]') || []; } catch (_) { }
    if (!Array.isArray(hiddenArr)) hiddenArr = [];
    if (typeof title === 'string') {
      const clean = title.trim().slice(0, 60);
      if (clean) names[String(ch)] = clean;
      else delete names[String(ch)];
    }
    if (hidden !== undefined) {
      hiddenArr = hiddenArr.filter((x) => Number(x) !== ch);
      if (hidden) hiddenArr.push(ch);
    }
    db.prepare('UPDATE cctv_dvrs SET channel_names=?, hidden_channels=?, updated_at=? WHERE id=?').run(
      JSON.stringify(names),
      JSON.stringify(hiddenArr),
      Date.now(),
      dvr.id
    );
    invalidateDvrMemCache();
    return listDvrs();
  }

  // Phase 2: DVR & HDD Storage Health Check
  async function checkDvrHealth(dvrId) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    let hddStatus = 'unknown'; // 'ok' | 'missing' | 'error' | 'unknown'
    let totalBytes = 0;
    let usedBytes = 0;
    let hddStateRaw = '';
    let deviceModel = '';
    let serialNo = '';

    try {
      const stResp = await executeDvrCgi(dvr, '/cgi-bin/storageDevice.cgi?action=getDeviceAllInfo', { timeoutMs: 8000 });
      if (stResp.statusCode === 401) throw new Error('بيانات دخول الـ DVR غير صحيحة (401)');
      if (stResp.statusCode === 200) {
        const txt = stResp.body.toString('utf8');
        const kv = parseDahuaKvLines(txt);
        let hasAnyDiskEntry = false;
        let hasErr = false;
        for (const [k, v] of Object.entries(kv)) {
          if (/\.(Name|Path)$/i.test(k) && v) hasAnyDiskEntry = true;
          if (/TotalBytes$/i.test(k)) {
            const n = parseFloat(v);
            if (Number.isFinite(n) && n > 0) {
              totalBytes += n;
              hasAnyDiskEntry = true;
            }
          }
          if (/UsedBytes$/i.test(k)) {
            const u = parseFloat(v);
            if (Number.isFinite(u) && u >= 0) usedBytes += u;
          }
          if (/IsError$/i.test(k) && String(v).toLowerCase() === 'true') hasErr = true;
          if (/\.State$/i.test(k) && v) {
            hddStateRaw = v;
            if (/error|damage|bad|abnormal|unformatted/i.test(v)) hasErr = true;
          }
        }
        if (!hasAnyDiskEntry || /^Error/i.test(txt.trim())) {
          // Legacy Dahua HCVR-S2 / HCVR-S3 fallback (`factory.getCollect` -> `/dev/sda`)
          try {
            const colResp = await executeDvrCgi(dvr, '/cgi-bin/storageDevice.cgi?action=factory.getCollect', { timeoutMs: 6000 });
            if (colResp.statusCode === 200) {
              const colKv = parseDahuaKvLines(colResp.body.toString('utf8'));
              const devPaths = Object.values(colKv).filter((v) => v && v.startsWith('/dev/'));
              if (devPaths.length > 0) {
                hasAnyDiskEntry = true;
                for (const dp of devPaths.slice(0, 4)) {
                  const pResp = await executeDvrCgi(dvr, `/cgi-bin/storageDevice.cgi?action=getPartInfo&name=${encodeURIComponent(dp)}`, { timeoutMs: 6000 }).catch(() => null);
                  if (pResp && pResp.statusCode === 200) {
                    const pKv = parseDahuaKvLines(pResp.body.toString('utf8'));
                    for (const [pk, pv] of Object.entries(pKv)) {
                      if (/TotalBytes$/i.test(pk)) {
                        const n = parseFloat(pv);
                        if (Number.isFinite(n) && n > 0) totalBytes += n;
                      }
                      if (/UsedBytes$/i.test(pk)) {
                        const u = parseFloat(pv);
                        if (Number.isFinite(u) && u >= 0) usedBytes += u;
                      }
                      if (/IsError$/i.test(pk) && String(pv).toLowerCase() === 'true') hasErr = true;
                    }
                  }
                }
                hddStatus = hasErr ? 'error' : 'ok';
                hddStateRaw = hddStateRaw || 'Active';
              } else {
                hddStatus = 'missing';
              }
            } else {
              hddStatus = 'missing';
            }
          } catch (_) {
            hddStatus = 'missing';
          }
        } else {
          hddStatus = hasErr ? 'error' : (totalBytes > 0 ? 'ok' : 'missing');
        }
      }
    } catch (e) {
      if (String(e.message || '').includes('401') || String(e.message || '').includes('v1.1.0') || String(e.message || '').includes('غير متصل')) {
        throw e;
      }
    }

    try {
      const mResp = await executeDvrCgi(dvr, '/cgi-bin/magicBox.cgi?action=getDeviceType', { timeoutMs: 5000 });
      if (mResp.statusCode === 200) {
        const kv = parseDahuaKvLines(mResp.body.toString('utf8'));
        deviceModel = (kv.type || mResp.body.toString('utf8').trim()).slice(0, 60);
      }
    } catch (_) { }

    try {
      const sResp = await executeDvrCgi(dvr, '/cgi-bin/magicBox.cgi?action=getSerialNo', { timeoutMs: 5000 });
      if (sResp.statusCode === 200) {
        const kv = parseDahuaKvLines(sResp.body.toString('utf8'));
        serialNo = (kv.sn || '').slice(0, 60);
      }
    } catch (_) { }

    const totalGb = totalBytes > 0 ? Math.round((totalBytes / (1024 ** 3)) * 10) / 10 : 0;
    const freeGb = totalBytes > usedBytes ? Math.round(((totalBytes - usedBytes) / (1024 ** 3)) * 10) / 10 : 0;
    const offlineChannels = getAutoDeadChannelsList(dvr.id);
    const health = {
      ok: true,
      hdd_status: hddStatus,
      hdd_state: hddStateRaw,
      total_gb: totalGb,
      free_gb: freeGb,
      device_model: deviceModel,
      serial_no: serialNo,
      offline_channels: offlineChannels,
      checked_at: Date.now(),
    };
    db.prepare('UPDATE cctv_dvrs SET health_json=? WHERE id=?').run(JSON.stringify(health), dvr.id);
    if (!dvr.audio_channels || !String(dvr.audio_channels).trim().startsWith('[')) {
      try { await detectAudioChannels(dvr.id); } catch (_) { }
    }
    return { ok: true, dvr_id: dvr.id, name: dvr.name, health, dvrs: listDvrs().dvrs };
  }

  async function checkAllDvrsHealth() {
    const rows = db.prepare('SELECT * FROM cctv_dvrs WHERE enabled=1 ORDER BY created_at ASC').all();
    const results = [];
    for (const r of rows) {
      try {
        const h = await checkDvrHealth(r.id);
        results.push({ dvr_id: r.id, name: r.name, ok: true, health: h.health });
      } catch (e) {
        results.push({ dvr_id: r.id, name: r.name, ok: false, error: (e && e.message) || 'تعذر الفحص' });
      }
    }
    return { ok: true, results, dvrs: listDvrs().dvrs };
  }

  function buildSyntheticTimelineSegments(ch, startTime, endTime) {
    const segs = [];
    const stDate = new Date(String(startTime || '').replace(' ', 'T'));
    const etDate = new Date(String(endTime || '').replace(' ', 'T'));
    if (isNaN(stDate.getTime()) || isNaN(etDate.getTime()) || etDate <= stDate) {
      return [{ channel: ch, start_time: startTime, end_time: endTime, size_bytes: 0, type: 'rtsp_playback' }];
    }
    const pad = (n) => String(n).padStart(2, '0');
    const fmt = (d) =>
      `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    let cur = new Date(stDate.getTime());
    const maxNow = new Date();
    const limitEnd = etDate > maxNow ? maxNow : etDate;
    while (cur < limitEnd && segs.length < 24) {
      const next = new Date(Math.min(limitEnd.getTime(), cur.getTime() + 60 * 60 * 1000));
      if (next.getTime() - cur.getTime() >= 60 * 1000) {
        segs.push({
          channel: ch,
          start_time: fmt(cur),
          end_time: fmt(next),
          size_bytes: 0,
          type: 'rtsp_playback',
        });
      }
      cur = next;
    }
    return segs.length ? segs : [{ channel: ch, start_time: startTime, end_time: endTime, size_bytes: 0, type: 'rtsp_playback' }];
  }

  // Phase 3: Remote Playback Recording Search on DVR HDD (with automatic RTSP Playback timeline fallback for RTSP-only branches like Talaat)
  async function searchRecordings({ dvrId, channel = 1, startTime, endTime }) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const st = String(startTime || '').trim();
    const et = String(endTime || '').trim();
    if (!st || !et) throw new Error('يرجى تحديد وقت البداية والنهاية للبحث');

    let createResp = null;
    try {
      createResp = await executeDvrCgi(dvr, '/cgi-bin/mediaFileFind.cgi?action=factory.create', { timeoutMs: 6500 });
    } catch (_) {
      createResp = null;
    }
    if (!createResp || createResp.statusCode !== 200) {
      // Branch router only has RTSP port 554 open (e.g. Talaat): return direct RTSP playback timeline slots!
      return {
        ok: true,
        rtsp_direct: true,
        items: buildSyntheticTimelineSegments(ch, st, et),
      };
    }
    const createKv = parseDahuaKvLines(createResp.body.toString('utf8'));
    const objId = createKv.result || createResp.body.toString('utf8').trim();
    if (!objId) {
      return {
        ok: true,
        rtsp_direct: true,
        items: buildSyntheticTimelineSegments(ch, st, et),
      };
    }

    const items = [];
    try {
      for (const condCh of [ch, ch - 1]) {
        if (condCh < 0) continue;
        const findUrl =
          `/cgi-bin/mediaFileFind.cgi?action=findFile&object=${encodeURIComponent(objId)}` +
          `&condition.Channel=${condCh}` +
          `&condition.StartTime=${encodeURIComponent(st)}` +
          `&condition.EndTime=${encodeURIComponent(et)}`;
        const fResp = await executeDvrCgi(dvr, findUrl, { timeoutMs: 9000 });
        const fTxt = fResp.body.toString('utf8').trim();
        if (fResp.statusCode === 200 && /ok/i.test(fTxt)) {
          for (let page = 0; page < 3; page++) {
            const nextResp = await executeDvrCgi(
              dvr,
              `/cgi-bin/mediaFileFind.cgi?action=findNextFile&object=${encodeURIComponent(objId)}&count=100`,
              { timeoutMs: 10000 }
            );
            const kv = parseDahuaKvLines(nextResp.body.toString('utf8'));
            const foundCount = parseInt(kv.found || '0', 10) || 0;
            if (foundCount <= 0) break;
            for (let i = 0; i < foundCount; i++) {
              const pfx = `items[${i}]`;
              if (kv[`${pfx}.StartTime`] || kv[`${pfx}.FilePath`]) {
                items.push({
                  channel: ch,
                  start_time: kv[`${pfx}.StartTime`] || st,
                  end_time: kv[`${pfx}.EndTime`] || et,
                  size_bytes: Number(kv[`${pfx}.Length`] || 0) || 0,
                  file_path: kv[`${pfx}.FilePath`] || '',
                  type: kv[`${pfx}.Type`] || 'dav',
                });
              }
            }
            if (foundCount < 100) break;
          }
          if (items.length > 0) break;
        }
      }
    } catch (_) {
    } finally {
      executeDvrCgi(dvr, `/cgi-bin/mediaFileFind.cgi?action=close&object=${encodeURIComponent(objId)}`, { timeoutMs: 3500 }).catch(() => { });
      executeDvrCgi(dvr, `/cgi-bin/mediaFileFind.cgi?action=factory.destroy&object=${encodeURIComponent(objId)}`, { timeoutMs: 3500 }).catch(() => { });
    }

    if (!items.length) {
      return {
        ok: true,
        rtsp_direct: true,
        items: buildSyntheticTimelineSegments(ch, st, et),
      };
    }

    return { ok: true, items };
  }

  async function pullRtspPlaybackClipToMp4(dvr, ch, startTime, endTime) {
    const targetHost = dvr.connection_mode === 'router'
      ? String(dvr.router_host || dvr.host || '').trim()
      : String(dvr.host || '').trim();
    const targetPort = dvr.connection_mode === 'router'
      ? (Number(dvr.router_rtsp_port || dvr.rtsp_port || 554) || 554)
      : (Number(dvr.rtsp_port || 554) || 554);
    if (!targetHost) return null;

    // Dahua RTSP Playback time format: YYYY_MM_DD_HH_MM_SS
    const toRtspTime = (s) => String(s || '').trim().replace(/[- :T]/g, '_').slice(0, 19);
    const stFmt = toRtspTime(startTime);
    const etFmt = toRtspTime(endTime);
    const stMs = new Date(String(startTime || '').replace(' ', 'T')).getTime();
    const etMs = new Date(String(endTime || '').replace(' ', 'T')).getTime();
    const durSec = (!isNaN(stMs) && !isNaN(etMs) && etMs > stMs)
      ? Math.max(10, Math.min(90, Math.round((etMs - stMs) / 1000)))
      : 45;

    const u = encodeURIComponent(String(dvr.username || 'admin'));
    const p = encodeURIComponent(String(dvr.password || ''));
    const rtspUrl = `rtsp://${u}:${p}@${targetHost}:${targetPort}/cam/playback?channel=${ch}&starttime=${stFmt}&endtime=${etFmt}`;
    const outPath = path.join(os.tmpdir(), `dahua_rtsp_pb_${Date.now()}_${Math.random().toString(36).slice(2, 7)}.mp4`);
    try {
      const bin = resolveFfmpegBin();
      await runFfmpegAsync(
        bin,
        [
          '-hide_banner',
          '-loglevel', 'error',
          '-y',
          '-rtsp_transport', 'tcp',
          '-timeout', '8000000',
          '-i', rtspUrl,
          '-t', String(durSec),
          '-threads', '2',
          '-c:v', 'libx264',
          '-preset', 'ultrafast',
          '-profile:v', 'baseline',
          '-pix_fmt', 'yuv420p',
          '-c:a', 'aac',
          '-movflags', '+faststart',
          outPath,
        ],
        60000
      );
      if (fs.existsSync(outPath)) {
        const buf = await fs.promises.readFile(outPath);
        if (buf && buf.length > 1024 && buf.slice(4, 8).toString('ascii') === 'ftyp') {
          return buf;
        }
      }
    } catch (_) {
    } finally {
      try { if (fs.existsSync(outPath)) await fs.promises.unlink(outPath); } catch (_) { }
    }
    return null;
  }

  // Phase 3: Download & stream recorded incident clip as universal H.264 MP4 (HTTP loadfile.cgi + RTSP /cam/playback fallback)
  async function downloadRecordingClip({ dvrId, channel = 1, startTime, endTime }) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    resolveActiveBridgeDevice(dvr);
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const st = String(startTime || '').trim();
    const et = String(endTime || '').trim();
    if (!st || !et) throw new Error('وقت المقطع مفقود');
    const safeTime = st.replace(/[^0-9]/g, '').slice(0, 14);

    // 1. Try RTSP Playback first if HTTP port is known closed (e.g. Talaat), otherwise try HTTP loadfile.cgi then RTSP Playback!
    const rCached = routerReachabilityCache.get(dvr.id);
    const isHttpClosed = Boolean(rCached && rCached.tcpOpen === false);

    if (!isHttpClosed) {
      for (const sub of [1, 0]) {
        try {
          const loadPath =
            `/cgi-bin/loadfile.cgi?action=startLoad&channel=${ch}` +
            `&startTime=${encodeURIComponent(st)}` +
            `&endTime=${encodeURIComponent(et)}` +
            `&subtype=${sub}`;
          const resp = await executeDvrCgi(dvr, loadPath, { timeoutMs: 45_000, maxBytes: 45 * 1024 * 1024 });
          if (resp && resp.statusCode === 200 && resp.body && resp.body.length > 1024) {
            let outBuf = resp.body;
            const converted = await remuxDavBufferToMp4(outBuf);
            if (converted) {
              outBuf = converted;
            }
            const isMp4 = outBuf.slice(4, 8).toString('ascii') === 'ftyp';
            const ext = isMp4 ? 'mp4' : 'dav';
            const mime = isMp4 ? 'video/mp4' : 'application/octet-stream';
            return {
              buf: outBuf,
              mime,
              fileName: `Dahua_${dvr.name.replace(/[^\w\u0600-\u06FF-]+/g, '_')}_CH${ch}_${safeTime}.${ext}`,
            };
          }
        } catch (_) { }
      }
    }

    // 2. Fallback to Direct Async RTSP Playback over Port 554 (/cam/playback) -> Universal H.264 MP4
    const rtspMp4 = await pullRtspPlaybackClipToMp4(dvr, ch, st, et);
    if (rtspMp4) {
      return {
        buf: rtspMp4,
        mime: 'video/mp4',
        fileName: `Dahua_${dvr.name.replace(/[^\w\u0600-\u06FF-]+/g, '_')}_CH${ch}_${safeTime}.mp4`,
      };
    }

    throw new Error('لم يُعثر على تسجيل فيديو في هذه الفترة الزمنية على هارد الـ DVR');
  }

  // Phase 5: PTZ Directional & Optical Zoom Control
  async function ptzMove({ dvrId, channel = 1, code, speed = 4, durationMs = 350 }) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    const allowedCodes = ['Up', 'Down', 'Left', 'Right', 'ZoomTele', 'ZoomWide', 'FocusNear', 'FocusFar'];
    const cleanCode = allowedCodes.find((c) => c.toLowerCase() === String(code || '').toLowerCase());
    if (!cleanCode) throw new Error('أمر PTZ غير معروف');
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const spd = Math.max(1, Math.min(8, Number(speed || 4) || 4));
    const startPath = `/cgi-bin/ptz.cgi?action=start&channel=${ch}&code=${cleanCode}&arg1=0&arg2=${spd}&arg3=0`;
    const stopPath = `/cgi-bin/ptz.cgi?action=stop&channel=${ch}&code=${cleanCode}&arg1=0&arg2=${spd}&arg3=0`;
    await executeDvrCgi(dvr, startPath, { timeoutMs: 4500 });
    setTimeout(() => {
      executeDvrCgi(dvr, stopPath, { timeoutMs: 4500 }).catch(() => { });
    }, Math.max(180, Math.min(1500, Number(durationMs || 350))));
    return { ok: true };
  }

  // ----- Phase 6: Live Camera Audio (AAC 16kHz / G.711A / G.711Mu / PCM, 0% CPU when muted) -----

  async function detectAudioChannels(dvrId) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    const resp = await executeDvrCgi(dvr, '/cgi-bin/configManager.cgi?action=getConfig&name=Encode', {
      timeoutMs: 8500,
      maxBytes: 524288,
    });
    if (resp.statusCode === 401) throw new Error('بيانات دخول الـ DVR غير صحيحة (401)');
    if (resp.statusCode !== 200) throw new Error(`تعذر قراءة إعدادات الصوت من الـ DVR (HTTP ${resp.statusCode})`);
    const txt = resp.body.toString('utf8');
    const foundSet = new Set();
    for (const ln of txt.split(/\r?\n/)) {
      const m = ln.match(/table\.Encode\[(\d+)\]\.(?:MainFormat|ExtraFormat)\[\d+\]\.AudioEnable=(true|1)\b/i);
      if (m) {
        const ch = parseInt(m[1], 10) + 1;
        if (ch >= 1 && ch <= 64) foundSet.add(ch);
      }
    }
    // Also check RemoteDevice for active IP cameras (e.g. IPC-K2E-3H1W / IPC-K2E-3R1W) which stream AAC audio directly over RTSP
    try {
      const rdResp = await executeDvrCgi(dvr, '/cgi-bin/configManager.cgi?action=getConfig&name=RemoteDevice', {
        timeoutMs: 6500,
        maxBytes: 524288,
      });
      if (rdResp.statusCode === 200 && rdResp.body) {
        const rdTxt = rdResp.body.toString('utf8');
        const enabledIpIdx = new Set();
        const validIpIdx = new Set();
        for (const ln of rdTxt.split(/\r?\n/)) {
          const mEn = ln.match(/NETCAMERA_INFO_(\d+)\.Enable=(true|1)\b/i);
          if (mEn) enabledIpIdx.add(parseInt(mEn[1], 10));
          const mAddr = ln.match(/NETCAMERA_INFO_(\d+)\.Address=(\d+\.\d+\.\d+\.\d+)/i);
          if (mAddr && mAddr[2] !== '192.168.0.0' && mAddr[2] !== '0.0.0.0') {
            validIpIdx.add(parseInt(mAddr[1], 10));
          }
        }
        for (const idx of enabledIpIdx) {
          if (validIpIdx.has(idx)) {
            const ch = idx + 1;
            if (ch >= 1 && ch <= 64) foundSet.add(ch);
          }
        }
      }
    } catch (_) { }
    const sorted = Array.from(foundSet).sort((a, b) => a - b);
    db.prepare('UPDATE cctv_dvrs SET audio_channels=? WHERE id=?').run(JSON.stringify(sorted), dvr.id);
    return {
      ok: true,
      dvr_id: dvr.id,
      audio_channels: sorted,
      dvrs: listDvrs().dvrs,
    };
  }

  function getOrCreateAudioStream(streamKey) {
    let st = audioStreams.get(streamKey);
    if (!st) {
      st = {
        seq: 0,
        adtsCarry: Buffer.alloc(0),
        chunks: [],
        error: '',
        errorAt: 0,
        fallbackInflight: false,
      };
      audioStreams.set(streamKey, st);
      if (audioStreams.size > 48) {
        const oldest = audioStreams.keys().next().value;
        audioStreams.delete(oldest);
      }
    }
    return st;
  }

  function stripDhavAudioPayloads(buf) {
    if (!buf || buf.length < 32) return buf;
    // Check ASCII "DHAV" (0x44 0x48 0x41 0x56)
    if (buf[0] !== 0x44 || buf[1] !== 0x48 || buf[2] !== 0x41 || buf[3] !== 0x56) {
      return buf;
    }
    const parts = [];
    let off = 0;
    while (off + 32 <= buf.length) {
      if (buf[off] !== 0x44 || buf[off + 1] !== 0x48 || buf[off + 2] !== 0x41 || buf[off + 3] !== 0x56) {
        off += 1;
        continue;
      }
      const pktLen = buf.readUInt32LE(off + 8);
      const hdrLen = buf.readUInt8(off + 12) || 24;
      if (pktLen < hdrLen + 8 || pktLen > 65536 || off + pktLen > buf.length) {
        break;
      }
      const frameType = buf[off + 4];
      if (frameType === 0xf0) {
        parts.push(buf.subarray(off + hdrLen, off + pktLen - 8));
      }
      off += pktLen;
    }
    return parts.length ? Buffer.concat(parts) : buf;
  }

  function extractCompleteAdtsFrames(buf) {
    const frames = [];
    let pos = 0;
    let sampleRate = 16000;
    let lastValidEnd = 0;
    while (pos + 7 <= buf.length) {
      if (buf[pos] === 0xff && (buf[pos + 1] & 0xf0) === 0xf0 && (buf[pos + 1] & 0x06) === 0x00) {
        const frameLen = ((buf[pos + 3] & 0x03) << 11) | (buf[pos + 4] << 3) | ((buf[pos + 5] & 0xe0) >> 5);
        const sfIdx = (buf[pos + 2] >> 2) & 0x0f;
        if (frameLen >= 7 && frameLen <= 2048 && sfIdx < ADTS_SAMPLE_RATES.length) {
          if (pos + frameLen > buf.length) {
            break;
          }
          // Verify next byte (if available) is also an ADTS syncword so random 0xFFFx bytes never false-trigger
          if (pos + frameLen + 2 <= buf.length) {
            if (buf[pos + frameLen] !== 0xff || (buf[pos + frameLen + 1] & 0xf0) !== 0xf0) {
              pos += 1;
              continue;
            }
          }
          sampleRate = ADTS_SAMPLE_RATES[sfIdx] || 16000;
          frames.push(buf.subarray(pos, pos + frameLen));
          pos += frameLen;
          lastValidEnd = pos;
          continue;
        }
      }
      pos += 1;
    }
    const remainder = pos < buf.length ? Buffer.from(buf.subarray(lastValidEnd > 0 ? pos : Math.max(0, buf.length - 2048))) : Buffer.alloc(0);
    return {
      framesBuf: frames.length ? Buffer.concat(frames) : null,
      frameCount: frames.length,
      sampleRate,
      remainder,
    };
  }

  function ingestRawAudioBytes(dvrId, channel, contentType, rawBuf) {
    if (!rawBuf || !rawBuf.length) return;
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const streamKey = `${dvrId}:${ch}`;
    const st = getOrCreateAudioStream(streamKey);
    st.error = '';

    const inner = stripDhavAudioPayloads(rawBuf);
    if (!inner || !inner.length) return;

    // Auto-learn working audio channel in DB if it delivered real audio bytes
    try {
      const dvrRow = db.prepare('SELECT audio_channels FROM cctv_dvrs WHERE id=?').get(dvrId);
      if (dvrRow) {
        const curArr = JSON.parse(dvrRow.audio_channels || '[]') || [];
        if (Array.isArray(curArr) && !curArr.includes(ch)) {
          curArr.push(ch);
          curArr.sort((a, b) => a - b);
          db.prepare('UPDATE cctv_dvrs SET audio_channels=? WHERE id=?').run(JSON.stringify(curArr), dvrId);
        }
      }
    } catch (_) { }

    const ctLower = String(contentType || '').toLowerCase();
    const isExplicitPcm = ctLower.includes('pcm') || ctLower.includes('l16');
    const looksAdts =
      !isExplicitPcm && (
        ctLower.includes('aac') ||
        (inner.length >= 7 && inner[0] === 0xff && (inner[1] & 0xf0) === 0xf0 && (inner[1] & 0x06) === 0x00)
      );

    if (looksAdts) {
      const combined = st.adtsCarry.length ? Buffer.concat([st.adtsCarry, inner]) : inner;
      const capped = combined.length > 65536 ? combined.subarray(combined.length - 65536) : combined;
      const parsed = extractCompleteAdtsFrames(capped);
      const nowTs = Date.now();
      // Coalesce at least 8 ADTS frames (~512ms @ 16kHz) or 400ms elapsed so Web Audio plays a silky continuous stream
      if (parsed.framesBuf && parsed.frameCount > 0 && (parsed.frameCount >= 8 || !st.lastEmitAt || (nowTs - st.lastEmitAt >= 400))) {
        st.adtsCarry = parsed.remainder;
        st.lastEmitAt = nowTs;
        st.seq += 1;
        st.chunks.push({
          seq: st.seq,
          at: nowTs,
          format: 'aac',
          sample_rate: parsed.sampleRate,
          frame_count: parsed.frameCount,
          data_b64: parsed.framesBuf.toString('base64'),
        });
        if (st.chunks.length > 32) st.chunks.splice(0, st.chunks.length - 32);
      } else {
        st.adtsCarry = capped;
      }
      return;
    }

    // Fallback for G.711Mu / G.711A / 16-bit PCM
    let pcmBuf;
    let pcmSampleRate = 8000;
    if (ctLower.includes('pcm') || ctLower.includes('l16')) {
      pcmBuf = inner.length % 2 === 0 ? inner : inner.subarray(0, inner.length - 1);
      if (ctLower.includes('16000') || ctLower.includes('pcm16k')) pcmSampleRate = 16000;
    } else {
      const table = (ctLower.includes('ulaw') || ctLower.includes('mulaw') || ctLower === 'audio/basic')
        ? ULAW_TO_PCM16
        : ALAW_TO_PCM16;
      pcmBuf = Buffer.allocUnsafe(inner.length * 2);
      for (let i = 0; i < inner.length; i++) {
        pcmBuf.writeInt16LE(table[inner[i]], i * 2);
      }
    }
    if (!pcmBuf || pcmBuf.length < 2) return;
    st.seq += 1;
    st.chunks.push({
      seq: st.seq,
      at: Date.now(),
      format: 'pcm16',
      sample_rate: pcmSampleRate,
      frame_count: 0,
      data_b64: pcmBuf.toString('base64'),
    });
    if (st.chunks.length > 28) st.chunks.splice(0, st.chunks.length - 28);
  }

  function ingestBridgeAudioChunk({ deviceId, dvrId, channel, contentType, dataB64, error }) {
    let realDvrId = String(dvrId || '');
    let realChannel = Number(channel || 1);
    const ipchMatch = realDvrId.match(/^(.+)__ipch_(\d+)$/);
    if (ipchMatch) {
      realDvrId = ipchMatch[1];
      realChannel = parseInt(ipchMatch[2], 10) || 1;
    }
    const dvr = getRawDvr(realDvrId);
    if (!dvr) return false;
    const ch = Math.max(1, Math.min(64, realChannel || 1));
    const lease = audioLeases.get(dvr.id);
    const isActive = Boolean(lease && lease.channel === ch && lease.until > Date.now());
    const st = getOrCreateAudioStream(`${dvr.id}:${ch}`);
    if (error) {
      st.error = String(error).slice(0, 220);
      st.errorAt = Date.now();
      return false;
    }
    if (!isActive) return false;
    if (dataB64) {
      const raw = Buffer.from(String(dataB64), 'base64');
      ingestRawAudioBytes(dvr.id, ch, contentType, raw);
    }
    return true;
  }

  async function ensureDirectAudioStream(dvr, channel) {
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const streamKey = `${dvr.id}:${ch}`;
    if (directAudioReqs.has(streamKey)) return;

    const st = getOrCreateAudioStream(streamKey);

    // 1. Prefer RTSP Audio Stream (Port 554) first: works for ALL IP cameras (including ONVIF IPC-K2E-3H1W in Nozha & October)
    // and coaxial cameras, outputting clean 16kHz ADTS AAC frames!
    const rtspPort = Number(dvr.router_rtsp_port || dvr.rtsp_port || 554) || 554;
    const rtspOpen = await checkRtspTcpPortFast(dvr.host, rtspPort, 1000);
    if (rtspOpen) {
      const userEnc = encodeURIComponent(String(dvr.username || 'admin'));
      const passEnc = encodeURIComponent(String(dvr.password || ''));
      const rtspUrl = `rtsp://${userEnc}:${passEnc}@${dvr.host}:${rtspPort}/cam/realmonitor?channel=${ch}&subtype=1`;
      try {
        const proc = spawn(
          resolveFfmpegBin(),
          [
            '-hide_banner',
            '-loglevel', 'error',
            '-fflags', 'nobuffer',
            '-flags', 'low_delay',
            '-probesize', '16384',
            '-analyzeduration', '220000',
            '-rtsp_transport', 'tcp',
            '-i', rtspUrl,
            '-vn',
            '-c:a', 'aac',
            '-b:a', '32k',
            '-ar', '16000',
            '-ac', '1',
            '-flush_packets', '1',
            '-f', 'adts',
            'pipe:1',
          ],
          { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }
        );
        let gotRtspAudio = false;
        const wrapper = {
          destroy: () => {
            try { proc.kill(); } catch (_) { }
          },
        };
        directAudioReqs.set(streamKey, wrapper);

        proc.stdout.on('data', (chunk) => {
          gotRtspAudio = true;
          const lease = audioLeases.get(dvr.id);
          if (!lease || lease.channel !== ch || lease.until <= Date.now()) {
            try { proc.kill(); } catch (_) { }
            directAudioReqs.delete(streamKey);
            return;
          }
          ingestRawAudioBytes(dvr.id, ch, 'audio/aac', chunk);
        });

        proc.on('close', () => {
          directAudioReqs.delete(streamKey);
          if (!gotRtspAudio && !st.chunks.length) {
            st.error = `🔇 الكاميرا رقم ${ch} لا ترسل مسار صوت حالياً من الـ DVR`;
            st.errorAt = Date.now();
          }
        });
        return;
      } catch (_) {
        directAudioReqs.delete(streamKey);
      }
    }

    // 2. Fallback to HTTP /cgi-bin/audio.cgi if RTSP port 554 is closed on the branch router
    const pq = `/cgi-bin/audio.cgi?action=getAudio&httptype=singlepart&channel=${ch}`;
    const cacheKey = `${dvr.host}:${dvr.http_port}:${dvr.username}`;
    let authHdr = '';
    const cached = digestCache.get(cacheKey);
    if (!cached || !cached.challenge) {
      try {
        const probe = await rawHttpGet({ host: dvr.host, port: dvr.http_port, pathWithQuery: pq, timeoutMs: 2500 });
        const rawWww = probe.headers && probe.headers['www-authenticate'];
        const wwwStr = Array.isArray(rawWww) ? rawWww.join(', ') : String(rawWww || '');
        const chObj = parseDigestHeader(wwwStr);
        if (chObj) digestCache.set(cacheKey, { challenge: chObj, nc: 1 });
      } catch (_) { }
    }
    const curDigest = digestCache.get(cacheKey);
    if (curDigest && curDigest.challenge) {
      curDigest.nc = (curDigest.nc || 1) + 1;
      authHdr = buildDigestAuthorization({
        method: 'GET',
        uri: pq,
        username: dvr.username,
        password: dvr.password,
        challenge: curDigest.challenge,
        ncNum: curDigest.nc,
      });
    } else {
      authHdr = 'Basic ' + Buffer.from(`${dvr.username}:${dvr.password}`, 'utf8').toString('base64');
    }

    const req = http.request(
      {
        hostname: dvr.host,
        port: Number(dvr.http_port || 80),
        path: pq,
        method: 'GET',
        headers: {
          Authorization: authHdr,
          Accept: '*/*',
          'User-Agent': 'IT-ELKHAWGA-CCTV/1.1',
        },
      },
      (res) => {
        if (res.statusCode === 401) {
          const rawWww = res.headers && res.headers['www-authenticate'];
          const wwwStr = Array.isArray(rawWww) ? rawWww.join(', ') : String(rawWww || '');
          const freshChallenge = parseDigestHeader(wwwStr);
          if (freshChallenge) {
            digestCache.set(cacheKey, { challenge: freshChallenge, nc: 1 });
          } else {
            digestCache.delete(cacheKey);
          }
          res.resume();
          directAudioReqs.delete(streamKey);
          return;
        }
        if (res.statusCode !== 200) {
          st.error = `هذه الكاميرا غير مزوّدة بمايكروفون أو الصوت مغلق في الـ DVR (HTTP ${res.statusCode})`;
          st.errorAt = Date.now();
          res.resume();
          directAudioReqs.delete(streamKey);
          return;
        }
        const ct = String((res.headers && res.headers['content-type']) || 'Audio/AAC');
        let gotAny = false;
        res.on('data', (chunk) => {
          gotAny = true;
          const lease = audioLeases.get(dvr.id);
          if (!lease || lease.channel !== ch || lease.until <= Date.now()) {
            try { req.destroy(); } catch (_) { }
            directAudioReqs.delete(streamKey);
            return;
          }
          ingestRawAudioBytes(dvr.id, ch, ct, chunk);
        });
        res.on('end', () => {
          if (!gotAny) {
            st.error = 'هذه الكاميرا غير مزوّدة بمايكروفون أو الصوت غير مفعّل لها في الـ DVR';
            st.errorAt = Date.now();
          }
          directAudioReqs.delete(streamKey);
        });
      }
    );
    directAudioReqs.set(streamKey, req);
    req.on('error', (err) => {
      if (!st.chunks.length) {
        const isHangup = /socket hang up|ECONNRESET/i.test(String((err && err.message) || ''));
        st.error = isHangup
          ? `🔇 مايكروفون الكاميرا رقم ${ch} مغلق من داخل الكاميرا نفسها (فعّل خيار Audio / المايك من تطبيق Imou Life أو إعدادات Encode في الـ DVR)`
          : ('هذه الكاميرا غير مزوّدة بمايكروفون أو تعذر فتح الصوت: ' + (err.message || ''));
        st.errorAt = Date.now();
      }
      directAudioReqs.delete(streamKey);
    });
    req.end();
  }

  async function pollAudio({ dvrId, channel = 1, sinceSeq = 0 }) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));

    const streamKey = `${dvr.id}:${ch}`;
    const st = getOrCreateAudioStream(streamKey);
    const prevLease = audioLeases.get(dvr.id);
    if (!prevLease || prevLease.channel !== ch) {
      st.error = '';
      st.adtsCarry = Buffer.alloc(0);
      if (prevLease && prevLease.channel !== ch) {
        const oldDirect = directAudioReqs.get(`${dvr.id}:${prevLease.channel}`);
        if (oldDirect) {
          try { oldDirect.destroy(); } catch (_) { }
          directAudioReqs.delete(`${dvr.id}:${prevLease.channel}`);
        }
      }
    }

    let useDirectRouterAudio = false;
    let routerDvrForAudio = dvr;
    if (dvr.connection_mode === 'router') {
      const rCached = routerReachabilityCache.get(dvr.id);
      if (!rCached || (Date.now() - rCached.checkedAt > 35_000)) {
        ensureRouterDirectStatus(dvr, false).catch(() => { });
      }
      const rHost = (rCached && rCached.routerHost) || String(dvr.router_host || '').trim();
      const rPort = (rCached && rCached.routerPort) || Number(dvr.router_http_port || 8085) || 8085;
      if (!rHost) {
        throw new Error(`عنوان راوتر الفرع (${dvr.name}) غير محدد`);
      }
      useDirectRouterAudio = true;
      routerDvrForAudio = { ...dvr, host: rHost, http_port: rPort };
    }

    // Automatically enable AudioEnable=true on both MainFormat and ExtraFormat for this channel via the active router/DVR endpoint
    if (sinceSeq === 0) {
      try {
        const knownAudio = (typeof dvr.audio_channels === 'string' && dvr.audio_channels.trim().startsWith('['))
          ? (JSON.parse(dvr.audio_channels) || [])
          : [];
        if (!Array.isArray(knownAudio) || !knownAudio.includes(ch)) {
          const idx = ch - 1;
          executeDvrCgi(
            routerDvrForAudio,
            `/cgi-bin/configManager.cgi?action=setConfig&Encode[${idx}].MainFormat[0].AudioEnable=true&Encode[${idx}].ExtraFormat[0].AudioEnable=true`,
            { timeoutMs: 3200 }
          ).catch(() => { });
        }
      } catch (_) { }
    }

    const activeBridgeDev = (dvr.connection_mode === 'bridge' || (dvr.connection_mode === 'router' && !useDirectRouterAudio))
      ? resolveActiveBridgeDevice(dvr)
      : null;
    const activeBridgeId = (activeBridgeDev && activeBridgeDev.device_id) || String(dvr.bridge_device_id || '');

    audioLeases.set(dvr.id, {
      dvrId: dvr.id,
      bridgeDeviceId: (dvr.connection_mode === 'bridge' || (dvr.connection_mode === 'router' && !useDirectRouterAudio))
        ? activeBridgeId
        : '',
      channel: ch,
      until: Date.now() + 7500,
    });

    if (dvr.connection_mode === 'bridge' || (dvr.connection_mode === 'router' && !useDirectRouterAudio)) {
      const dev = activeBridgeDev || db.prepare('SELECT last_seen, label, hostname, app_version FROM devices WHERE device_id=?').get(activeBridgeId);
      const devLabel = (dev && (dev.label || dev.hostname)) || activeBridgeId;
      if (!dev || !dev.last_seen || Date.now() - Number(dev.last_seen) > 60_000) {
        throw new Error(`كمبيوتر الفرع (${devLabel}) غير متصل حالياً`);
      }
      // Seamless fallback if branch PC is still on v1.1.0 before silent upgrade to v1.1.1
      if (!isVersionAtLeast(dev.app_version, 1, 1, 1) && isVersionAtLeast(dev.app_version, 1, 1, 0) && !st.fallbackInflight) {
        st.fallbackInflight = true;
        executeDvrCgi(dvr, `/cgi-bin/audio.cgi?action=getAudio&httptype=singlepart&channel=${ch}`, {
          maxBytes: 4096,
          timeoutMs: 6500,
        })
          .then((r) => {
            if (r.statusCode === 200 && r.body && r.body.length > 0) {
              ingestRawAudioBytes(dvr.id, ch, r.contentType, r.body);
            } else {
              st.error = `هذه الكاميرا غير مزوّدة بمايكروفون (HTTP ${r.statusCode})`;
            }
          })
          .catch((e) => {
            st.error = String((e && e.message) || '').includes('Unexpected EOF')
              ? 'هذه الكاميرا غير مزوّدة بمايكروفون أو الصوت غير مفعّل لها في الـ DVR'
              : ((e && e.message) || 'تعذر جلب الصوت');
          })
          .finally(() => {
            st.fallbackInflight = false;
          });
      }
    } else {
      ensureDirectAudioStream(routerDvrForAudio, ch).catch(() => { });
    }

    if (st.error && (!st.chunks.length || Date.now() - st.errorAt < 5000)) {
      audioLeases.delete(dvr.id);
      return { ok: false, error: st.error };
    }

    const reqSeq = Number(sinceSeq || 0);
    const nowMs = Date.now();
    const freshChunks = st.chunks.filter((c) => nowMs - c.at < 8000);
    const outChunks = reqSeq > 0
      ? freshChunks.filter((c) => c.seq > reqSeq)
      : freshChunks.slice(-2);

    return {
      ok: true,
      seq: st.seq,
      chunks: outChunks,
    };
  }

  function stopAudio({ dvrId = '' } = {}) {
    if (dvrId) {
      const lease = audioLeases.get(dvrId);
      audioLeases.delete(dvrId);
      if (lease) {
        const req = directAudioReqs.get(`${dvrId}:${lease.channel}`);
        if (req) {
          try { req.destroy(); } catch (_) { }
          directAudioReqs.delete(`${dvrId}:${lease.channel}`);
        }
      }
    } else {
      audioLeases.clear();
      for (const req of directAudioReqs.values()) {
        try { req.destroy(); } catch (_) { }
      }
      directAudioReqs.clear();
    }
    return { ok: true };
  }

  // ==========================================================================
  // Dahua Next-Generation Enterprise Streaming Gateway
  // (MediaMTX WebRTC WHEP + Zero-Transcode fMP4 MSE Multiplexer + HLS Fallback)
  // ==========================================================================
  const MEDIAMTX_DIR = 'C:\\ProgramData\\IT-ELKHAWGA-Relay\\mediamtx';
  const MEDIAMTX_EXE = `${MEDIAMTX_DIR}\\mediamtx.exe`;
  const MEDIAMTX_CFG = `${MEDIAMTX_DIR}\\mediamtx.generated.yml`;
  let mediaMtxProc = null;
  let mediaMtxConfigSig = '';

  function buildDvrRtspUrl(dvr, channel, hd = false) {
    if (!dvr) return '';
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const sub = hd ? 0 : 1;
    const targetHost = dvr.connection_mode === 'router'
      ? String(dvr.router_host || dvr.host || '').trim()
      : String(dvr.host || '').trim();
    const targetPort = dvr.connection_mode === 'router'
      ? (Number(dvr.router_rtsp_port || dvr.rtsp_port || 554) || 554)
      : (Number(dvr.rtsp_port || 554) || 554);
    if (!targetHost) return '';
    const u = encodeURIComponent(String(dvr.username || 'admin'));
    const p = encodeURIComponent(String(dvr.password || ''));
    const customRtspPath = dvr.rtsp_path ? String(dvr.rtsp_path).trim() : '';
    return customRtspPath
      ? `rtsp://${u}:${p}@${targetHost}:${targetPort}${customRtspPath.startsWith('/') ? '' : '/'}${customRtspPath}`
      : `rtsp://${u}:${p}@${targetHost}:${targetPort}/cam/realmonitor?channel=${ch}&subtype=${sub}`;
  }

  function buildMediaMtxPathName(dvrId, channel, hd = false) {
    const cleanId = String(dvrId || '').replace(/[^A-Za-z0-9_-]/g, '');
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    return `cam_${cleanId}_${ch}_${hd ? 'main' : 'sub'}`;
  }

  // Firewall-Safe WebRTC ICE UDP Bridge (:8794 in node.exe <-> 127.0.0.1:8189 MediaMTX):
  // Allows external/VPN browsers to stream native low-latency UDP WebRTC through node.exe's allowed firewall profile!
  const WEBRTC_BRIDGE_UDP_PORT = 8794;
  const webrtcUdpSessions = new Map(); // `${rinfo.address}:${rinfo.port}` -> { upstreamSock, lastAt }
  let webrtcBridgeSock = null;
  function ensureWebRtcUdpBridge() {
    if (webrtcBridgeSock) return;
    try {
      const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      sock.on('error', () => {
        try { sock.close(); } catch (_) { }
        webrtcBridgeSock = null;
      });
      sock.on('message', (msg, rinfo) => {
        const peerKey = `${rinfo.address}:${rinfo.port}`;
        let sess = webrtcUdpSessions.get(peerKey);
        if (!sess) {
          if (webrtcUdpSessions.size > 120) {
            const oldestKey = webrtcUdpSessions.keys().next().value;
            const oldS = webrtcUdpSessions.get(oldestKey);
            if (oldS) { try { oldS.upstreamSock.close(); } catch (_) { } }
            webrtcUdpSessions.delete(oldestKey);
          }
          const up = dgram.createSocket('udp4');
          up.on('message', (backMsg) => {
            if (sess) sess.lastAt = Date.now();
            try { sock.send(backMsg, rinfo.port, rinfo.address); } catch (_) { }
          });
          up.on('error', () => {
            try { up.close(); } catch (_) { }
            webrtcUdpSessions.delete(peerKey);
          });
          sess = { upstreamSock: up, lastAt: Date.now() };
          webrtcUdpSessions.set(peerKey, sess);
        } else {
          sess.lastAt = Date.now();
        }
        try { sess.upstreamSock.send(msg, 8189, '127.0.0.1'); } catch (_) { }
      });
      sock.bind(WEBRTC_BRIDGE_UDP_PORT, '0.0.0.0');
      webrtcBridgeSock = sock;
      setInterval(() => {
        const nowT = Date.now();
        for (const [k, v] of webrtcUdpSessions.entries()) {
          if (nowT - v.lastAt > 25000) {
            try { v.upstreamSock.close(); } catch (_) { }
            webrtcUdpSessions.delete(k);
          }
        }
      }, 10000).unref();
    } catch (_) { }
  }
  ensureWebRtcUdpBridge();

  function getServerLanIpv4() {
    try {
      const nets = os.networkInterfaces() || {};
      for (const list of Object.values(nets)) {
        for (const ni of list || []) {
          if (ni && ni.family === 'IPv4' && !ni.internal && !String(ni.address).startsWith('169.254.') && !String(ni.address).startsWith('100.')) {
            return ni.address;
          }
        }
      }
    } catch (_) { }
    return '192.168.20.164';
  }

  function syncAndEnsureMediaMtxGateway(forceReload = false) {
    try {
      if (!fs.existsSync(MEDIAMTX_EXE)) return false;
      const rows = db.prepare('SELECT * FROM cctv_dvrs WHERE enabled=1 ORDER BY created_at ASC').all();
      const ffBin = resolveFfmpegBin().replace(/\\/g, '/');
      const lanIp = getServerLanIpv4();
      const yamlLines = [
        'logLevel: warn',
        'logDestinations: [stdout]',
        'api: yes',
        'apiAddress: 127.0.0.1:9997',
        'rtsp: yes',
        'rtspAddress: 127.0.0.1:8554',
        'rtmp: no',
        'srt: no',
        'hls: yes',
        'hlsAddress: 127.0.0.1:8888',
        'hlsVariant: lowLatency',
        'hlsSegmentCount: 7',
        'hlsSegmentDuration: 1s',
        'hlsPartDuration: 200ms',
        'hlsAllowOrigins: ["*"]',
        'webrtc: yes',
        'webrtcAddress: 127.0.0.1:8889',
        'webrtcLocalUDPAddress: 127.0.0.1:8189',
        `webrtcAdditionalHosts: ["${lanIp}", "127.0.0.1"]`,
        'webrtcIPsFromInterfaces: no',
        'webrtcAllowOrigins: ["*"]',
        'paths:',
      ];
      let hasAnyPath = false;
      for (const dvr of rows) {
        const totalCh = Math.max(1, Math.min(64, Number(dvr.channels_count || 8) || 8));
        const dvrNm = String(dvr.name || '');
        for (let ch = 1; ch <= totalCh; ch++) {
          for (const hd of [true, false]) {
            const rtspUrl = buildDvrRtspUrl(dvr, ch, hd);
            if (!rtspUrl) continue;
            hasAnyPath = true;
            const pName = buildMediaMtxPathName(dvr.id, ch, hd);
            const escapedUrl = rtspUrl.replace(/"/g, '\\"');
            const isH265Path = /talaat|طلعت/i.test(dvrNm) || (hd && /maadi|معادي|helwan|حلوان/i.test(dvrNm));
            yamlLines.push(`  ${pName}:`);
            if (isH265Path) {
              const vf = hd ? 'scale=1280:720:flags=fast_bilinear' : 'scale=640:360:flags=fast_bilinear';
              const mr = hd ? '1000k' : '360k';
              const cmd = `"${ffBin}" -hide_banner -loglevel error -fflags +nobuffer+discardcorrupt+genpts -flags low_delay -probesize 96000 -analyzeduration 300000 -rtsp_transport tcp -i "${escapedUrl}" -an -vsync 0 -threads 1 -vf ${vf} -c:v libx264 -preset ultrafast -tune zerolatency -profile:v baseline -level:v 3.1 -maxrate ${mr} -bufsize 900k -pix_fmt yuv420p -g 12 -bf 0 -f rtsp -rtsp_transport tcp rtsp://127.0.0.1:8554/${pName}`;
              yamlLines.push('    source: publisher');
              yamlLines.push(`    runOnDemand: '${cmd.replace(/'/g, "''")}'`);
              yamlLines.push('    runOnDemandRestart: yes');
              yamlLines.push('    runOnDemandStartTimeout: 8s');
              yamlLines.push('    runOnDemandCloseAfter: 6s');
            } else {
              yamlLines.push(`    source: "${escapedUrl}"`);
              yamlLines.push('    sourceProtocol: tcp');
              yamlLines.push('    sourceOnDemand: yes');
              yamlLines.push('    sourceOnDemandStartTimeout: 7s');
              yamlLines.push('    sourceOnDemandCloseAfter: 6s');
            }
          }
        }
      }
      if (!hasAnyPath) {
        yamlLines.push('  all_others:');
      }
      const yamlText = yamlLines.join('\n') + '\n';
      const sigChanged = yamlText !== mediaMtxConfigSig || forceReload || !fs.existsSync(MEDIAMTX_CFG);
      if (sigChanged) {
        fs.writeFileSync(MEDIAMTX_CFG, yamlText, 'utf8');
        mediaMtxConfigSig = yamlText;
        // MediaMTX automatically hot-reloads mediamtx.generated.yml on disk write without dropping active streams;
        // only restart the process when explicitly forced (e.g. port/global config change).
        if (forceReload && mediaMtxProc && !mediaMtxProc.killed && mediaMtxProc.exitCode === null) {
          try { mediaMtxProc.kill(); } catch (_) { }
          mediaMtxProc = null;
        }
      }
      if (!mediaMtxProc || mediaMtxProc.killed || mediaMtxProc.exitCode !== null) {
        mediaMtxProc = spawn(MEDIAMTX_EXE, [MEDIAMTX_CFG], {
          cwd: MEDIAMTX_DIR,
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        mediaMtxProc.on('exit', (code) => {
          writeCctvLog('WARN', 'MEDIAMTX_EXIT', `توقفت بوابة MediaMTX (code=${code})، سيتم إعادة تشغيلها عند الطلب`);
          mediaMtxProc = null;
        });
        writeCctvLog('INFO', 'MEDIAMTX_BOOT', 'تم تشغيل بوابة MediaMTX Streaming Gateway على 127.0.0.1:8889 (WebRTC WHEP) و 127.0.0.1:8888 (Low-Latency HLS)');
      }
      return true;
    } catch (err) {
      writeCctvLog('ERROR', 'MEDIAMTX_ERR', `خطأ في تهيئة MediaMTX: ${(err && err.message) || err}`);
      return false;
    }
  }
  setTimeout(() => syncAndEnsureMediaMtxGateway(false), 1200);

  // ==========================================================================
  // Direct Zero-Leak RTSP-to-fMP4 Streaming Engine (Restored 0cad0c6 Architecture)
  // - Disabled background go2rtc daemon (which leaked permanent RTSP sockets and choked branch VDSL upload)
  // - 0% CPU native -c:v copy fMP4 remuxing with monotonic +genpts for H.264 streams
  // - Instant on-demand H.264 ultrafast pipe ONLY for H.265 streams when client lacks hardware HEVC
  // - IDR Keyframe GOP ring cache for 5ms warm-join without P-frame corruption, and 5s auto-idle RTSP release
  // ==========================================================================
  let go2RtcProc = null;
  function buildGo2RtcStreamName(dvrId, channel, hd = false) {
    const cleanId = String(dvrId || '').replace(/[^A-Za-z0-9_-]/g, '');
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    return `${cleanId}_${ch}_${hd ? 'main' : 'sub'}`;
  }
  function syncAndEnsureGo2RtcGateway() {
    return false;
  }

  // Deduplicated Zero-Transcode fMP4/MSE Multiplexer Sessions:
  // If multiple admins watch the same camera simultaneously, ONLY 1 RTSP connection is opened to the branch router!
  const activeFmp4Hubs = new Map();

  function parseIsoBoxes(buf) {
    const out = [];
    let off = 0;
    while (off + 8 <= buf.length) {
      const sz = buf.readUInt32BE(off);
      if (sz < 8 || off + sz > buf.length) break;
      const type = buf.slice(off + 4, off + 8).toString('ascii');
      out.push({ type, size: sz, start: off, end: off + sz });
      off += sz;
    }
    return out;
  }

  function isKeyframeMoofFragment(fragBuf) {
    try {
      if (!fragBuf || fragBuf.length < 24) return false;
      const moofSz = fragBuf.readUInt32BE(0);
      if (moofSz < 16 || moofSz > fragBuf.length) return false;
      if (fragBuf.slice(4, 8).toString('ascii') !== 'moof') return false;
      const moofBoxes = parseIsoBoxes(fragBuf.subarray(8, moofSz));
      const traf = moofBoxes.find((b) => b.type === 'traf');
      if (!traf) return false;
      const trafSlice = fragBuf.subarray(8 + traf.start + 8, 8 + traf.end);
      const trafBoxes = parseIsoBoxes(trafSlice);
      let defaultSampleFlags = 0x01010000;
      const tfhd = trafBoxes.find((b) => b.type === 'tfhd');
      if (tfhd && tfhd.size >= 16) {
        const tfhdFlags = trafSlice.readUInt32BE(tfhd.start + 8) & 0xffffff;
        let pos = tfhd.start + 16; // after version/flags (4) + track_ID (4)
        if (tfhdFlags & 0x000001) pos += 8; // base-data-offset
        if (tfhdFlags & 0x000002) pos += 4; // sample-description-index
        if (tfhdFlags & 0x000008) pos += 4; // default-sample-duration
        if (tfhdFlags & 0x000010) pos += 4; // default-sample-size
        if ((tfhdFlags & 0x000020) && pos + 4 <= tfhd.end) {
          defaultSampleFlags = trafSlice.readUInt32BE(pos);
        }
      }
      const trun = trafBoxes.find((b) => b.type === 'trun');
      if (!trun || trun.size < 16) return (defaultSampleFlags & 0x01010000) === 0;
      const trunFlags = trafSlice.readUInt32BE(trun.start + 8) & 0xffffff;
      let pos = trun.start + 16; // after version/flags (4) + sample_count (4)
      if (trunFlags & 0x000001) pos += 4; // data-offset
      if ((trunFlags & 0x000004) && pos + 4 <= trun.end) {
        const firstFlags = trafSlice.readUInt32BE(pos);
        return (firstFlags & 0x01010000) === 0;
      }
      if (trunFlags & 0x000100) pos += 4; // sample-duration of sample[0]
      if (trunFlags & 0x000200) pos += 4; // sample-size of sample[0]
      if ((trunFlags & 0x000400) && pos + 4 <= trun.end) {
        const sample0Flags = trafSlice.readUInt32BE(pos);
        return (sample0Flags & 0x01010000) === 0;
      }
      return (defaultSampleFlags & 0x01010000) === 0;
    } catch (_) {
      return false;
    }
  }

  function detectFmp4CodecMime(initSegment) {
    if (!initSegment || initSegment.length < 16) {
      return { codecMime: 'video/mp4; codecs="avc1.640020"', videoCodec: 'H.264', width: 0, height: 0 };
    }
    let width = 0;
    let height = 0;
    const sampleBoxIdx =
      initSegment.indexOf(Buffer.from('avc1')) !== -1
        ? initSegment.indexOf(Buffer.from('avc1'))
        : (initSegment.indexOf(Buffer.from('hev1')) !== -1
            ? initSegment.indexOf(Buffer.from('hev1'))
            : initSegment.indexOf(Buffer.from('hvc1')));
    if (sampleBoxIdx !== -1 && sampleBoxIdx + 32 <= initSegment.length) {
      width = initSegment.readUInt16BE(sampleBoxIdx + 28);
      height = initSegment.readUInt16BE(sampleBoxIdx + 30);
    }
    const avcIdx = initSegment.indexOf(Buffer.from('avcC'));
    if (avcIdx !== -1 && avcIdx + 8 <= initSegment.length) {
      const prof = initSegment[avcIdx + 5].toString(16).padStart(2, '0');
      const compat = initSegment[avcIdx + 6].toString(16).padStart(2, '0');
      const level = initSegment[avcIdx + 7].toString(16).padStart(2, '0');
      return {
        codecMime: `video/mp4; codecs="avc1.${prof}${compat}${level}"`,
        videoCodec: 'H.264',
        width,
        height,
      };
    }
    const hvcIdx = initSegment.indexOf(Buffer.from('hvcC'));
    if (hvcIdx !== -1) {
      return {
        codecMime: 'video/mp4; codecs="hev1.1.6.L120.90"',
        videoCodec: 'H.265 / HEVC',
        width,
        height,
      };
    }
    return { codecMime: 'video/mp4; codecs="avc1.640020"', videoCodec: 'H.264', width, height };
  }

  // Channels whose 3MP/2K Smart H.265+ Main Stream exceeds branch VDSL upload or uses 20s LTR POC gaps:
  // automatically served at 1280x720 Lanczos+Unsharp HD from real-time Sub-Stream with 0% gray artifacts!
  const smartSub1UpscaleChannels = new Set();

  // Per-DVR RTSP handshake pacing queue so opening 4–9 cameras on the same branch DVR never floods its RTSP server
  const dvrHandshakeLastAt = new Map(); // dvrId -> timestamp ms
  const activeTabMuxSessions = new Map(); // tabSid -> detachAll() for instant 0ms mux teardown across proxies

  function extractTabSidFromReq(req) {
    try {
      if (!req || !req.url) return '';
      const u = new URL(req.url, 'http://127.0.0.1');
      return String(u.searchParams.get('tab_sid') || '').trim().slice(0, 64);
    } catch (_) {
      return '';
    }
  }

  function getOrCreateFmp4Hub(dvr, channel, hd = false, mode = 'h264') {
    const ch = Math.max(1, Math.min(64, Number(channel || 1) || 1));
    const safeMode = mode === 'copy' ? 'copy' : 'h264';
    const hubKey = `${dvr.id}:${ch}:${hd ? 1 : 0}:${safeMode}`;
    const existing = activeFmp4Hubs.get(hubKey);
    if (existing && existing.proc && !existing.proc.killed && existing.proc.exitCode === null) {
      return existing;
    }

    const rtspUrl = buildDvrRtspUrl(dvr, ch, hd);
    if (!rtspUrl) {
      throw new Error('عنوان RTSP للفرع غير مكتمل');
    }

    const startedAt = Date.now();
    const hub = {
      hubKey,
      proc: null,
      dvrId: dvr.id,
      dvrName: dvr.name || dvr.id,
      ch,
      hd: Boolean(hd),
      mode: safeMode,
      initBuf: null,
      codecMime: 'video/mp4; codecs="avc1.640020"',
      videoCodec: 'H.264',
      latestFragment: null,
      gopChunks: [],
      isKeyframeAligned: false,
      clients: new Set(),
      muxClients: new Set(), // fn({ type: 'init' | 'chunk' | 'close' | 'no_signal', hub, data })
      startedAt,
      lastDataAt: startedAt,
      bytesTotal: 0,
      firstFrameMs: 0,
      idleTimer: null,
    };
    activeFmp4Hubs.set(hubKey, hub);

    // Pace concurrent RTSP handshakes to the same DVR by 55ms (prevents RTSP DESCRIBE collision without adding 1.5s delay on 8-ch walls)
    const nowTs = Date.now();
    const prevSpawnAt = dvrHandshakeLastAt.get(dvr.id) || 0;
    const nextAllowedAt = Math.max(nowTs, prevSpawnAt + 55);
    dvrHandshakeLastAt.set(dvr.id, nextAllowedAt);
    const spawnDelayMs = Math.max(0, nextAllowedAt - nowTs);

    const remCam = parseRemoteChannelsMap(dvr)[String(ch)];
    const hasValidRemCam = Boolean(
      remCam &&
      remCam.host &&
      remCam.password &&
      !/^\*+$/.test(String(remCam.password))
    );

    const launchDirectFmp4Stream = (useHd = Boolean(hd), forceTranscodeH264 = false, forceSub1Upscale = false) => {
      if (activeFmp4Hubs.get(hubKey) !== hub) return;
      const baseStreamName = buildGo2RtcStreamName(dvr.id, ch, useHd);
      const dvrNm = String(dvr.name || '');
      const tileKey = `${dvr.id}:${ch}`;
      const useSub1HdSharp = Boolean(
        useHd && (
          forceSub1Upscale ||
          smartSub1UpscaleChannels.has(tileKey) ||
          (dvr.connection_mode === 'router' && /helwan|حلوان/i.test(dvrNm))
        )
      );
      const isKnownH265 =
        forceTranscodeH264 ||
        useSub1HdSharp ||
        confirmedH265Go2RtcStreams.has(baseStreamName) ||
        /talaat|طلعت/i.test(dvrNm) ||
        (useHd && /maadi|معادي|helwan|حلوان|october|اكتوبر|أكتوبر/i.test(dvrNm));
      let closed = false;
      let carry = Buffer.alloc(0);
      let ffProc = null;
      let initWatchdog = null;

      const handleObj = {
        killed: false,
        exitCode: null,
        kill: () => {
          if (handleObj.killed) return;
          handleObj.killed = true;
          handleObj.exitCode = 0;
          if (initWatchdog) {
            clearTimeout(initWatchdog);
            initWatchdog = null;
          }
          if (ffProc) {
            try { ffProc.kill(); } catch (_) { }
            ffProc = null;
          }
        },
      };
      hub.proc = handleObj;

      const finalizeClose = () => {
        if (closed) return;
        // Transparent HD -> SD Auto-Failover inside the same hub if Main Stream (subtype=0) fails
        if (!hub.initBuf && useHd && !handleObj.killed && activeFmp4Hubs.get(hubKey) === hub) {
          closed = true;
          if (initWatchdog) {
            clearTimeout(initWatchdog);
            initWatchdog = null;
          }
          if (ffProc) {
            try { ffProc.kill(); } catch (_) { }
            ffProc = null;
          }
          writeCctvLog(
            'INFO',
            'MSE_HD_TO_SD_FALLBACK',
            `تحويل تلقائي سلس من Main HD إلى Sub SD داخل نفس الجلسة: فرع=${hub.dvrName} كاميرا=${ch}`,
            `hd_fb_${hubKey}`,
            10000
          );
          setTimeout(() => {
            if (activeFmp4Hubs.get(hubKey) === hub) {
              launchDirectFmp4Stream(false, false);
            }
          }, 80);
          return;
        }

        closed = true;
        handleObj.killed = true;
        if (handleObj.exitCode === null) handleObj.exitCode = 1;
        if (initWatchdog) {
          clearTimeout(initWatchdog);
          initWatchdog = null;
        }
        if (ffProc) {
          try { ffProc.kill(); } catch (_) { }
          ffProc = null;
        }

        const hadInit = Boolean(hub.initBuf);
        if (hadInit) {
          verifiedWorkingChannels.add(tileKey);
          channelFailCounts.delete(tileKey);
          deadChannelUntil.delete(tileKey);
        }

        if (!hadInit && hasValidRemCam) {
          dvrIpChannelFallbackUntil.set(tileKey, Date.now() + 600_000);
          deadChannelUntil.delete(tileKey);
          const activeDev = resolveActiveBridgeDevice(dvr);
          if (activeDev && activeDev.device_id) {
            registerBridgeLease({ ...dvr, bridge_device_id: activeDev.device_id }, ch, useHd, 16_000);
          }
        }

        const failCnt = (!hadInit && !hasValidRemCam) ? ((channelFailCounts.get(tileKey) || 0) + 1) : 0;
        let isConfirmedNoSignal = false;
        if (!hadInit && !useHd && !hasValidRemCam && !verifiedWorkingChannels.has(tileKey)) {
          channelFailCounts.set(tileKey, failCnt);
          if (failCnt >= 2) {
            isConfirmedNoSignal = true;
            deadChannelUntil.set(tileKey, {
              until: Date.now() + 180_000,
              error: 'لا توجد صورة في هذه الكاميرا حالياً (No Signal)',
            });
          }
        }

        if (activeFmp4Hubs.get(hubKey) === hub) {
          activeFmp4Hubs.delete(hubKey);
        }

        for (const clientRes of hub.clients) {
          try {
            if (!clientRes.headersSent) {
              clientRes.writeHead(502, {
                'Content-Type': 'application/json; charset=utf-8',
                'Access-Control-Allow-Origin': '*',
                'X-Cctv-No-Signal': isConfirmedNoSignal ? '1' : '0',
                'X-Cctv-Bridge-Fallback': (!hadInit && hasValidRemCam) ? '1' : '0',
              });
              clientRes.end(JSON.stringify({
                ok: false,
                code: (!hadInit && hasValidRemCam) ? 'bridge_fallback' : (isConfirmedNoSignal ? 'no_signal' : 'stream_closed'),
                error: 'لا توجد إشارة فيديو من هذه القناة',
              }));
            } else if (!clientRes.writableEnded) {
              clientRes.end();
            }
          } catch (_) { }
        }
        hub.clients.clear();

        for (const muxCb of hub.muxClients) {
          try {
            muxCb({
              type: (!hadInit && hasValidRemCam)
                ? 'bridge_fallback'
                : (isConfirmedNoSignal ? 'no_signal' : 'close'),
              hub,
            });
          } catch (_) { }
        }
        hub.muxClients.clear();
      };

      const watchdogTimeoutMs = useHd ? 9500 : 6500;
      initWatchdog = setTimeout(() => {
        if (!hub.initBuf && !closed) {
          try { if (ffProc) ffProc.kill(); } catch (_) { }
          finalizeClose();
        }
      }, watchdogTimeoutMs);

      const broadcastFragment = (fragBuf) => {
        hub.latestFragment = fragBuf;
        const isKf = isKeyframeMoofFragment(fragBuf);
        if (isKf) {
          hub.gopChunks = [fragBuf];
          hub.gopBytes = fragBuf.length;
          hub.isKeyframeAligned = true;
        } else if (hub.isKeyframeAligned && hub.gopChunks.length > 0) {
          if ((hub.gopBytes || 0) + fragBuf.length <= 2 * 1024 * 1024 && hub.gopChunks.length < 96) {
            hub.gopChunks.push(fragBuf);
            hub.gopBytes = (hub.gopBytes || 0) + fragBuf.length;
          } else {
            // GOP exceeded safety cap: clear partial GOP instead of keeping [0..13] and creating a mid-GOP timestamp hole!
            hub.gopChunks = [];
            hub.gopBytes = 0;
            hub.isKeyframeAligned = false;
          }
        }
        for (const clientRes of hub.clients) {
          try {
            if (clientRes.headersSent && !clientRes.writableEnded) {
              if (!clientRes.__cctvKeyframeReady) {
                if (!isKf) continue;
                clientRes.__cctvKeyframeReady = true;
              }
              clientRes.write(fragBuf);
            }
          } catch (_) { }
        }
        for (const muxCb of hub.muxClients) {
          try {
            muxCb({ type: 'chunk', hub, data: fragBuf, isKeyframe: isKf });
          } catch (_) { }
        }
      };

      const onFmp4Chunk = (chunk, engineLabel) => {
        if (closed) return;
        hub.lastDataAt = Date.now();
        hub.bytesTotal += chunk.length;
        carry = carry.length ? Buffer.concat([carry, chunk]) : chunk;

        if (carry.length > 4 * 1024 * 1024) {
          carry = Buffer.alloc(0);
          return;
        }

        while (true) {
          const boxes = parseIsoBoxes(carry);
          if (!hub.initBuf) {
            const ftyp = boxes.find((b) => b.type === 'ftyp');
            const moov = boxes.find((b) => b.type === 'moov');
            if (ftyp && moov) {
              const initEnd = moov.end;
              const candInitBuf = Buffer.from(carry.subarray(0, initEnd));
              const det = detectFmp4CodecMime(candInitBuf);
              const isNonStandardHdGeometry = Boolean(
                useHd &&
                det.width > 0 &&
                det.height > 0 &&
                (det.width < det.height || det.width > 1920 || det.height > 1080 || (det.width % 16) !== 0 || (det.height % 16) !== 0)
              );
              const isHevcDetected =
                det.codecMime.includes('hev1') || det.codecMime.includes('hvc1') || det.videoCodec.includes('H.265');
              if (
                !isKnownH265 &&
                ((safeMode === 'h264' && isHevcDetected) || (useHd && isHevcDetected) || isNonStandardHdGeometry)
              ) {
                confirmedH265Go2RtcStreams.add(baseStreamName);
                // If 3MP/4MP (>1920x1080) over a branch VDSL router, go straight to crisp 1280x720 Lanczos+Unsharp without choking VDSL upload!
                const jumpToSub1Sharp = Boolean(useHd && dvr.connection_mode === 'router' && det.width > 1920);
                if (jumpToSub1Sharp) {
                  smartSub1UpscaleChannels.add(tileKey);
                }
                writeCctvLog(
                  'INFO',
                  'MSE_H265_AUTO_TRANSCODE',
                  `توحيد أبعاد وترميز البث (${det.width}x${det.height} ${det.videoCodec}) إلى H.264 1280x720 نقي: فرع=${hub.dvrName} كاميرا=${ch} (${useHd ? 'Main HD' : 'Sub SD'})`,
                  `h265_upgrade_${baseStreamName}`,
                  10000
                );
                closed = true;
                if (initWatchdog) {
                  clearTimeout(initWatchdog);
                  initWatchdog = null;
                }
                try { if (ffProc) ffProc.kill(); } catch (_) { }
                carry = Buffer.alloc(0);
                setTimeout(() => {
                  if (activeFmp4Hubs.get(hubKey) === hub) {
                    launchDirectFmp4Stream(useHd, true, jumpToSub1Sharp);
                  }
                }, 30);
                return;
              }
              if (initWatchdog) {
                clearTimeout(initWatchdog);
                initWatchdog = null;
              }
              deadChannelUntil.delete(tileKey);
              channelFailCounts.delete(tileKey);
              verifiedWorkingChannels.add(tileKey);
              hub.initBuf = candInitBuf;
              hub.codecMime = det.codecMime;
              hub.videoCodec = `${det.videoCodec} ${engineLabel}`;
              hub.firstFrameMs = Date.now() - hub.startedAt;
              carry = carry.subarray(initEnd);

              writeCctvLog(
                'INFO',
                'MSE_INIT_READY',
                `جاهزية البث المباشر fMP4 (${engineLabel}) لفرع=${hub.dvrName} كاميرا=${ch} (${useHd ? 'Main HD' : 'Sub SD'}) خلال ${hub.firstFrameMs}ms | الترميز=${hub.videoCodec}`,
                `mse_init_${hubKey}`,
                8000
              );

              for (const clientRes of hub.clients) {
                try {
                  if (!clientRes.headersSent) {
                    clientRes.writeHead(200, {
                      'Content-Type': 'video/mp4',
                      'Cache-Control': 'no-store, no-cache, must-revalidate',
                      'Connection': 'keep-alive',
                      'Access-Control-Allow-Origin': '*',
                      'Access-Control-Expose-Headers': 'X-Video-Codec, X-Codec-Mime, X-Stream-Mode, X-First-Frame-Ms',
                      'X-Video-Codec': hub.videoCodec,
                      'X-Codec-Mime': hub.codecMime,
                      'X-Stream-Mode': engineLabel,
                      'X-First-Frame-Ms': String(hub.firstFrameMs),
                    });
                  }
                  clientRes.__cctvKeyframeReady = false;
                  clientRes.write(hub.initBuf);
                } catch (_) { }
              }

              for (const muxCb of hub.muxClients) {
                try {
                  muxCb({ type: 'init', hub, data: hub.initBuf });
                } catch (_) { }
              }
              continue;
            }
            break;
          }

          const moofIdx = boxes.findIndex((b) => b.type === 'moof');
          if (moofIdx !== -1 && moofIdx + 1 < boxes.length && boxes[moofIdx + 1].type === 'mdat') {
            const moof = boxes[moofIdx];
            const mdat = boxes[moofIdx + 1];
            const fragBuf = Buffer.from(carry.subarray(moof.start, mdat.end));
            carry = carry.subarray(mdat.end);
            broadcastFragment(fragBuf);
            continue;
          }
          break;
        }
      };

      const targetRtspUrl = buildDvrRtspUrl(dvr, ch, useSub1HdSharp ? false : useHd);
      if (!targetRtspUrl) {
        finalizeClose();
        return;
      }

      if (isKnownH265) {
        // Direct Low-Latency Real-Time 1.0x FFmpeg H.264 Pipe:
        // - `-err_detect explode` + NO `-flags low_delay` drops corrupt Smart H.265+ mid-GOP POC P-frames so Frame #0 is 100% clean!
        // - `-probesize 250000 -analyzeduration 600000` + `-fps_mode vfr` prevents the 90k tbr -> QP=55 pixelation bug!
        // - `sliced-threads=0` + `1280x720,setsar=1` prevents top/bottom slice tearing and 960x1080 / 2304x1296 GPU stride split-screen!
        const vfScale = useHd
          ? (useSub1HdSharp
              ? 'scale=1280:720:flags=lanczos,unsharp=3:3:0.55:3:3:0.0,setsar=1'
              : 'scale=1280:720:flags=bicubic,setsar=1')
          : 'scale=640:360:flags=fast_bilinear,setsar=1';
        let sub1Timer = null;
        if (useHd && !useSub1HdSharp && dvr.connection_mode === 'router') {
          sub1Timer = setTimeout(() => {
            if (!hub.initBuf && !closed && !handleObj.killed && activeFmp4Hubs.get(hubKey) === hub) {
              smartSub1UpscaleChannels.add(tileKey);
              closed = true;
              if (initWatchdog) {
                clearTimeout(initWatchdog);
                initWatchdog = null;
              }
              try { if (ffProc) ffProc.kill(); } catch (_) { }
              carry = Buffer.alloc(0);
              launchDirectFmp4Stream(true, true, true);
            }
          }, 3800);
        }
        try {
          ffProc = spawn(
            resolveFfmpegBin(),
            [
              '-hide_banner',
              '-loglevel', 'error',
              ...(useHd && !useSub1HdSharp ? ['-err_detect', 'explode'] : []),
              '-fflags', '+nobuffer+discardcorrupt+genpts',
              '-probesize', useHd ? '250000' : '96000',
              '-analyzeduration', useHd ? '600000' : '300000',
              '-rtsp_transport', 'tcp',
              '-timeout', '7000000',
              '-i', targetRtspUrl,
              '-an',
              '-r', useHd ? '18' : '15',
              '-threads', useHd ? '2' : '1',
              '-vf', vfScale,
              '-c:v', 'libx264',
              '-preset', 'ultrafast',
              '-tune', 'zerolatency',
              '-x264-params', 'sliced-threads=0:scenecut=0:qpmax=33',
              '-profile:v', 'main',
              '-level:v', '3.1',
              '-crf', '26',
              '-maxrate', useHd ? '680k' : '320k',
              '-bufsize', useHd ? '1300k' : '640k',
              '-pix_fmt', 'yuv420p',
              '-g', '20',
              '-bf', '0',
              '-flush_packets', '1',
              '-f', 'mp4',
              '-movflags', 'frag_keyframe+empty_moov+default_base_moof+omit_tfhd_offset',
              '-frag_duration', '180000',
              'pipe:1',
            ],
            { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] }
          );
          ffProc.stdout.on('data', (chunk) => {
            if (sub1Timer && hub.initBuf) {
              clearTimeout(sub1Timer);
              sub1Timer = null;
            }
            onFmp4Chunk(chunk, useSub1HdSharp ? 'HD Sharp' : 'Direct Turbo');
          });
          ffProc.once('exit', () => {
            if (sub1Timer) { clearTimeout(sub1Timer); sub1Timer = null; }
            finalizeClose();
          });
          ffProc.once('error', () => {
            if (sub1Timer) { clearTimeout(sub1Timer); sub1Timer = null; }
            finalizeClose();
          });
        } catch (_) {
          if (sub1Timer) { clearTimeout(sub1Timer); sub1Timer = null; }
          finalizeClose();
        }
        return;
      }

      // 0% CPU Native Zero-Transcode Remux (-c:v copy) — tuned probe for instant Analog/IP lock
      try {
        ffProc = spawn(
          resolveFfmpegBin(),
          [
            '-hide_banner',
            '-loglevel', 'error',
            '-fflags', useHd ? '+nobuffer+genpts+discardcorrupt' : '+genpts+discardcorrupt',
            '-probesize', useHd ? '160000' : '48000',
            '-analyzeduration', useHd ? '450000' : '220000',
            '-rtsp_transport', 'tcp',
            '-timeout', '7000000',
            '-i', targetRtspUrl,
            '-an',
            '-c:v', 'copy',
            '-flush_packets', '1',
            '-f', 'mp4',
            '-movflags', 'frag_keyframe+empty_moov+default_base_moof+omit_tfhd_offset',
            '-frag_duration', '160000',
            'pipe:1',
          ],
          { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] }
        );
        ffProc.stdout.on('data', (chunk) => onFmp4Chunk(chunk, '0-Copy'));
        ffProc.once('exit', finalizeClose);
        ffProc.once('error', finalizeClose);
      } catch (_) {
        finalizeClose();
      }
    };

    if (spawnDelayMs > 0) {
      setTimeout(launchDirectFmp4Stream, spawnDelayMs);
    } else {
      launchDirectFmp4Stream();
    }

    return hub;
  }

  const rtspPortStatusCache = new Map(); // `${host}:${port}` -> { open: boolean, at: number }
  const rtspPortInFlight = new Map(); // `${host}:${port}` -> Promise<boolean>

  function checkRtspTcpPortFast(host, port, timeoutMs = 1100) {
    const key = `${host}:${port}`;
    const nowMs = Date.now();
    const cached = rtspPortStatusCache.get(key);
    if (cached && nowMs - cached.at < (cached.open ? 120_000 : 12_000)) {
      return Promise.resolve(cached.open);
    }
    if (rtspPortInFlight.has(key)) {
      return rtspPortInFlight.get(key);
    }
    const p = new Promise((resolve) => {
      const sock = new net.Socket();
      let done = false;
      const finish = (open) => {
        if (done) return;
        done = true;
        rtspPortInFlight.delete(key);
        try { sock.destroy(); } catch (_) { }
        rtspPortStatusCache.set(key, { open, at: Date.now() });
        resolve(open);
      };
      sock.setTimeout(timeoutMs);
      sock.on('connect', () => finish(true));
      sock.on('error', () => finish(false));
      sock.on('timeout', () => finish(false));
      sock.connect(Number(port || 554), host);
    });
    rtspPortInFlight.set(key, p);
    return p;
  }

  async function subscribeClientToFmp4Stream({ dvrId, channel = 1, hd = false, mode = 'copy', actor = '', role = 'super', req, res }) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) {
      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ ok: false, error: 'جهاز الـ DVR غير موجود' }));
      return;
    }
    resolveActiveBridgeDevice(dvr);
    if (!canAdminAccessDvr(dvr, actor, role)) {
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ ok: false, error: 'لا تملك صلاحية الوصول إلى كاميرات هذا الفرع' }));
      return;
    }

    const isRouterMode = dvr.connection_mode === 'router' && dvr.router_host;
    const rtspHost = isRouterMode ? String(dvr.router_host).trim() : String(dvr.host || '').trim();
    const rtspPort = isRouterMode ? (Number(dvr.router_rtsp_port || 554) || 554) : (Number(dvr.rtsp_port || 554) || 554);
    const rtspOpen = await checkRtspTcpPortFast(rtspHost, rtspPort, 1100);
    if (!rtspOpen) {
      res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ ok: false, error: `منفذ RTSP (${rtspHost}:${rtspPort}) غير مفتوح في راوتر الفرع — يتم التحويل تلقائياً لبورت HTTP (${dvr.router_http_port || 8085})` }));
      return;
    }

    // If opening an enlarged HD stream (`hd === true`), immediately detach any active wall mux session for this browser tab
    // AND stop background Sub-Stream hubs on the SAME DVR so slow VDSL branch routers dedicate 100% of upload to the enlarged camera!
    const tabSid = extractTabSidFromReq(req);
    if (hd) {
      if (tabSid && activeTabMuxSessions.has(tabSid)) {
        const prevDetach = activeTabMuxSessions.get(tabSid);
        activeTabMuxSessions.delete(tabSid);
        try { prevDetach(); } catch (_) { }
      }
      for (const [k, oldHub] of activeFmp4Hubs.entries()) {
        // Only stop background Sub-Stream hubs that have NO other active viewers (preserves multi-user concurrent viewing!)
        if (
          oldHub.dvrId === dvr.id &&
          (!oldHub.hd || oldHub.ch !== Number(channel)) &&
          oldHub.clients.size === 0 &&
          oldHub.muxClients.size === 0
        ) {
          if (oldHub.idleTimer) {
            clearTimeout(oldHub.idleTimer);
            oldHub.idleTimer = null;
          }
          try { if (oldHub.proc) oldHub.proc.kill(); } catch (_) { }
          activeFmp4Hubs.delete(k);
        }
      }
    }

    let hub;
    try {
      hub = getOrCreateFmp4Hub(dvr, channel, hd, mode);
    } catch (e) {
      res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ ok: false, error: (e && e.message) || 'تعذر فتح بث الكاميرا' }));
      return;
    }

    if (hub.idleTimer) {
      clearTimeout(hub.idleTimer);
      hub.idleTimer = null;
    }

    res.__cctvKeyframeReady = false;
    hub.clients.add(res);

    if (hub.initBuf) {
      res.writeHead(200, {
        'Content-Type': 'video/mp4',
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        'Connection': 'keep-alive',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Expose-Headers': 'X-Video-Codec, X-Codec-Mime, X-Stream-Mode, X-First-Frame-Ms',
        'X-Video-Codec': hub.videoCodec || 'H.264',
        'X-Codec-Mime': hub.codecMime || 'video/mp4; codecs="avc1.42e01f"',
        'X-Stream-Mode': 'Cinema H264 Turbo',
        'X-First-Frame-Ms': String(hub.firstFrameMs || 80),
      });
      try {
        res.write(hub.initBuf);
        if (hub.isKeyframeAligned && hub.gopChunks && hub.gopChunks.length > 0) {
          res.__cctvKeyframeReady = true;
          res.write(Buffer.concat(hub.gopChunks));
        }
      } catch (_) { }
    }

    const cleanup = () => {
      hub.clients.delete(res);
      if (hub.clients.size === 0 && hub.muxClients.size === 0 && !hub.idleTimer) {
        const keepWarmMs = hub.hd ? 8000 : 60000;
        hub.idleTimer = setTimeout(() => {
          if (hub.clients.size === 0 && hub.muxClients.size === 0) {
            try { if (hub.proc) hub.proc.kill(); } catch (_) { }
            activeFmp4Hubs.delete(hub.hubKey);
            writeCctvLog('INFO', 'MSE_HUB_STOP', `إيقاف جلسة البث fMP4 تلقائياً لعدم وجود مشاهدين: فرع=${hub.dvrName} كاميرا=${hub.ch}`);
          }
        }, keepWarmMs);
      }
    };

    req.on('close', cleanup);
    res.on('close', cleanup);
    res.on('error', cleanup);
  }

  // Single-Socket Binary JPEG Push Multiplexer (`format === 'mjpeg-mux'` on `/api/cctv/mse-mux`):
  // Pushes raw JPEG frames directly over 1 TCP socket with 0% Base64 overhead, 0% JSON.parse overhead, and 0 polling requests!
  async function subscribeClientToBinaryJpegMux({ items = [], exclusive = false, actor = '', role = 'super', req, res }) {
    const validItems = Array.isArray(items) ? items.slice(0, 36) : [];
    if (!validItems.length) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ ok: false, error: 'قائمة الكاميرات فارغة' }));
      return;
    }

    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Private-Network': 'true',
    });

    if (res.socket && typeof res.socket.setNoDelay === 'function') {
      try { res.socket.setNoDelay(true); } catch (_) { }
    }

    let closed = false;
    const FLUSH_PAD = Buffer.alloc(8192);
    const writePacket = (slotIdx, pktType, payloadBuf, forceFlush = false) => {
      if (closed || res.writableEnded) return;
      const body = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || '');
      const hdr = Buffer.allocUnsafe(6);
      hdr[0] = slotIdx & 0xff;
      hdr[1] = pktType & 0xff; // 0 = FLUSH_NOOP, 3 = STATUS/ERROR JSON, 4 = RAW JPEG FRAME ([8B float64BE ts + 1B flags] + jpegBytes)
      hdr.writeUInt32BE(body.length, 2);
      try {
        res.write(hdr);
        if (body.length > 0) res.write(body);
        if (forceFlush && body.length < 8192) {
          const noopHdr = Buffer.allocUnsafe(6);
          noopHdr[0] = 0xff;
          noopHdr[1] = 0;
          noopHdr.writeUInt32BE(FLUSH_PAD.length, 2);
          res.write(noopHdr);
          res.write(FLUSH_PAD);
        }
      } catch (_) { }
    };

    const writeJpegFramePacket = (slotIdx, jpgBuf, frameAt, isHd, transport) => {
      if (closed || !jpgBuf || jpgBuf.length < 256) return;
      // Real-time Zero-Lag Backpressure Guard: if the client HTTP/proxy socket has >96KB queued in flight,
      // drop intermediate frames rather than queueing old frames in TCP memory (prevents slow-motion lag over Wi-Fi/Tailscale!).
      const queuedBytes = (res.writableLength || 0) + ((res.socket && res.socket.writableLength) || 0);
      if (queuedBytes > 96 * 1024) return;
      const metaAndJpg = Buffer.allocUnsafe(9 + jpgBuf.length);
      metaAndJpg.writeDoubleBE(Number(frameAt || Date.now()), 0);
      const isRtsp = String(transport || '').includes('rtsp') ? 2 : 0;
      metaAndJpg[8] = (isHd ? 1 : 0) | isRtsp;
      jpgBuf.copy(metaAndJpg, 9);
      writePacket(slotIdx, 4, metaAndJpg, jpgBuf.length < 8192);
    };

    const cleanups = [];
    let keepAliveTimer = null;

    const detachAll = () => {
      if (closed) return;
      closed = true;
      if (keepAliveTimer) {
        clearInterval(keepAliveTimer);
        keepAliveTimer = null;
      }
      for (const fn of cleanups) {
        try { fn(); } catch (_) { }
      }
      cleanups.length = 0;
    };

    req.on('close', detachAll);
    res.on('close', detachAll);
    res.on('error', detachAll);

    // Trigger initial pollWallFrames once to warm/prune RTSP streams cleanly (respecting the 30s Warm Sub-Stream Pool!)
    const pollItems = validItems.map((it) => ({
      dvr_id: String((it && it.dvr_id) || '').trim(),
      channel: Math.max(1, Math.min(64, Number((it && it.channel) || 1) || 1)),
      hd: Boolean(it && it.hd),
      since_at: 0,
    }));

    // Subscribe each slot to live JPEG emissions and immediately push any warm cached frame at 0ms!
    validItems.forEach((it, slotIdx) => {
      const dvrId = String((it && it.dvr_id) || '').trim();
      const ch = Math.max(1, Math.min(64, Number((it && it.channel) || 1) || 1));
      const wantHd = Boolean(it && it.hd);
      const dvr = getRawDvr(dvrId);
      if (!dvr || !canAdminAccessDvr(dvr, actor, role)) {
        writePacket(slotIdx, 3, JSON.stringify({ dead: false, error: 'لا تملك صلاحية الوصول لهذا الفرع' }), true);
        return;
      }
      const tileKey = `${dvr.id}:${ch}`;
      const deadInfo = deadChannelUntil.get(tileKey);
      if (deadInfo && deadInfo.until > Date.now() && !verifiedWorkingChannels.has(tileKey)) {
        writePacket(slotIdx, 3, JSON.stringify({ dead: true, error: deadInfo.error || `القناة ${ch} غير متصلة` }), true);
        return;
      }

      // 0ms Instant Warm Frame Push if cached in memory!
      const warmHit = frameCache.get(`${dvr.id}:${ch}:${wantHd ? 1 : 0}`) || frameCache.get(`${dvr.id}:${ch}:${wantHd ? 0 : 1}`);
      if (warmHit && warmHit.buf && (Date.now() - warmHit.at < 30_000)) {
        writeJpegFramePacket(slotIdx, warmHit.buf, warmHit.at, Boolean(warmHit.hd), warmHit.transport || dvr.connection_mode);
      }

      let lastSentAt = 0;
      const minGapMs = validItems.length > 16 ? 115 : (validItems.length > 9 ? 85 : 55);
      const onFrame = (buf, at, frameHd, transport) => {
        if (closed) return;
        // If we want HD and HD worker is already delivering frames, ignore lower-res Sub frames
        if (wantHd && !frameHd) {
          const hdSt = activeRtspStreams.get(`${dvr.id}:${ch}:1`);
          if (hdSt && hdSt.frameCount > 0) return;
        }
        const nowT = Date.now();
        if (nowT - lastSentAt < minGapMs) return;
        lastSentAt = nowT;
        writeJpegFramePacket(slotIdx, buf, at, frameHd, transport);
      };

      let set = jpegMuxListeners.get(tileKey);
      if (!set) {
        set = new Set();
        jpegMuxListeners.set(tileKey, set);
      }
      set.add(onFrame);
      cleanups.push(() => {
        const s = jpegMuxListeners.get(tileKey);
        if (s) {
          s.delete(onFrame);
          if (s.size === 0) jpegMuxListeners.delete(tileKey);
        }
      });
    });

    // Activate RTSP / HTTP / Bridge workers immediately
    pollWallFrames({ items: pollItems, exclusive: Boolean(exclusive), actor, role }).catch(() => { });

    // Renew worker leases every 2.2s while this single HTTP socket remains open
    keepAliveTimer = setInterval(() => {
      if (closed) return;
      pollWallFrames({ items: pollItems, exclusive: Boolean(exclusive), actor, role })
        .then((r) => {
          if (closed || !r || !r.frames) return;
          pollItems.forEach((it, slotIdx) => {
            const tk = `${it.dvr_id}:${it.channel}`;
            const f = r.frames[tk];
            if (f && (f.dead || f.offline)) {
              writePacket(slotIdx, 3, JSON.stringify({ dead: Boolean(f.dead), offline: Boolean(f.offline), error: f.error || 'غير متصل' }), true);
            }
          });
        })
        .catch(() => { });
      // Send flushable keepalive packet so proxies never time out an idle socket
      writePacket(0xff, 0, FLUSH_PAD, false);
    }, 2200);
  }

  // Single-Socket Multiplexed fMP4/MSE Stream for 4–36 Multi-Camera Grids (/api/cctv/mse-mux):
  // Combines all visible cameras onto 1 HTTP connection so the browser NEVER hits the 6-connection-per-origin limit!
  async function subscribeClientToMultiplexedFmp4Stream({ items = [], format = '', exclusive = false, actor = '', role = 'super', req, res }) {
    if (format === 'mjpeg-mux') {
      return subscribeClientToBinaryJpegMux({ items, exclusive, actor, role, req, res });
    }
    const validItems = Array.isArray(items) ? items.slice(0, 36) : [];
    if (!validItems.length) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ ok: false, error: 'قائمة الكاميرات فارغة' }));
      return;
    }

    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Private-Network': 'true',
    });

    if (res.socket && typeof res.socket.setNoDelay === 'function') {
      try { res.socket.setNoDelay(true); } catch (_) { }
    }

    let closed = false;
    const writeMuxPacket = (slotIdx, pktType, payloadBuf) => {
      if (closed || res.writableEnded) return;
      const body = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || '');
      // Backpressure guard: if TCP send queue exceeds 256KB on a slow VPN link, skip non-init media chunks until drained
      if (pktType === 2 && body.length > 0 && ((res.writableLength || 0) > 262144)) {
        return;
      }
      const hdr = Buffer.allocUnsafe(6);
      hdr[0] = slotIdx & 0xff;
      hdr[1] = pktType & 0xff; // 1 = META JSON, 2 = fMP4 INIT/CHUNK, 3 = ERROR JSON
      hdr.writeUInt32BE(body.length, 2);
      try {
        res.write(hdr);
        if (body.length > 0) res.write(body);
      } catch (_) { }
    };

    const tabSid = extractTabSidFromReq(req);
    if (tabSid && activeTabMuxSessions.has(tabSid)) {
      const prevDetach = activeTabMuxSessions.get(tabSid);
      activeTabMuxSessions.delete(tabSid);
      try { prevDetach(); } catch (_) { }
    }

    const subscriptions = []; // Array<{ hub, cb }>

    const detachAll = () => {
      if (closed) return;
      closed = true;
      if (tabSid && activeTabMuxSessions.get(tabSid) === detachAll) {
        activeTabMuxSessions.delete(tabSid);
      }
      for (const sub of subscriptions) {
        const { hub, cb } = sub;
        hub.muxClients.delete(cb);
        if (hub.clients.size === 0 && hub.muxClients.size === 0 && !hub.idleTimer) {
          const keepWarmMs = hub.hd ? 8000 : 60000;
          hub.idleTimer = setTimeout(() => {
            if (hub.clients.size === 0 && hub.muxClients.size === 0) {
              try { if (hub.proc) hub.proc.kill(); } catch (_) { }
              activeFmp4Hubs.delete(hub.hubKey);
              writeCctvLog('INFO', 'MSE_HUB_STOP', `إيقاف جلسة البث fMP4 تلقائياً لعدم وجود مشاهدين: فرع=${hub.dvrName} كاميرا=${hub.ch}`);
            }
          }, keepWarmMs);
        }
      }
      subscriptions.length = 0;
      try { if (!res.writableEnded) res.end(); } catch (_) { }
    };

    if (tabSid) {
      activeTabMuxSessions.set(tabSid, detachAll);
    }

    req.on('close', detachAll);
    res.on('close', detachAll);
    res.on('error', detachAll);

    // Keep up to 16 recent Sub-Stream (0-Copy) hubs warm for 60s so swiping pages / enlarging / returning is 80ms instant!
    const requestedPrefixSet = new Set(
      validItems.map((it) => `${String((it && it.dvr_id) || '').trim()}:${Math.max(1, Math.min(64, Number((it && it.channel) || 1) || 1))}:${Boolean(it && it.hd) ? 1 : 0}`)
    );
    for (const [k, oldHub] of activeFmp4Hubs.entries()) {
      const pfx = `${oldHub.dvrId}:${oldHub.ch}:${oldHub.hd ? 1 : 0}`;
      if (
        !requestedPrefixSet.has(pfx) &&
        oldHub.clients.size === 0 &&
        oldHub.muxClients.size === 0 &&
        (oldHub.hd || activeFmp4Hubs.size > 16)
      ) {
        if (oldHub.idleTimer) {
          clearTimeout(oldHub.idleTimer);
          oldHub.idleTimer = null;
        }
        try { if (oldHub.proc) oldHub.proc.kill(); } catch (_) { }
        activeFmp4Hubs.delete(k);
      }
    }

    // Attach each requested camera slot asynchronously in parallel
    await Promise.all(
      validItems.map(async (it, slotIdx) => {
        if (closed) return;
        const dvrId = String((it && it.dvr_id) || '').trim();
        const channel = Math.max(1, Math.min(64, Number((it && it.channel) || 1) || 1));
        const hd = Boolean(it && it.hd);
        const mode = (it && it.mode) === 'h264' ? 'h264' : 'copy';

        const dvr = getRawDvr(dvrId);
        if (!dvr) {
          writeMuxPacket(slotIdx, 3, JSON.stringify({ error: 'جهاز الـ DVR غير موجود' }));
          return;
        }
        resolveActiveBridgeDevice(dvr);
        if (!canAdminAccessDvr(dvr, actor, role)) {
          writeMuxPacket(slotIdx, 3, JSON.stringify({ error: 'لا تملك صلاحية الوصول لهذا الفرع' }));
          return;
        }

        const isRouterMode = dvr.connection_mode === 'router' && dvr.router_host;
        const rtspHost = isRouterMode ? String(dvr.router_host).trim() : String(dvr.host || '').trim();
        const rtspPort = isRouterMode ? (Number(dvr.router_rtsp_port || 554) || 554) : (Number(dvr.rtsp_port || 554) || 554);
        const rtspOpen = await checkRtspTcpPortFast(rtspHost, rtspPort, 1100);
        if (closed) return;
        if (!rtspOpen) {
          writeMuxPacket(
            slotIdx,
            3,
            JSON.stringify({
              error: `منفذ RTSP (${rtspHost}:${rtspPort}) غير مفتوح في راوتر الفرع`,
            })
          );
          return;
        }

        let hub;
        try {
          hub = getOrCreateFmp4Hub(dvr, channel, hd, mode);
        } catch (e) {
          writeMuxPacket(slotIdx, 3, JSON.stringify({ error: (e && e.message) || 'تعذر فتح بث الكاميرا' }));
          return;
        }

        if (hub.idleTimer) {
          clearTimeout(hub.idleTimer);
          hub.idleTimer = null;
        }

        let sentMeta = false;
        let sentKeyframe = false;
        const sendMetaOnce = () => {
          if (sentMeta || closed) return;
          sentMeta = true;
          writeMuxPacket(
            slotIdx,
            1,
            JSON.stringify({
              codec: hub.videoCodec || 'H.264',
              mime: hub.codecMime || 'video/mp4; codecs="avc1.640020"',
              mode: hub.mode,
              ttffMs: hub.firstFrameMs || 160,
            })
          );
        };

        const muxCb = (evt) => {
          if (closed) return;
          if (evt.type === 'init') {
            sendMetaOnce();
            sentKeyframe = true;
            writeMuxPacket(slotIdx, 2, evt.data);
          } else if (evt.type === 'chunk') {
            if (!sentMeta) sendMetaOnce();
            if (!sentKeyframe) {
              if (!evt.isKeyframe) return;
              sentKeyframe = true;
            }
            writeMuxPacket(slotIdx, 2, evt.data);
          } else if (evt.type === 'bridge_fallback') {
            writeMuxPacket(slotIdx, 3, JSON.stringify({
              error: 'تحويل البث المباشر لكاميرا IP عبر جسر الفرع',
              code: 'bridge_fallback',
              dvr_id: dvr.id,
              channel,
            }));
          } else if (evt.type === 'no_signal') {
            writeMuxPacket(slotIdx, 3, JSON.stringify({
              error: 'لا توجد صورة في هذه الكاميرا حالياً',
              code: 'no_signal',
              dvr_id: dvr.id,
              channel,
            }));
          } else if (evt.type === 'close') {
            writeMuxPacket(slotIdx, 3, JSON.stringify({
              error: 'انقطع اتصال RTSP بكاميرا الفرع',
              code: 'stream_closed',
              dvr_id: dvr.id,
              channel,
            }));
          }
        };

        hub.muxClients.add(muxCb);
        subscriptions.push({ hub, cb: muxCb });

        if (hub.initBuf) {
          sendMetaOnce();
          writeMuxPacket(slotIdx, 2, hub.initBuf);
          if (hub.isKeyframeAligned && hub.gopChunks && hub.gopChunks.length > 0) {
            sentKeyframe = true;
            writeMuxPacket(slotIdx, 2, Buffer.concat(hub.gopChunks));
          }
        }
      })
    );
  }

  async function negotiateWebRtcWhep({ dvrId, channel = 1, hd = false, offerSdp = '', hostHint = '', actor = '', role = 'super' }) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    resolveActiveBridgeDevice(dvr);
    if (!canAdminAccessDvr(dvr, actor, role)) {
      throw new Error('لا تملك صلاحية الوصول إلى كاميرات هذا الفرع');
    }
    const tileKey = `${dvr.id}:${Math.max(1, Number(channel || 1))}`;
    const deadInfo = deadChannelUntil.get(tileKey);
    if (deadInfo && deadInfo.until > Date.now() && !verifiedWorkingChannels.has(tileKey)) {
      throw new Error(deadInfo.error || 'لا توجد صورة في هذه الكاميرا حالياً');
    }
    const isRouterMode = dvr.connection_mode === 'router' && dvr.router_host;
    const rtspHost = isRouterMode ? String(dvr.router_host).trim() : String(dvr.host || '').trim();
    const rtspPort = isRouterMode ? (Number(dvr.router_rtsp_port || 554) || 554) : (Number(dvr.rtsp_port || 554) || 554);
    const rtspOpen = await checkRtspTcpPortFast(rtspHost, rtspPort, 1100);
    if (!rtspOpen) {
      throw new Error(`منفذ RTSP (${rtspHost}:${rtspPort}) غير مفتوح في راوتر الفرع`);
    }
    if (!offerSdp || !String(offerSdp).includes('v=0')) {
      throw new Error('SDP Offer غير صالح');
    }
    ensureWebRtcUdpBridge();
    syncAndEnsureMediaMtxGateway(false);
    const pName = buildMediaMtxPathName(dvr.id, channel, hd);
    const whepPath = `/${pName}/whep`;
    const cleanHint = String(hostHint || '').trim().replace(/[^A-Za-z0-9.:-]/g, '');

    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: 8889,
          path: whepPath,
          method: 'POST',
          headers: {
            'Content-Type': 'application/sdp',
            'Content-Length': Buffer.byteLength(offerSdp, 'utf8'),
          },
          timeout: 8000,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            let answerSdp = Buffer.concat(chunks).toString('utf8');
            if (res.statusCode === 201 || res.statusCode === 200) {
              // Rewrite MediaMTX local UDP port 8189 -> node.exe firewall-allowed UDP bridge port 8794
              answerSdp = answerSdp.replace(/(\ba=candidate:\S+\s+\d+\s+udp\s+\d+\s+\S+\s+)8189(\b)/gi, `$1${WEBRTC_BRIDGE_UDP_PORT}$2`);
              if (cleanHint && cleanHint !== '127.0.0.1' && cleanHint !== 'localhost' && !answerSdp.includes(` ${cleanHint} `)) {
                answerSdp = answerSdp.replace(
                  /(a=candidate:(\S+)\s+1\s+udp\s+(\d+)\s+)127\.0\.0\.1(\s+8794\s+typ\s+host[^\r\n]*)/i,
                  `$1127.0.0.1$4\r\na=candidate:$2h 1 udp $3 ${cleanHint}$4`
                );
              }
              verifiedWorkingChannels.add(tileKey);
              channelFailCounts.delete(tileKey);
              writeCctvLog(
                'INFO',
                'WEBRTC_WHEP_OK',
                `نجاح اتصال WebRTC UDP مباشر: فرع=${dvr.name} كاميرا=${channel} (${hd ? 'Main HD' : 'Sub SD'})`,
                `whep_ok_${pName}`,
                8000
              );
              resolve({ ok: true, answer_sdp: answerSdp, path_name: pName });
            } else {
              reject(new Error(answerSdp.trim() || `MediaMTX WHEP HTTP ${res.statusCode}`));
            }
          });
        }
      );
      req.on('error', (e) => reject(e));
      req.on('timeout', () => {
        req.destroy(new Error('انتهت مهلة التفاوض على WebRTC WHEP'));
      });
      req.end(offerSdp, 'utf8');
    });
  }

  function proxyMediaMtxHls({ dvrId, channel = 1, hd = false, subFile = 'index.m3u8', actor = '', role = 'super', token = '', res }) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) {
      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: 'DVR not found' }));
      return;
    }
    if (!canAdminAccessDvr(dvr, actor, role)) {
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: 'Forbidden branch' }));
      return;
    }
    syncAndEnsureMediaMtxGateway(false);
    const pName = buildMediaMtxPathName(dvr.id, channel, hd);
    const cleanFile = String(subFile || 'index.m3u8').replace(/\.\./g, '').replace(/^\/+/, '') || 'index.m3u8';
    const upstreamPath = `/${pName}/${cleanFile}`;

    const hReq = http.request(
      {
        hostname: '127.0.0.1',
        port: 8888,
        path: upstreamPath,
        method: 'GET',
        timeout: 10000,
      },
      (hRes) => {
        const ctype = hRes.headers['content-type'] || (cleanFile.endsWith('.m3u8') ? 'application/vnd.apple.mpegurl' : 'video/mp4');
        const chunks = [];
        hRes.on('data', (c) => chunks.push(c));
        hRes.on('end', () => {
          let buf = Buffer.concat(chunks);
          if (cleanFile.endsWith('.m3u8') && token && hRes.statusCode === 200) {
            // Append ?token=... to child playlists/segments inside m3u8 so native HLS players authenticate automatically
            const txt = buf.toString('utf8').replace(
              /^((?!#)\S+\.(?:m3u8|mp4|ts)(\?\S*)?)$/gm,
              (m) => (m.includes('?') ? `${m}&token=${encodeURIComponent(token)}` : `${m}?token=${encodeURIComponent(token)}`)
            );
            buf = Buffer.from(txt, 'utf8');
          }
          res.writeHead(hRes.statusCode || 200, {
            'Content-Type': ctype,
            'Content-Length': buf.length,
            'Cache-Control': 'no-store, no-cache, must-revalidate',
            'Access-Control-Allow-Origin': '*',
          });
          res.end(buf);
        });
      }
    );
    hReq.on('error', (e) => {
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: e.message }));
      }
    });
    hReq.end();
  }

  function getActiveStreamingTelemetry() {
    const mseStreams = [];
    for (const h of activeFmp4Hubs.values()) {
      mseStreams.push({
        dvr_id: h.dvrId,
        dvr_name: h.dvrName,
        channel: h.ch,
        hd: h.hd,
        mode: h.mode,
        codec: h.videoCodec || 'probing',
        codec_mime: h.codecMime || '',
        viewers: h.clients.size,
        first_frame_ms: h.firstFrameMs,
        bytes_total: h.bytesTotal,
        uptime_sec: Math.round((Date.now() - h.startedAt) / 1000),
      });
    }
    return {
      ok: true,
      mediamtx_running: Boolean(mediaMtxProc && !mediaMtxProc.killed && mediaMtxProc.exitCode === null),
      active_mse_hubs: mseStreams.length,
      active_rtsp_mjpeg: activeRtspStreams.size,
      mse_streams: mseStreams,
    };
  }

  async function probeChannelsSignal({ skipped = [], manual = false } = {}) {
    const videoLossList = [];
    // Never run background signal probes while live fMP4 video hubs are actively streaming!
    if (!manual && activeFmp4Hubs.size > 0) {
      return {
        ok: true,
        video_loss: [],
        restored: [],
        dvrs: listDvrs().dvrs,
      };
    }

    // Check all currently skipped channels to see if any camera signal came back online!
    const candMap = new Map();
    if (Array.isArray(skipped)) {
      for (const s of skipped) {
        const dvrId = String((s && s.dvr_id) || '').trim();
        const ch = Number((s && s.channel) || 0);
        const k = `${dvrId}:${ch}`;
        const deadInfo = deadChannelUntil.get(k);
        if (deadInfo && deadInfo.permanentEmpty) continue;
        if (dvrId && ch >= 1) candMap.set(k, { dvr_id: dvrId, channel: ch });
      }
    }
    for (const [k, info] of deadChannelUntil.entries()) {
      if (info && info.permanentEmpty) continue;
      const idx = k.lastIndexOf(':');
      if (idx > 0 && !candMap.has(k)) {
        candMap.set(k, { dvr_id: k.slice(0, idx), channel: Number(k.slice(idx + 1)) });
      }
    }

    const restored = [];
    const candidates = Array.from(candMap.values()).slice(0, 16);
    await Promise.all(
      candidates.map(async (item) => {
        const key = `${item.dvr_id}:${item.channel}`;
        const dvr = getRawDvr(item.dvr_id);
        if (!dvr || !dvr.enabled) return;
        try {
          const frame = await getFrame({
            dvrId: item.dvr_id,
            channel: item.channel,
            hd: false,
            waitMs: 3800,
          });
          if (frame && frame.buf && frame.buf.length > 400) {
            deadChannelUntil.delete(key);
            channelFailCounts.delete(key);
            restored.push({
              dvr_id: item.dvr_id,
              channel: item.channel,
              mime: frame.mime || 'image/jpeg',
              image: frame.buf.toString('base64'),
            });
          }
        } catch (_) {
          deadChannelUntil.set(key, {
            until: Date.now() + 45_000,
            error: 'لا توجد صورة في هذه الكاميرا حالياً',
          });
          videoLossList.push({ dvr_id: item.dvr_id, channel: item.channel });
        }
      })
    );

    return {
      ok: true,
      video_loss: videoLossList,
      restored,
      dvrs: listDvrs().dvrs,
    };
  }

  function stopAllBackgroundWallStreams() {
    let killed = 0;
    for (const [k, st] of activeRtspStreams.entries()) {
      try { if (st.proc) st.proc.kill(); } catch (_) { }
      activeRtspStreams.delete(k);
      killed++;
    }
    for (const [k, hub] of activeFmp4Hubs.entries()) {
      if (hub.clients.size === 0 && hub.muxClients.size === 0) {
        if (hub.idleTimer) { clearTimeout(hub.idleTimer); hub.idleTimer = null; }
        try { if (hub.proc) hub.proc.kill(); } catch (_) { }
        activeFmp4Hubs.delete(k);
        killed++;
      }
    }
    return { ok: true, stopped: killed };
  }

  function saveBulkChannelMeta({ dvrId, channelNames = {}, hiddenChannels = null }) {
    const dvr = getRawDvr(dvrId);
    if (!dvr) throw new Error('جهاز الـ DVR غير موجود');
    let names = {};
    try { names = JSON.parse(dvr.channel_names || '{}') || {}; } catch (_) { }
    if (channelNames && typeof channelNames === 'object') {
      for (const [k, v] of Object.entries(channelNames)) {
        const ch = Math.max(1, Math.min(64, Number(k) || 1));
        const clean = String(v || '').trim().slice(0, 60);
        if (clean) names[String(ch)] = clean;
        else delete names[String(ch)];
      }
    }
    let hiddenArr = [];
    try { hiddenArr = JSON.parse(dvr.hidden_channels || '[]') || []; } catch (_) { }
    if (Array.isArray(hiddenChannels)) {
      hiddenArr = hiddenChannels.map((x) => Number(x)).filter((x) => x >= 1 && x <= 64);
    }
    db.prepare('UPDATE cctv_dvrs SET channel_names=?, hidden_channels=?, updated_at=? WHERE id=?').run(
      JSON.stringify(names),
      JSON.stringify(hiddenArr),
      Date.now(),
      dvr.id
    );
    invalidateDvrMemCache();
    return {
      ok: true,
      dvrs: listDvrs().dvrs,
    };
  }

  async function handleAction({ action, payload = {}, actor = '', role = 'super' }) {
    switch (String(action || '')) {
      case 'save_bulk_channel_meta':
        return saveBulkChannelMeta({
          dvrId: payload.dvr_id,
          channelNames: payload.channel_names || {},
          hiddenChannels: payload.hidden_channels,
        });
      case 'stop_wall_streams':
        return stopAllBackgroundWallStreams();
      case 'probe_channels_signal':
        return probeChannelsSignal({ skipped: payload.skipped || [] });
      case 'poll_wall_frames':
        return pollWallFrames({
          items: payload.items || [],
          exclusive: Boolean(payload.exclusive),
          actor,
          role,
        });
      case 'detect_router_ip':
        return detectRouterIpAndProbePort(payload);
      case 'raw_cgi': {
        const dvr = getRawDvr(payload.dvr_id);
        const overrideHost = payload.override_host ? String(payload.override_host).trim() : '';
        const targetDvr = {
          ...dvr,
          connection_mode: (overrideHost && !isPublicIpv4(overrideHost)) ? 'bridge' : dvr.connection_mode,
          host: overrideHost || dvr.host,
          http_port: Number(payload.override_port || dvr.http_port || 80),
          username: payload.override_user ? String(payload.override_user) : dvr.username,
          password: payload.override_pass ? String(payload.override_pass) : dvr.password,
        };
        const r = await executeDvrCgi(targetDvr, String(payload.path || '/cgi-bin/magicBox.cgi?action=getSystemInfo'), {
          timeoutMs: Number(payload.timeout_ms || 8000),
        });
        return {
          ok: true,
          status: r.statusCode,
          content_type: r.contentType,
          text: String(r.contentType || '').includes('image') ? '' : (r.body ? r.body.toString('utf8') : ''),
          b64: String(r.contentType || '').includes('image') && r.body ? r.body.toString('base64').slice(0, 80) : '',
          len: r.body ? r.body.length : 0,
        };
      }
      case 'pull_names':
        return pullChannelNames(payload.dvr_id);
      case 'detect_audio':
        return detectAudioChannels(payload.dvr_id);
      case 'poll_audio':
        return pollAudio({
          dvrId: payload.dvr_id,
          channel: payload.channel,
          sinceSeq: payload.since_seq,
        });
      case 'stop_audio':
        return stopAudio({ dvrId: payload.dvr_id });
      case 'save_channel_meta':
        return saveChannelMeta({
          dvrId: payload.dvr_id,
          channel: payload.channel,
          title: payload.title,
          hidden: payload.hidden,
        });
      case 'save_favorites':
        return { ok: true, settings: setSettings({ favorites: payload.favorites || [] }) };
      case 'save_settings':
        if (String(role).toLowerCase() !== 'super' && payload.super_only !== undefined) {
          delete payload.super_only;
        }
        return { ok: true, settings: setSettings(payload) };
      case 'check_health':
        return checkDvrHealth(payload.dvr_id);
      case 'check_all_health':
        return checkAllDvrsHealth();
      case 'search_recordings':
        return searchRecordings({
          dvrId: payload.dvr_id,
          channel: payload.channel,
          startTime: payload.start_time,
          endTime: payload.end_time,
        });
      case 'ptz':
        return ptzMove({
          dvrId: payload.dvr_id,
          channel: payload.channel,
          code: payload.code,
          speed: payload.speed,
        });
      case 'webrtc_whep':
        return negotiateWebRtcWhep({
          dvrId: payload.dvr_id,
          channel: payload.channel,
          hd: Boolean(payload.hd),
          offerSdp: payload.offer_sdp || '',
          hostHint: payload.host_hint || '',
          actor,
          role,
        });
      case 'streaming_telemetry':
        return getActiveStreamingTelemetry();
      case 'get_cctv_logs':
        return {
          ok: true,
          log_path: CCTV_LOG_PATHS[0],
          lines: readRecentCctvLogs(payload.limit || 180),
        };
      case 'clear_cctv_logs':
        cctvLogMemoryRing.length = 0;
        for (const lp of CCTV_LOG_PATHS) {
          try { fs.writeFileSync(lp, '', 'utf8'); } catch (_) { }
        }
        writeCctvLog('INFO', 'LOG_CLEARED', `تم مسح سجل الكاميرات بواسطة ${actor || 'admin'}`);
        return {
          ok: true,
          log_path: CCTV_LOG_PATHS[0],
          lines: readRecentCctvLogs(50),
        };
      default:
        throw new Error('إجراء كاميرات غير معروف');
    }
  }

  return {
    getSettings,
    setSettings,
    listDvrs,
    getRawDvr,
    saveDvr,
    deleteDvr,
    testDvrConnection,
    getActiveTaskForDevice,
    ingestBridgeFrame,
    ingestBridgeAudioChunk,
    getFrame,
    scanLocalLanForDahua,
    scanBranchForDahua,
    popPendingScanForDevice,
    ingestBranchScanResult,
    popPendingCgiForDevice,
    ingestBranchCgiResult,
    detectAudioChannels,
    checkDvrHealth,
    checkAllDvrsHealth,
    downloadRecordingClip,
    handleAction,
    subscribeClientToFmp4Stream,
    subscribeClientToMultiplexedFmp4Stream,
    negotiateWebRtcWhep,
    proxyMediaMtxHls,
    syncAndEnsureMediaMtxGateway,
    getActiveStreamingTelemetry,
  };
}

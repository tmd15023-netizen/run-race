// 강사 화면 비밀번호 확인·변경 (Vercel 서버 기능)
// - 비밀번호 원문은 저장하지 않고 변환값(SHA-256 해시)만 비공개 Blob 저장소의 pw.json 에 둠
// - 저장된 값이 없으면 처음 비밀번호 1234 로 동작
const crypto = require('crypto');
const { put, get } = require('@vercel/blob');

const SALT = 'ibrun26:';
const DEFAULT_HASH = '79cae5aeee4e9ec9dc8b8e9a95bd7c78a555815b0706e2201d10ec539d85079a'; // 1234
const FILE = 'pw.json';

const hash = s => crypto.createHash('sha256').update(SALT + String(s)).digest('hex');
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const wait = ms => new Promise(r => setTimeout(r, ms));

async function readHash() {
  const r = await get(FILE, { access: 'private', useCache: false });
  if (!r || !r.stream) return DEFAULT_HASH;
  try {
    const j = JSON.parse(await new Response(r.stream).text());
    return typeof j.hash === 'string' && j.hash.length === 64 ? j.hash : DEFAULT_HASH;
  } catch (e) { return DEFAULT_HASH; }
}
async function writeHash(h) {
  await put(FILE, JSON.stringify({ hash: h, at: new Date().toISOString() }), {
    access: 'private', addRandomSuffix: false, allowOverwrite: true, contentType: 'application/json'
  });
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') { res.status(405).json({ ok: false, err: 'method' }); return; }
  let b = req.body;
  if (typeof b === 'string') { try { b = JSON.parse(b); } catch (e) { b = {}; } }
  b = b || {};
  try {
    const cur = await readHash();
    if (b.action === 'check') {
      const ok = same(hash(b.pw || ''), cur);
      if (!ok) await wait(500);                       // 마구 넣어 보기 늦추기
      res.status(200).json({ ok });
      return;
    }
    if (b.action === 'change') {
      if (!same(hash(b.old || ''), cur)) { await wait(500); res.status(200).json({ ok: false, err: 'old' }); return; }
      const n = String(b.new || '');
      if (n.length < 4 || n.length > 64) { res.status(200).json({ ok: false, err: 'short' }); return; }
      await writeHash(hash(n));
      res.status(200).json({ ok: true });
      return;
    }
    res.status(400).json({ ok: false, err: 'action' });
  } catch (e) {
    res.status(500).json({ ok: false, err: 'server' });
  }
};

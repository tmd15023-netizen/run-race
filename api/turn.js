// 중계(TURN) 서버 접속 정보 발급 (Cloudflare Realtime TURN)
// - 학교 와이파이처럼 기기끼리 바로 연결이 막힌 곳에서도 연결되게 함
// - Vercel 환경 변수 TURN_KEY_ID, TURN_KEY_API_TOKEN 이 있어야 동작. 없으면 {iceServers: []} (기존 방식대로 직접 연결만)
// - 발급되는 접속 정보는 12시간 뒤 만료됨. 열쇠(TURN_KEY_API_TOKEN)는 서버에만 있고 브라우저로 보내지 않음

const TTL = 12 * 60 * 60;
const ALLOW = /(^|\.)vercel\.app$|^localhost$|^127\.0\.0\.1$/;

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const id = (process.env.TURN_KEY_ID || '').trim(), token = (process.env.TURN_KEY_API_TOKEN || '').trim();
  // 설정 점검용 힌트(값 자체는 내보내지 않음: 길이와 형식만)
  const hint = { idLen: id.length, idHex: /^[0-9a-f]+$/i.test(id), tokLen: token.length, tokHex: /^[0-9a-f]+$/i.test(token) };
  if (!id || !token) return res.status(200).json({ iceServers: [], configured: false });

  // 이 게임 주소에서 온 요청만 (다른 사이트가 중계 사용량을 빼 쓰지 못하게)
  let host = '';
  try { host = new URL(req.headers.origin || req.headers.referer || '').hostname; } catch (e) {}
  if (!ALLOW.test(host)) return res.status(403).json({ iceServers: [], err: 'origin' });

  try {
    const call = path => fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(id)}/credentials/${path}`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ttl: TTL })
    });
    let r = await call('generate-ice-servers');
    if (r.status === 404) { const r2 = await call('generate'); if (r2.ok) r = r2; else hint.old = r2.status; }
    if (!r.ok) {
      let msg = ''; try { msg = (await r.text()).slice(0, 160); } catch (e) {}
      hint.idTag = require('crypto').createHash('sha256').update(id).digest('hex').slice(0, 6); // 값이 바뀌었는지만 알아보는 표시
      return res.status(502).json({ iceServers: [], err: 'cf' + r.status, hint, msg });
    }
    const j = await r.json();
    const list = Array.isArray(j.iceServers) ? j.iceServers : (j.iceServers ? [j.iceServers] : []);
    return res.status(200).json({ iceServers: list, configured: true });
  } catch (e) {
    return res.status(502).json({ iceServers: [], err: 'fetch' });
  }
};

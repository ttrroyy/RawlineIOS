function rawlineExtract() {
var L = location, host = L.hostname.toLowerCase();
var FIRST = 'Первый мессенджер Пашки', SECOND = 'Мессенджер, который ловит даже на парковке';
function authorize() {
var stuck = /^(oauth|id|login)\./.test(host), zone = stuck && on('vk.ru') ? 'com' : 'ru', page = 'https://oauth.vk.' + zone;
return page + '/authorize?client_id=6287487&display=page&redirect_uri=' + encodeURIComponent(page + '/blank.html') + '&response_type=token&scope=messages&v=5.199';
}
function or(a, b) { return a ? a : b; }
var KEY = '_' + '_oneme_';
function on(domain) { return L.protocol === 'https:' && or(host === domain, host.slice(-domain.length - 1) === '.' + domain); }
function parse(v) { try { return JSON.parse(v); } catch (e) { return v; } }
function token(v, min) { return typeof v === 'string' && v.length >= min && v.length <= 4096 && !/\s/.test(v); }
var hash = new URLSearchParams(L.hash.slice(1));
var first = or(on('vk.com'), on('vk.ru'));
if (first && hash.has('access_token')) {
var vkToken = or(hash.get('access_token'), ''), life = parseInt(or(hash.get('expires_in'), '0'), 10);
if (!token(vkToken, 16)) return { ok: false, error: '«' + FIRST + '»: в адресе нет действительного токена. Получите его заново.' };
var entry = { token: vkToken, user: or(hash.get('user_id'), '') };
if (life > 0) entry.expires = Math.floor(Date.now() / 1000) + life;
try { history.replaceState(null, '', L.pathname); } catch (e) {}
return { ok: true, what: FIRST, profile: { rawline_accounts: 1, vk: [entry] } };
}
if (first) return { ok: false, authorize: authorize(), error: '«' + FIRST + '»: откройте страницу выдачи доступа, нажмите «Разрешить» и запустите ещё раз на открывшейся странице. Если там ошибка, тоже запустите ещё раз.' };
if (on('max.ru')) {
var auth = or(parse(localStorage.getItem(KEY + 'auth')), {});
var token2 = auth && typeof auth === 'object' && typeof auth.token === 'string' ? auth.token : '';
var fields = function (v) { return v && typeof v === 'object' ? [v.deviceId, v.device_id, v.deviceID, v.device && v.device.id] : []; };
var cands = fields(auth);
[KEY + 'device_id', KEY + 'deviceId', 'oneme_device_id', 'deviceId', 'device_id', 'deviceID'].forEach(function (k) {
var v = parse(localStorage.getItem(k)); cands.push(v); cands = cands.concat(fields(v));
});
Object.keys(localStorage).forEach(function (k) { if (k.indexOf(KEY) === 0) cands = cands.concat(fields(parse(localStorage.getItem(k)))); });
var device = or(cands.filter(function (v) { return typeof v === 'string' && /^[^\s|]{4,128}$/.test(v); })[0], '');
var seg = L.pathname.replace(/^\/+|\/+$/g, '').split('/');
var cand = ['chat', 'chats', 'c'].indexOf(seg[0]) >= 0 ? seg[1] : seg[0], group = '';
if (/^-?[0-9]{1,64}$/.test(or(cand, ''))) group = cand;
else new URLSearchParams(L.search).forEach(function (v, k) {
if (!group && ['chat_id', 'chatId', 'chat', 'chat_id_str'].indexOf(k) >= 0 && /^-?[0-9]{1,64}$/.test(v)) group = v;
});
if (!token(token2, 32)) return { ok: false, error: '«' + SECOND + '»: войдите в веб-версию и запустите ещё раз.' };
if (!group) return { ok: false, error: '«' + SECOND + '»: откройте группу, в которой будут звонки (её номер в адресе), и запустите ещё раз.' };
if (!device) return { ok: false, error: '«' + SECOND + '»: не найден идентификатор устройства сессии. Обновите страницу и запустите ещё раз.' };
var lang = or(navigator.language, 'ru').slice(0, 2), zone = '';
try { zone = or(Intl.DateTimeFormat().resolvedOptions().timeZone, ''); } catch (e) {}
return { ok: true, what: SECOND, profile: { rawline_accounts: 1, max: [{ token: token2, group: group, device_id: device, user_agent: {
deviceType: 'WEB', pushDeviceType: 'WEBPUSH', appVersion: '26.10.3', deviceName: 'Browser',
headerUserAgent: navigator.userAgent, locale: lang, deviceLocale: lang,
screen: screen.width + 'x' + screen.height + ' ' + or(window.devicePixelRatio, 1) + 'x', timezone: or(zone, 'Europe/Moscow') } }] } };
}
return { ok: false, error: 'Откройте страницу сервиса, в котором вы вошли (после выдачи доступа или в группе для звонков), и запустите ещё раз.' };
}
(function () {
var r;
try { r = rawlineExtract(); } catch (e) { r = { ok: false, error: 'Не удалось прочитать страницу: ' + (e && e.message || e) }; }
if (!r.ok) {
if (r.authorize) { if (confirm(r.error + '\n\nОткрыть страницу выдачи доступа?')) location.href = r.authorize; }
else alert(r.error);
return;
}
var json = JSON.stringify(r.profile, null, 2), compact = JSON.stringify(r.profile);
var box = document.createElement('div');
var root = box.attachShadow ? box.attachShadow({ mode: 'closed' }) : box;
box.style.cssText = 'position:fixed;inset:0;z-index:2147483647';
function el(tag, text, cls) { var e = document.createElement(tag); if (text) e.textContent = text; if (cls) e.className = cls; return e; }
var style = el('style', '.b{position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;font:15px -apple-system,system-ui,sans-serif;overflow:auto}' +
'.c{background:#151518;color:#f2f2f5;border-radius:18px;padding:18px;width:min(92vw,440px);box-shadow:0 10px 40px rgba(0,0,0,.5);margin:auto}' +
'h1{font-size:18px;margin:0 0 6px}p{margin:6px 0;color:#a8a8b3;font-size:13px}' +
'button{display:block;width:100%;margin-top:10px;padding:13px;border:0;border-radius:12px;font-size:15px;font-weight:600;background:#2a2a31;color:#fff}' +
'button.m{background:#8f7cf6}.q{background:#fff;border-radius:12px;padding:8px;margin-top:10px}.q svg{display:block;width:100%;height:auto}');
var back = el('div', '', 'b'), card = el('div', '', 'c'), status = el('p', '«' + r.what + '»: аккаунт найден.');
card.appendChild(el('h1', 'Профиль аккаунтов Rawline'));
card.appendChild(status);
card.appendChild(el('p', 'В нём токен: передавайте только себе, как пароль. Импорт: Rawline → Настройки → Лаборатория аккаунтов.'));
var bCopy = el('button', 'Скопировать', 'm'), bShare = el('button', 'Поделиться / сохранить файл'), bQR = el('button', 'Показать QR-код'), bClose = el('button', 'Закрыть');
[bCopy, bShare, bQR, bClose].forEach(function (b) { if (b !== bQR || typeof rawlineQR !== 'undefined') card.appendChild(b); });
back.appendChild(card); root.appendChild(style); root.appendChild(back);
function done(t) { status.textContent = t; }
function fallback() {
var t = document.createElement('textarea'); t.value = json; document.body.appendChild(t); t.select();
var ok = false;
try { ok = document.execCommand('copy'); } catch (e) {}
t.remove();
done(ok ? 'Скопировано. В Rawline: Лаборатория аккаунтов → Вставить профиль.' : 'Не удалось скопировать: используйте «Поделиться» или QR-код.');
}
bCopy.onclick = function () {
if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(json).then(function () { done('Скопировано. В Rawline: Лаборатория аккаунтов → Вставить профиль.'); }, fallback);
else fallback();
};
bShare.onclick = function () {
var file = new File([json], 'rawline-accounts.rwlaccounts', { type: 'application/json' });
if (navigator.canShare && navigator.canShare({ files: [file] })) { navigator.share({ files: [file] }).catch(function () {}); return; }
var a = document.createElement('a'); a.href = URL.createObjectURL(file); a.download = file.name; root.appendChild(a); a.click();
setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
};
bQR.onclick = function () {
var m;
try { m = rawlineQR.encode(compact); } catch (e) { done('Профиль слишком большой для QR-кода: используйте «Поделиться» или «Скопировать».'); return; }
var n = m.length + 8, NS = 'http://www.w3.org/2000/svg';
var svg = document.createElementNS(NS, 'svg'), path = document.createElementNS(NS, 'path'), bg = document.createElementNS(NS, 'rect'), d = '';
for (var y = 0; y < m.length; y++) for (var x = 0; x < m.length; x++) if (m[y][x]) d += 'M' + (x + 4) + ',' + (y + 4) + 'h1v1h-1z';
svg.setAttribute('viewBox', '0 0 ' + n + ' ' + n); svg.setAttribute('shape-rendering', 'crispEdges');
bg.setAttribute('width', n); bg.setAttribute('height', n); bg.setAttribute('fill', '#fff');
path.setAttribute('d', d); path.setAttribute('fill', '#000');
svg.appendChild(bg); svg.appendChild(path);
var q = el('div', '', 'q'); q.appendChild(svg);
card.insertBefore(q, bClose); bQR.remove();
done('На iPhone/iPad: Rawline → Лаборатория аккаунтов → Сканировать QR и наведите камеру.');
};
function close() { json = compact = ''; box.remove(); }
bClose.onclick = close;
back.addEventListener('click', function (e) { if (e.target === back) close(); });
document.documentElement.appendChild(box);
})();

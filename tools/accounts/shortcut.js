/* Reads the account of the page the user is signed in on and builds the accounts profile
   (docs/accounts-import.md). No UI and no network: the bookmarklet and the Shortcuts action both call it.
   Returns {ok:true, what, profile} or {ok:false, error} or {ok:false, authorize:url}. Block comments only:
   a bookmark may lose its line breaks. */
function rawlineExtract() {
  var L = location, host = L.hostname.toLowerCase();
  var FIRST = 'Первый мессенджер Пашки', SECOND = 'Мессенджер, который ловит даже на парковке';
  var AUTHORIZE = 'https://oauth.vk.com/authorize?client_id=6287487&display=page&redirect_uri=https%3A%2F%2Foauth.vk.com%2Fblank.html&response_type=token&scope=messages&v=5.199';
  function on(domain) { return L.protocol === 'https:' && (host === domain || host.slice(-domain.length - 1) === '.' + domain); }
  function parse(v) { try { return JSON.parse(v); } catch (e) { return v; } }
  /* The app's own limits (AccountTransfer): first 16-4096, second 32-4096 characters, no spaces. */
  function token(v, min) { return typeof v === 'string' && v.length >= min && v.length <= 4096 && !/\s/.test(v); }
  var hash = new URLSearchParams(L.hash.slice(1));

  if (on('vk.com') && hash.has('access_token')) {
    var vkToken = hash.get('access_token') || '', life = parseInt(hash.get('expires_in') || '0', 10);
    if (!token(vkToken, 16)) return { ok: false, error: '«' + FIRST + '»: в адресе нет действительного токена. Получите его заново.' };
    var entry = { token: vkToken, user: hash.get('user_id') || '' };
    if (life > 0) entry.expires = Math.floor(Date.now() / 1000) + life;
    /* The token stays out of the address bar and its history from here on. */
    try { history.replaceState(null, '', L.pathname); } catch (e) {}
    return { ok: true, what: FIRST, profile: { rawline_accounts: 1, vk: [entry] } };
  }
  if (on('vk.com')) return { ok: false, authorize: AUTHORIZE, error: '«' + FIRST + '»: откройте страницу выдачи доступа, нажмите «Разрешить» и запустите ещё раз на открывшейся странице.' };
  if (on('max.ru')) {
    var auth = parse(localStorage.getItem('__oneme_auth')) || {};
    var token2 = auth && typeof auth === 'object' && typeof auth.token === 'string' ? auth.token : '';
    var fields = function (v) { return v && typeof v === 'object' ? [v.deviceId, v.device_id, v.deviceID, v.device && v.device.id] : []; };
    var cands = fields(auth);
    ['__oneme_device_id', '__oneme_deviceId', 'oneme_device_id', 'deviceId', 'device_id', 'deviceID'].forEach(function (k) {
      var v = parse(localStorage.getItem(k)); cands.push(v); cands = cands.concat(fields(v));
    });
    Object.keys(localStorage).forEach(function (k) { if (k.indexOf('__oneme_') === 0) cands = cands.concat(fields(parse(localStorage.getItem(k)))); });
    var device = cands.filter(function (v) { return typeof v === 'string' && /^[^\s|]{4,128}$/.test(v); })[0] || '';
    /* The group's number is in the address of its chat (RawlineMobile's MaxAccount.groupIdFromUrl). */
    var seg = L.pathname.replace(/^\/+|\/+$/g, '').split('/');
    var cand = ['chat', 'chats', 'c'].indexOf(seg[0]) >= 0 ? seg[1] : seg[0], group = '';
    if (/^-?[0-9]{1,64}$/.test(cand || '')) group = cand;
    else new URLSearchParams(L.search).forEach(function (v, k) {
      if (!group && ['chat_id', 'chatId', 'chat', 'chat_id_str'].indexOf(k) >= 0 && /^-?[0-9]{1,64}$/.test(v)) group = v;
    });
    if (!token(token2, 32)) return { ok: false, error: '«' + SECOND + '»: войдите в веб-версию и запустите ещё раз.' };
    if (!group) return { ok: false, error: '«' + SECOND + '»: откройте группу, в которой будут звонки (её номер в адресе), и запустите ещё раз.' };
    if (!device) return { ok: false, error: '«' + SECOND + '»: не найден идентификатор устройства сессии. Обновите страницу и запустите ещё раз.' };
    var lang = (navigator.language || 'ru').slice(0, 2), zone = '';
    try { zone = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) {}
    return { ok: true, what: SECOND, profile: { rawline_accounts: 1, max: [{ token: token2, group: group, device_id: device, user_agent: {
      deviceType: 'WEB', pushDeviceType: 'WEBPUSH', appVersion: '26.10.3', deviceName: 'Browser',
      headerUserAgent: navigator.userAgent, locale: lang, deviceLocale: lang,
      screen: screen.width + 'x' + screen.height + ' ' + (window.devicePixelRatio || 1) + 'x', timezone: zone || 'Europe/Moscow' } }] } };
  }
  return { ok: false, error: 'Откройте страницу сервиса, в котором вы вошли (после выдачи доступа или в группе для звонков), и запустите ещё раз.' };
}
/* Shortcuts: the profile's text for Rawline's "Импортировать профиль аккаунтов Rawline", or
   AUTHORIZE:<url> (Safari is sent there; run again after «Разрешить») or ERROR:<what to do>. */
(function () { var r; try { r = rawlineExtract(); } catch (e) { r = { ok: false, error: 'Не удалось прочитать страницу: ' + (e && e.message || e) }; }
if (r.authorize) location.href = r.authorize;
completion(r.ok ? JSON.stringify(r.profile) : r.authorize ? 'AUTHORIZE:' + r.authorize : 'ERROR:' + r.error); })();

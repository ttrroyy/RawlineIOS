/* Rawline accounts bookmarklet: builds the accounts profile (docs/accounts-import.md) from the page the user is
   signed in on, in their own browser. Nothing is sent anywhere: no request, no server, no third-party code. The
   JSON leaves only through the user's own Copy or Share (AirDrop, Nearby Share, Files...), device to device.
   Only block comments: a bookmark may lose its line breaks. */
(function () {
  var L = location, host = L.hostname.toLowerCase();
  var FIRST = 'Первый мессенджер Пашки', SECOND = 'Мессенджер, который ловит даже на парковке';
  function on(domain) { return host === domain || host.slice(-domain.length - 1) === '.' + domain; }
  function parse(v) { try { return JSON.parse(v); } catch (e) { return v; } }
  var out = { rawline_accounts: 1 }, what = '';
  /* The app's own limits (AccountTransfer): VK 16-4096, MAX 32-4096 characters, no spaces. */
  function token(v, min) { return typeof v === 'string' && v.length >= min && v.length <= 4096 && !/\s/.test(v); }
  var hash = new URLSearchParams(L.hash.slice(1));

  if (on('vk.com') && hash.has('access_token')) {
    var p = hash;
    var vkToken = p.get('access_token') || '', life = parseInt(p.get('expires_in') || '0', 10);
    if (!token(vkToken, 16)) { alert('«' + FIRST + '»: в адресе нет действительного токена. Получите его заново.'); return; }
    var entry = { token: vkToken, user: p.get('user_id') || '' };
    if (life > 0) entry.expires = Math.floor(Date.now() / 1000) + life;
    out.vk = [entry];
    what = FIRST;
    /* The token stays out of the address bar and its history from here on. */
    try { history.replaceState(null, '', L.pathname); } catch (e) {}
  } else if (on('vk.com')) {
    if (confirm('«' + FIRST + '»: открыть страницу выдачи токена? После входа запустите закладку ещё раз.')) {
      L.href = 'https://oauth.vk.com/authorize?client_id=6287487&display=page&redirect_uri=https%3A%2F%2Foauth.vk.com%2Fblank.html&response_type=token&scope=messages&v=5.199';
    }
    return;
  } else if (on('max.ru')) {
    var auth = parse(localStorage.getItem('__oneme_auth')) || {};
    var token2 = typeof auth === 'object' && typeof auth.token === 'string' ? auth.token : '';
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
    if (!token(token2, 32)) { alert('«' + SECOND + '»: войдите в веб-версию и запустите закладку снова.'); return; }
    if (!group) { alert('«' + SECOND + '»: откройте группу, в которой будут звонки (её номер в адресе), и запустите закладку снова.'); return; }
    if (!device) { alert('«' + SECOND + '»: не найден идентификатор устройства сессии. Обновите страницу и попробуйте снова.'); return; }
    out.max = [{ token: token2, group: group, device_id: device, user_agent: {
      deviceType: 'WEB', pushDeviceType: 'WEBPUSH', appVersion: '26.10.3', deviceName: 'Browser',
      headerUserAgent: navigator.userAgent, locale: (navigator.language || 'ru').slice(0, 2), deviceLocale: (navigator.language || 'ru').slice(0, 2),
      screen: screen.width + 'x' + screen.height + ' ' + (window.devicePixelRatio || 1) + 'x',
      timezone: (function () { try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { return ''; } })() || 'Europe/Moscow' } }];
    what = SECOND;
  } else {
    alert('Откройте страницу сервиса, в котором вы вошли (после выдачи токена или в группе для звонков), и запустите закладку там.');
    return;
  }

  var json = JSON.stringify(out, null, 2);
  var box = document.createElement('div');
  var root = box.attachShadow ? box.attachShadow({ mode: 'closed' }) : box;
  box.style.cssText = 'position:fixed;inset:0;z-index:2147483647';
  root.innerHTML = '<style>.b{position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;font:15px -apple-system,system-ui,sans-serif}' +
    '.c{background:#151518;color:#f2f2f5;border-radius:18px;padding:18px;width:min(92vw,440px);box-shadow:0 10px 40px rgba(0,0,0,.5)}' +
    'h1{font-size:18px;margin:0 0 6px}p{margin:6px 0;color:#a8a8b3;font-size:13px}' +
    'button{display:block;width:100%;margin-top:10px;padding:13px;border:0;border-radius:12px;font-size:15px;font-weight:600;background:#2a2a31;color:#fff}' +
    'button.m{background:#8f7cf6}</style><div class="b"><div class="c"><h1>Профиль аккаунтов Rawline</h1>' +
    '<p></p><p>В нём токен: передавайте только себе, как пароль. Импорт: Rawline → Настройки → Лаборатория аккаунтов.</p>' +
    '<button class="m" data-a="copy">Скопировать</button><button data-a="share">Поделиться / сохранить файл</button>' +
    '<button data-a="close">Закрыть</button></div></div>';
  root.querySelector('p').textContent = '«' + what + '»: аккаунт найден.';
  function done(t) { root.querySelector('p').textContent = t; }
  function copy() {
    if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(json).then(function () { done('Скопировано. Откройте Rawline и импортируйте из буфера.'); }, fallback);
    fallback();
  }
  function fallback() {
    var t = document.createElement('textarea'); t.value = json; document.body.appendChild(t); t.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) {}
    t.remove();
    done(ok ? 'Скопировано. Откройте Rawline и импортируйте из буфера.' : 'Не удалось скопировать: используйте «Поделиться».');
  }
  function share() {
    var file = new File([json], 'rawline-accounts.json', { type: 'application/json' });
    if (navigator.canShare && navigator.canShare({ files: [file] })) return navigator.share({ files: [file] }).catch(function () {});
    var a = document.createElement('a'); a.href = URL.createObjectURL(file); a.download = file.name; root.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }
  root.addEventListener('click', function (e) {
    var a = e.target && e.target.getAttribute && e.target.getAttribute('data-a');
    if (a === 'copy') copy(); else if (a === 'share') share(); else if (a === 'close' || e.target.className === 'b') { json = ''; box.remove(); }
  });
  document.documentElement.appendChild(box);
})();

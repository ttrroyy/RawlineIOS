/* The bookmarklet: rawlineExtract on this page, then a window with the profile: Copy, Share / save, QR (for a
   phone across the room: Rawline → Лаборатория аккаунтов → Сканировать QR). Built with DOM calls, not
   innerHTML, so pages with Trusted Types let it draw. Nothing leaves the device but by the user's hand. */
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
  /* The light bookmarklet (for phones) has no QR encoder: no QR button there. */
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
    /* The profile without spaces, error correction L: the smallest code a camera reads off a screen. */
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

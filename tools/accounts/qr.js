/* Minimal QR Code encoder: byte mode, error correction L, versions 1-40, best mask by penalty. A port of the
   algorithm of Project Nayuki's QR Code generator library (MIT License, Copyright (c) Project Nayuki,
   https://www.nayuki.io/page/qr-code-generator-library). Returns a square array of booleans (true = dark). */
var rawlineQR = (function () {
  var ECC = [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30];
  var BLOCKS = [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25];
  function rawModules(v) {
    var r = (16 * v + 128) * v + 64;
    if (v >= 2) { var n = Math.floor(v / 7) + 2; r -= (25 * n - 10) * n - 55; if (v >= 7) r -= 36; }
    return r;
  }
  function dataCodewords(v) { return Math.floor(rawModules(v) / 8) - ECC[v] * BLOCKS[v]; }
  function mul(x, y) {
    var z = 0;
    for (var i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11D); z ^= ((y >>> i) & 1) * x; }
    return z & 0xFF;
  }
  function divisor(degree) {
    var r = []; for (var i = 0; i < degree - 1; i++) r.push(0); r.push(1);
    var root = 1;
    for (var i = 0; i < degree; i++) {
      for (var j = 0; j < r.length; j++) { r[j] = mul(r[j], root); if (j + 1 < r.length) r[j] ^= r[j + 1]; }
      root = mul(root, 0x02);
    }
    return r;
  }
  function remainder(data, div) {
    var r = div.map(function () { return 0; });
    data.forEach(function (b) {
      var f = b ^ r.shift(); r.push(0);
      div.forEach(function (c, i) { r[i] ^= mul(c, f); });
    });
    return r;
  }
  function encode(text) {
    var bytes = Array.prototype.slice.call(new TextEncoder().encode(text));
    var v = 1;
    for (; v <= 40; v++) {
      var cc = v <= 9 ? 8 : 16;
      if (4 + cc + bytes.length * 8 <= dataCodewords(v) * 8) break;
    }
    if (v > 40) throw new Error('too long for a QR code');
    var bits = [];
    function put(val, len) { for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); }
    put(4, 4); put(bytes.length, v <= 9 ? 8 : 16); bytes.forEach(function (b) { put(b, 8); });
    var cap = dataCodewords(v) * 8;
    put(0, Math.min(4, cap - bits.length));
    put(0, (8 - bits.length % 8) % 8);
    for (var pad = 0xEC; bits.length < cap; pad ^= 0xEC ^ 0x11) put(pad, 8);
    var data = [];
    for (var i = 0; i < bits.length; i += 8) { var b = 0; for (var k = 0; k < 8; k++) b = (b << 1) | bits[i + k]; data.push(b); }
    /* Blocks with their error correction, interleaved. */
    var nb = BLOCKS[v], ecl = ECC[v], raw = Math.floor(rawModules(v) / 8);
    var shortBlocks = nb - raw % nb, shortLen = Math.floor(raw / nb);
    var div = divisor(ecl), blocks = [], k = 0;
    for (var i = 0; i < nb; i++) {
      var dat = data.slice(k, k + shortLen - ecl + (i < shortBlocks ? 0 : 1)); k += dat.length;
      var ec = remainder(dat, div);
      if (i < shortBlocks) dat.push(0);
      blocks.push(dat.concat(ec));
    }
    var all = [];
    for (var i = 0; i < blocks[0].length; i++)
      blocks.forEach(function (blk, j) { if (i != shortLen - ecl || j >= shortBlocks) all.push(blk[i]); });
    var size = v * 4 + 17, m = [], fn = [];
    for (var y = 0; y < size; y++) { m.push(new Array(size).fill(false)); fn.push(new Array(size).fill(false)); }
    function set(x, y, d) { m[y][x] = d; fn[y][x] = true; }
    for (var i = 0; i < size; i++) { set(6, i, i % 2 == 0); set(i, 6, i % 2 == 0); }
    function finder(x, y) {
      for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) {
        var d = Math.max(Math.abs(dx), Math.abs(dy)), xx = x + dx, yy = y + dy;
        if (xx >= 0 && xx < size && yy >= 0 && yy < size) set(xx, yy, d != 2 && d != 4);
      }
    }
    finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
    var align = [];
    if (v > 1) {
      var n = Math.floor(v / 7) + 2, step = v == 32 ? 26 : Math.ceil((v * 4 + 4) / (n * 2 - 2)) * 2;
      align = [6]; for (var p = size - 7; align.length < n; p -= step) align.splice(1, 0, p);
    }
    align.forEach(function (ax, i) {
      align.forEach(function (ay, j) {
        if ((i == 0 && j == 0) || (i == 0 && j == align.length - 1) || (i == align.length - 1 && j == 0)) return;
        for (var dy = -2; dy <= 2; dy++) for (var dx = -2; dx <= 2; dx++) set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) != 1);
      });
    });
    function format(mask) {
      var d = (1 << 3) | mask, r = d; /* L = 01 */
      for (var i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
      var b = ((d << 10) | r) ^ 0x5412;
      for (var i = 0; i <= 5; i++) set(8, i, ((b >>> i) & 1) != 0);
      set(8, 7, ((b >>> 6) & 1) != 0); set(8, 8, ((b >>> 7) & 1) != 0); set(7, 8, ((b >>> 8) & 1) != 0);
      for (var i = 9; i < 15; i++) set(14 - i, 8, ((b >>> i) & 1) != 0);
      for (var i = 0; i < 8; i++) set(size - 1 - i, 8, ((b >>> i) & 1) != 0);
      for (var i = 8; i < 15; i++) set(8, size - 15 + i, ((b >>> i) & 1) != 0);
      set(8, size - 8, true);
    }
    format(0);
    if (v >= 7) {
      var r = v; for (var i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1F25);
      var vb = (v << 12) | r;
      for (var i = 0; i < 18; i++) { var bit = ((vb >>> i) & 1) != 0, a = size - 11 + i % 3, c = Math.floor(i / 3); set(a, c, bit); set(c, a, bit); }
    }
    /* Data in the zigzag. */
    var bi = 0;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right == 6) right = 5;
      for (var vert = 0; vert < size; vert++) for (var j = 0; j < 2; j++) {
        var x = right - j, up = ((right + 1) & 2) == 0, y = up ? size - 1 - vert : vert;
        if (!fn[y][x] && bi < all.length * 8) { m[y][x] = ((all[bi >>> 3] >>> (7 - (bi & 7))) & 1) != 0; bi++; }
      }
    }
    function applyMask(mask) {
      for (var y = 0; y < size; y++) for (var x = 0; x < size; x++) {
        if (fn[y][x]) continue;
        var inv;
        switch (mask) {
          case 0: inv = (x + y) % 2 == 0; break;
          case 1: inv = y % 2 == 0; break;
          case 2: inv = x % 3 == 0; break;
          case 3: inv = (x + y) % 3 == 0; break;
          case 4: inv = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 == 0; break;
          case 5: inv = x * y % 2 + x * y % 3 == 0; break;
          case 6: inv = (x * y % 2 + x * y % 3) % 2 == 0; break;
          default: inv = ((x + y) % 2 + x * y % 3) % 2 == 0;
        }
        if (inv) m[y][x] = !m[y][x];
      }
    }
    function penalty() {
      var p = 0, dark = 0;
      function lines(get) {
        for (var a = 0; a < size; a++) {
          var run = 0, color = false, hist = [];
          for (var b = 0; b < size; b++) {
            var c = get(a, b);
            if (c == color && b > 0) { run++; } else { if (b > 0) hist.push(run); run = 1; color = c; }
            if (run == 5) p += 3; else if (run > 5) p += 1;
          }
          hist.push(run);
          /* Finder-like 1:1:3:1:1 with 4 light either side. */
          var row = []; for (var b = 0; b < size; b++) row.push(get(a, b));
          for (var b = 0; b + 7 <= size; b++) {
            if (row[b] && !row[b + 1] && row[b + 2] && row[b + 3] && row[b + 4] && !row[b + 5] && row[b + 6]) {
              var before = true, after = true;
              for (var q = 1; q <= 4; q++) { if (b - q >= 0 && row[b - q]) before = false; if (b + 6 + q < size && row[b + 6 + q]) after = false; }
              if (before || after) p += 40;
            }
          }
        }
      }
      lines(function (a, b) { return m[a][b]; });
      lines(function (a, b) { return m[b][a]; });
      for (var y = 0; y < size - 1; y++) for (var x = 0; x < size - 1; x++) {
        var c = m[y][x]; if (c == m[y][x + 1] && c == m[y + 1][x] && c == m[y + 1][x + 1]) p += 3;
      }
      for (var y = 0; y < size; y++) for (var x = 0; x < size; x++) if (m[y][x]) dark++;
      var total = size * size;
      p += (Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1) * 10;
      return p;
    }
    var best = 0, min = Infinity;
    for (var mask = 0; mask < 8; mask++) {
      applyMask(mask); format(mask);
      var s = penalty(); if (s < min) { min = s; best = mask; }
      applyMask(mask);
    }
    applyMask(best); format(best);
    return m;
  }
  /* An SVG of the code with a 4-module quiet zone. */
  function svg(text) {
    var m = encode(text), n = m.length + 8, d = '';
    for (var y = 0; y < m.length; y++) for (var x = 0; x < m.length; x++) if (m[y][x]) d += 'M' + (x + 4) + ',' + (y + 4) + 'h1v1h-1z';
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + n + ' ' + n + '" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path d="' + d + '" fill="#000"/></svg>';
  }
  return { encode: encode, svg: svg };
})();

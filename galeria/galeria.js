/*
 * ALTIT PRODUCTIONS — Galerías privadas para clientes.
 *
 * Las fotos están guardadas CIFRADAS (AES-256-GCM). La clave sale de la
 * contraseña de cada galería (PBKDF2-SHA256), así que sin la contraseña
 * los archivos son ilegibles aunque alguien los encuentre.
 * Las fotos originales se descargan byte a byte iguales a las entregadas.
 */
(function () {
  'use strict';

  // Dónde están guardadas las galerías cifradas (Backblaze B2).
  var DATA_BASE = 'https://f003.backblazeb2.com/file/Altitproductions-Galerias';

  var $ = function (id) { return document.getElementById(id); };

  // Idioma: el mismo que el visitante eligió en la web (ES por defecto)
  var EN = false;
  try { EN = localStorage.getItem('altit-lang') === 'en'; } catch (e) {}
  function T(es, en) { return EN ? en : es; }
  function translatePage() {
    if (!EN) return;
    document.documentElement.lang = 'en';
    document.title = 'Private gallery — ALTIT PRODUCTIONS';
    var set = function (sel, prop, val) { var el = document.querySelector(sel); if (el) el[prop] = val; };
    set('.lock-label', 'textContent', 'Private gallery');
    set('label[for=pw]', 'textContent', 'Password');
    set('#pw', 'placeholder', 'Password');
    set('#pw-btn', 'textContent', 'Enter');
    set('.cover-btn', 'textContent', 'View gallery');
    set('#dl-all', 'textContent', 'Download all');
    set('#lb-dl', 'textContent', 'Download');
    set('#back-label', 'textContent', 'Back');
    set('.foot span', 'innerHTML', 'Photos delivered in original quality · <a href="/">altitproductions.com</a>');
    $('grid').setAttribute('aria-label', 'Photos');
    $('lb').setAttribute('aria-label', 'Photo');
    $('lb-x').setAttribute('aria-label', 'Close');
    $('lb-prev').setAttribute('aria-label', 'Previous');
    $('lb-next').setAttribute('aria-label', 'Next');
  }
  translatePage();
  var STYLES = ['center', 'middle', 'left', 'frame', 'stripe', 'divider', 'novel', 'vintage'];
  var FONTS = ['anton', 'altit', 'archivo', 'montserrat', 'playfair', 'playfair-i', 'cormorant', 'cormorant-i', 'bodoni', 'italiana', 'vibes', 'marker'];
  var LOOKUP_SALT = 'altit-galerias-v1';
  var slug = getSlug();
  var base = DATA_BASE + '/' + slug + '/';
  function setSlug(s) { slug = s; base = DATA_BASE + '/' + slug + '/'; lockData = null; }
  var key = null;
  var manifest = null;
  var cache = {};          // id+variante -> objectURL
  var lbIndex = -1;

  function getSlug() {
    var h = /^#([a-z0-9-]+)/i.exec(location.hash);
    if (h) return h[1].toLowerCase();
    var q = /[?&]g=([a-z0-9-]+)/i.exec(location.search);
    if (q) return q[1].toLowerCase();
    var parts = location.pathname.split('/').filter(Boolean);
    return (parts[1] || '').toLowerCase().replace(/[^a-z0-9-]/g, '');
  }

  // ---------- Cifrado ----------
  function b64(s) {
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function fetchBuf(path) {
    return fetch(base + path, { cache: 'force-cache' }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.arrayBuffer();
    });
  }
  function decrypt(buf) {
    var iv = new Uint8Array(buf, 0, 12);
    var data = new Uint8Array(buf, 12);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, data);
  }
  function deriveKey(password, lock) {
    var enc = new TextEncoder();
    return crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey'])
      .then(function (raw) {
        return crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: b64(lock.salt), iterations: lock.iter, hash: 'SHA-256' },
          raw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      });
  }

  // ---------- Candado ----------
  var lockData = null;
  function showLockError(msg) {
    $('lock-msg').textContent = msg;
    var f = $('lock-form');
    f.classList.remove('shake'); void f.offsetWidth; f.classList.add('shake');
  }

  // Backblaze responde a un archivo que no existe sin cabeceras CORS, y el navegador lo ve como
  // fallo de red. Si ping.json sí carga, la conexión va bien y lo que faltaba era el archivo.
  function missingOr(err, missing) {
    return fetch(DATA_BASE + '/ping.json?t=' + Date.now(), { cache: 'no-store' })
      .then(function (r) { if (r.ok) throw missing; throw err; }, function () { throw err; });
  }

  // Sin enlace directo: la contraseña sola indica qué galería abrir
  function findSlug(password) {
    var enc = new TextEncoder();
    return crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits'])
      .then(function (raw) {
        return crypto.subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode(LOOKUP_SALT), iterations: 200000, hash: 'SHA-256' }, raw, 256);
      })
      .then(function (bits) {
        var hex = Array.prototype.map.call(new Uint8Array(bits), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
        var wrong = new Error('wrong'); wrong.name = 'OperationError';
        return fetch(DATA_BASE + '/k/' + hex + '.json', { cache: 'no-store' })
          .catch(function (err) { return missingOr(err, wrong); });
      })
      .then(function (r) {
        if (!r.ok) { var e = new Error('wrong'); e.name = 'OperationError'; throw e; }
        return r.json();
      })
      .then(function (j) {
        setSlug(String(j.g).toLowerCase().replace(/[^a-z0-9-]/g, ''));
        try { history.replaceState(null, '', '/galeria/#' + slug); } catch (e) {}
      });
  }

  function unlock(password, remember) {
    $('pw-btn').disabled = true;
    $('lock-msg').textContent = '';
    if (!slug) {
      return findSlug(password).then(function () { $('pw-btn').disabled = false; return unlock(password, remember); })
        .catch(function (err) {
          $('pw-btn').disabled = false;
          showLockError(err && err.name === 'OperationError' ? T('Contraseña incorrecta', 'Wrong password') : T('No se ha podido abrir. Revisa tu conexión', 'Could not open it. Check your connection'));
        });
    }
    var lockP = lockData ? Promise.resolve(lockData)
      : fetch(base + 'lock.json', { cache: 'no-store' })
        .catch(function (err) { return missingOr(err, new Error('nogallery')); })
        .then(function (r) {
          if (!r.ok) throw new Error('nogallery');
          return r.json();
        }).then(function (j) { lockData = j; return j; });

    return lockP.then(function (lock) { return deriveKey(password, lock); })
      .then(function (k) { key = k; return fetchBuf('m.bin'); })
      .then(decrypt)
      .then(function (plain) {
        manifest = JSON.parse(new TextDecoder().decode(plain));
        if (remember) { try { sessionStorage.setItem('altit-g-' + slug, password); } catch (e) {} }
        openGallery();
      })
      .catch(function (err) {
        key = null;
        try { sessionStorage.removeItem('altit-g-' + slug); } catch (e) {}
        if (err && err.message === 'nogallery') showLockError(T('Esta galería no existe o ya no está disponible', 'This gallery does not exist or is no longer available'));
        else if (err && err.name === 'OperationError') showLockError(T('Contraseña incorrecta', 'Wrong password'));
        else showLockError(T('No se ha podido abrir. Revisa tu conexión', 'Could not open it. Check your connection'));
      })
      .then(function () { $('pw-btn').disabled = false; });
  }

  $('lock-form').addEventListener('submit', function (e) {
    e.preventDefault();
    var pw = $('pw').value.trim();
    if (!pw) { showLockError(T('Escribe la contraseña', 'Enter the password')); return; }
    unlock(pw, true);
  });

  // ---------- Galería ----------
  function getPhoto(p, variant) {
    var id = variant + p.id;
    if (cache[id]) return Promise.resolve(cache[id]);
    return fetchBuf(variant + '/' + p.id + '.bin').then(decrypt).then(function (plain) {
      var url = URL.createObjectURL(new Blob([plain], { type: variant === 'o' ? p.type : 'image/jpeg' }));
      cache[id] = url;
      return url;
    });
  }

  // Cola para no descifrar demasiadas a la vez
  var queue = [], active = 0;
  function enqueue(fn) {
    return new Promise(function (res, rej) { queue.push([fn, res, rej]); pump(); });
  }
  function pump() {
    while (active < 6 && queue.length) {
      var job = queue.shift(); active++;
      job[0]().then(job[1], job[2]).then(function () { active--; pump(); });
    }
  }

  function openGallery() {
    var m = manifest;
    document.title = m.title + ' — ALTIT PRODUCTIONS';
    $('g-title').textContent = m.title;
    $('g-date').textContent = m.date || '';
    $('bar-title').textContent = m.title;
    $('bar-count').textContent = m.photos.length + T(' fotos', ' photos');
    $('lock').hidden = true;
    $('gallery').hidden = false;

    var style = m.style, font = m.font;
    if (/^(localhost|127\.0\.0\.1)$/.test(location.hostname)) {   // solo para previsualizar en local
      var qs = /[?&]style=([a-z-]+)/.exec(location.search), qf = /[?&]font=([a-z-]+)/.exec(location.search);
      if (qs) style = qs[1];
      if (qf) font = qf[1];
    }
    if (STYLES.indexOf(style) < 0) style = 'center';
    if (FONTS.indexOf(font) < 0) font = 'anton';
    $('cover').className = 'cover cs-' + style;
    $('g-title').className = 'f-' + font;
    $('bar-title').className = 'f-' + font;

    var covers = [m.photos[m.cover || 0]];
    if (style === 'divider') {
      var c2 = m.cover2 != null ? m.cover2 : ((m.cover || 0) + 1) % m.photos.length;
      covers.push(m.photos[c2]);
    }
    covers.forEach(function (p, k) {
      getPhoto(p, 'w').then(function (url) {
        var img = $(k ? 'cover-img2' : 'cover-img');
        img.onload = function () { img.classList.add('on'); };
        img.src = url;
      });
    });
    buildGrid();
  }

  var DL_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 21h14"/></svg>';

  var tiles = [];
  // Reparte las horizontales a lo largo de la galería para que se intercalen con las verticales
  function spreadOrder(photos) {
    var H = [], V = [];
    photos.forEach(function (p) { (p.w / p.h > 1.15 ? H : V).push(p); });
    if (!H.length || !V.length) return photos.slice();
    var out = [], n = photos.length, hi = 0, vi = 0;
    for (var pos = 0; pos < n; pos++) {
      var wantH = hi < H.length && pos >= Math.round((hi + 0.5) * n / H.length - 0.5);
      if ((wantH || vi >= V.length) && hi < H.length) out.push(H[hi++]);
      else out.push(V[vi++]);
    }
    return out;
  }

  function buildGrid() {
    var grid = $('grid');
    manifest.photos = spreadOrder(manifest.photos);
    var io = 'IntersectionObserver' in window ? new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        io.unobserve(en.target);
        loadTile(en.target);
      });
    }, { rootMargin: '900px 0px' }) : null;

    manifest.photos.forEach(function (p, i) {
      var el = document.createElement('div');
      el.className = 'ph';
      el.dataset.i = i;
      // Marco blanco tipo copia impresa, ligeramente torcido (como en las galerías públicas)
      el.style.setProperty('--tilt', (((i * 9301 + 49297) % 233280) / 233280 * 2.4 - 1.2).toFixed(2) + 'deg');
      var pic = document.createElement('div');
      pic.className = 'ph-pic';
      pic.style.paddingBottom = (p.h / p.w * 100).toFixed(3) + '%';
      var img = document.createElement('img');
      img.alt = T('Foto ', 'Photo ') + (i + 1);
      pic.appendChild(img);
      var dl = document.createElement('button');
      dl.className = 'ph-dl';
      dl.type = 'button';
      dl.setAttribute('aria-label', T('Descargar foto ', 'Download photo ') + (i + 1));
      dl.innerHTML = DL_ICON;
      dl.addEventListener('click', function (e) { e.stopPropagation(); downloadOne(i, dl); });
      pic.appendChild(dl);
      el.appendChild(pic);
      var num = document.createElement('span');
      num.className = 'ph-num';
      num.textContent = 'N · ' + ('00' + (i + 1)).slice(-3);
      el.appendChild(num);
      el.addEventListener('click', function () { openLb(i); });
      tiles.push(el);
    });
    layout();
    tiles.forEach(function (el) { if (io) io.observe(el); else loadTile(el); });
    var lastCols = 0;
    window.addEventListener('resize', function () { if (cols() !== lastCols) layout(); });
    function layout() {
      var n = cols(); lastCols = n;
      grid.innerHTML = '';
      grid.style.setProperty('--cols', n);
      grid.className = 'grid ' + (n === 2 ? 'is-rows' : 'is-cols');
      if (n === 2) {
        // Móvil: cada horizontal a todo el ancho y las verticales de dos en dos
        var row = null, left = 0;
        tiles.forEach(function (el) {
          var p = manifest.photos[+el.dataset.i], sp = p.w / p.h > 1.15 ? 2 : 1;
          if (sp > left) { row = document.createElement('div'); row.className = 'row'; grid.appendChild(row); left = 2; }
          el.style.setProperty('--span', sp);
          row.appendChild(el);
          left -= sp;
        });
        return;
      }
      // Ordenador: columnas escalonadas como en las galerías públicas; cada foto va a la columna más corta
      var colEls = [], heights = [];
      for (var c = 0; c < n; c++) {
        var ce = document.createElement('div'); ce.className = 'col';
        grid.appendChild(ce); colEls.push(ce); heights.push(c * 0.18);   // ligero escalón inicial
      }
      tiles.forEach(function (el) {
        var p = manifest.photos[+el.dataset.i];
        var k = heights.indexOf(Math.min.apply(null, heights));
        el.style.setProperty('--span', 1);
        colEls[k].appendChild(el);
        heights[k] += p.h / p.w + 0.22;   // alto de la foto + marco y hueco
      });
    }
  }
  function cols() {
    var w = window.innerWidth;
    return w <= 640 ? 2 : 3;
  }
  function loadTile(el) {
    var p = manifest.photos[+el.dataset.i];
    enqueue(function () { return getPhoto(p, 't'); }).then(function (url) {
      var img = el.querySelector('img');
      img.onload = function () { img.classList.add('on'); };
      img.src = url;
    }).catch(function () {});
  }

  // ---------- Descargas ----------
  function saveBlobUrl(url, name) {
    var a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
  }
  function downloadOne(i, btn) {
    var p = manifest.photos[i];
    if (btn) btn.disabled = true;
    toast(T('Preparando', 'Preparing') + ' <b>' + esc(p.name) + '</b>…');
    return getPhoto(p, 'o').then(function (url) {
      saveBlobUrl(url, p.name);
      toast(T('Descargada en calidad original ✓', 'Downloaded in original quality ✓'), 2200);
    }).catch(function () {
      toast(T('No se ha podido descargar. Inténtalo de nuevo', 'Download failed. Please try again'), 3500);
    }).then(function () { if (btn) btn.disabled = false; });
  }

  // ZIP sin compresión (las fotos ya están comprimidas), en partes de ~500 MB
  var PART_LIMIT = 500 * 1024 * 1024;
  $('dl-all').addEventListener('click', function () {
    var btn = this;
    btn.disabled = true;
    var photos = manifest.photos;
    var parts = [], cur = [], size = 0;
    photos.forEach(function (p) {
      if (cur.length && size + p.size > PART_LIMIT) { parts.push(cur); cur = []; size = 0; }
      cur.push(p); size += p.size;
    });
    if (cur.length) parts.push(cur);
    var done = 0, zipBase = (manifest.zip || slug) ;
    var chain = Promise.resolve();
    parts.forEach(function (list, pi) {
      chain = chain.then(function () {
        var files = [];
        var seq = Promise.resolve();
        list.forEach(function (p) {
          seq = seq.then(function () {
            return fetchBuf('o/' + p.id + '.bin').then(decrypt).then(function (buf) {
              files.push({ name: p.name, data: new Uint8Array(buf) });
              done++;
              toast(T('Descargando fotos en calidad original', 'Downloading photos in original quality') + ' <b>' + done + ' / ' + photos.length + '</b>' +
                (parts.length > 1 ? '<br>' + T('Parte ', 'Part ') + (pi + 1) + T(' de ', ' of ') + parts.length : ''));
            });
          });
        });
        return seq.then(function () {
          var blob = makeZip(files);
          var url = URL.createObjectURL(blob);
          saveBlobUrl(url, zipBase + (parts.length > 1 ? '-parte-' + (pi + 1) : '') + '.zip');
          setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
        });
      });
    });
    chain.then(function () {
      toast(T('Descarga completa ✓ ', 'Download complete ✓ ') + photos.length + T(' fotos', ' photos'), 4000);
    }).catch(function () {
      toast(T('Se ha cortado la descarga. Vuelve a intentarlo', 'The download was interrupted. Please try again'), 4000);
    }).then(function () { btn.disabled = false; });
  });

  var CRC = (function () {
    var t = new Uint32Array(256);
    for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
    return t;
  })();
  function crc32(d) {
    var c = 0xFFFFFFFF;
    for (var i = 0; i < d.length; i++) c = CRC[(c ^ d[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }
  function makeZip(files) {
    var enc = new TextEncoder(), chunks = [], central = [], offset = 0;
    var now = new Date();
    var dTime = (now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1);
    var dDate = ((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate();
    var used = {};
    files.forEach(function (f) {
      var nm = f.name, n = 1;
      while (used[nm.toLowerCase()]) { nm = f.name.replace(/(\.[^.]*)?$/, '-' + (++n) + '$1'); }
      used[nm.toLowerCase()] = 1;
      var name = enc.encode(nm), crc = crc32(f.data), len = f.data.length;
      var h = new DataView(new ArrayBuffer(30));
      h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(6, 0x0800, true);
      h.setUint16(8, 0, true); h.setUint16(10, dTime, true); h.setUint16(12, dDate, true);
      h.setUint32(14, crc, true); h.setUint32(18, len, true); h.setUint32(22, len, true);
      h.setUint16(26, name.length, true); h.setUint16(28, 0, true);
      chunks.push(h.buffer, name, f.data);
      var c = new DataView(new ArrayBuffer(46));
      c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(8, 0x0800, true);
      c.setUint16(10, 0, true); c.setUint16(12, dTime, true); c.setUint16(14, dDate, true);
      c.setUint32(16, crc, true); c.setUint32(20, len, true); c.setUint32(24, len, true);
      c.setUint16(28, name.length, true); c.setUint32(42, offset, true);
      central.push(c.buffer, name);
      offset += 30 + name.length + len;
    });
    var cSize = central.reduce(function (s, b) { return s + b.byteLength; }, 0);
    var e = new DataView(new ArrayBuffer(22));
    e.setUint32(0, 0x06054b50, true); e.setUint16(8, files.length, true); e.setUint16(10, files.length, true);
    e.setUint32(12, cSize, true); e.setUint32(16, offset, true);
    return new Blob(chunks.concat(central, [e.buffer]), { type: 'application/zip' });
  }

  // ---------- Visor ----------
  function openLb(i) {
    lbIndex = i;
    $('lb').hidden = false;
    document.body.style.overflow = 'hidden';
    showLb();
  }
  function showLb() {
    var p = manifest.photos[lbIndex], img = $('lb-img'), mine = lbIndex;
    $('lb-count').textContent = (lbIndex + 1) + ' / ' + manifest.photos.length;
    $('lb-spin').hidden = false;
    img.style.opacity = '0';
    getPhoto(p, 'w').then(function (url) {
      if (mine !== lbIndex) return;
      img.onload = function () { img.style.opacity = '1'; $('lb-spin').hidden = true; };
      img.src = url;
    });
    // precargar vecinas
    [lbIndex + 1, lbIndex - 1].forEach(function (j) {
      var q = manifest.photos[j]; if (q) getPhoto(q, 'w').catch(function () {});
    });
  }
  function closeLb() { $('lb').hidden = true; lbIndex = -1; document.body.style.overflow = ''; }
  function step(d) {
    var n = manifest.photos.length;
    lbIndex = (lbIndex + d + n) % n; showLb();
  }
  $('lb-x').addEventListener('click', closeLb);
  $('lb-prev').addEventListener('click', function () { step(-1); });
  $('lb-next').addEventListener('click', function () { step(1); });
  $('lb-dl').addEventListener('click', function () { downloadOne(lbIndex, this); });
  $('lb').addEventListener('click', function (e) { if (e.target === this) closeLb(); });
  document.addEventListener('keydown', function (e) {
    if (lbIndex < 0) return;
    if (e.key === 'Escape') closeLb();
    else if (e.key === 'ArrowRight') step(1);
    else if (e.key === 'ArrowLeft') step(-1);
  });
  var tx = null;
  $('lb').addEventListener('touchstart', function (e) { tx = e.touches[0].clientX; }, { passive: true });
  $('lb').addEventListener('touchend', function (e) {
    if (tx === null) return;
    var dx = e.changedTouches[0].clientX - tx; tx = null;
    if (Math.abs(dx) > 50) step(dx < 0 ? 1 : -1);
  });

  // ---------- Utilidades ----------
  var toastTimer = null;
  function toast(html, hideAfter) {
    var t = $('toast');
    t.innerHTML = html; t.hidden = false;
    clearTimeout(toastTimer);
    if (hideAfter) toastTimer = setTimeout(function () { t.hidden = true; }, hideAfter);
  }
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }

  // ---------- Arranque ----------
  if (!window.crypto || !crypto.subtle) {
    $('lock-form').hidden = true;
    $('lock-msg').textContent = T('Tu navegador es demasiado antiguo. Abre el enlace en Chrome, Safari o Edge actualizados', 'Your browser is too old. Open the link in an up-to-date Chrome, Safari or Edge');
  } else {
    var saved = null;
    try { if (slug) saved = sessionStorage.getItem('altit-g-' + slug); } catch (e) {}
    if (saved) unlock(saved, false);
    $('pw').focus();
  }
})();

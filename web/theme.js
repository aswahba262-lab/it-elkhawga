/* IT ELKHAWGA — مبدّل الوضع الليلي/النهاري + المظهر العام المركزي (بإدارة السوبر أدمن فقط).
 * يُحمَّل في <head> بشكل متزامن حتى يُطبَّق الوضع والمظهر قبل رسم الصفحة (بدون وميض). */
(function () {
  if (typeof Node !== 'undefined' && Node.prototype && !Node.prototype.closest) {
    Node.prototype.closest = function (sel) {
      var el = this.nodeType === 1 ? this : this.parentElement;
      return el && el.closest ? el.closest(sel) : null;
    };
  }

  var KEY = 'itk_theme';
  var SKIN_KEY = 'itk_ui_skin';
  var PIN_KEY = 'itk_dock_pin';
  var root = document.documentElement;
  var currentSkin = 'executive';

  function preferredSkin() {
    try {
      var s = localStorage.getItem(SKIN_KEY);
      if (s === 'executive' || s === 'classic') return s;
    } catch (e) {}
    return 'executive';
  }

  function preferred() {
    try {
      var saved = localStorage.getItem(KEY);
      if (saved === 'dark' || saved === 'light') return saved;
    } catch (e) {}
    if (preferredSkin() === 'executive') return 'dark';
    return (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
  }

  function apply(theme) {
    root.setAttribute('data-theme', theme);
    var label = theme === 'dark' ? 'التبديل للوضع النهاري' : 'التبديل للوضع الليلي';
    var btns = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].title = label;
      btns[i].setAttribute('aria-label', label);
    }
  }

  function applySkin(skin, animate) {
    var safe = skin === 'executive' ? 'executive' : 'classic';
    currentSkin = safe;
    if (animate) {
      root.classList.add('skin-anim');
      clearTimeout(applySkin._t);
      applySkin._t = setTimeout(function () { root.classList.remove('skin-anim'); }, 400);
    }
    root.setAttribute('data-ui-skin', safe);
    try { localStorage.setItem(SKIN_KEY, safe); } catch (e) {}
    syncSuperSkinButton();
  }

  function toggle() {
    var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    root.classList.add('theme-anim');
    apply(next);
    try { localStorage.setItem(KEY, next); } catch (e) {}
    clearTimeout(toggle._t);
    toggle._t = setTimeout(function () { root.classList.remove('theme-anim'); }, 450);
  }

  function resolveAssetOrigin() {
    try {
      var loc = window.location;
      if (loc.port === '8790' || (loc.protocol === 'https:' && loc.hostname !== 'tauri.localhost')) {
        return loc.origin;
      }
      var host = (loc.hostname && loc.hostname !== 'tauri.localhost') ? loc.hostname : '127.0.0.1';
      return 'http://' + host + ':8790';
    } catch (e) {
      return 'http://127.0.0.1:8790';
    }
  }

  function resolveSkinApiCandidates() {
    var list = [];
    try {
      list.push(resolveAssetOrigin() + '/api/ui-skin');
      list.push('/ui-skin.json');
    } catch (e) {}
    return list;
  }

  function getSuperToken() {
    try {
      if (window.electronAPI && typeof window.electronAPI.getAuthToken === 'function') {
        var t = window.electronAPI.getAuthToken();
        if (t) return t;
      }
    } catch (e) {}
    try {
      return sessionStorage.getItem('ibp_auth_token') || localStorage.getItem('ibp_auth_token') || '';
    } catch (e) {
      return '';
    }
  }

  function isCurrentUserSuperAdmin() {
    if (document.body && document.body.classList.contains('auth-locked')) return false;
    var r = String(window.currentAdminRole || '').toLowerCase();
    if (r === 'super') return true;
    var badge = document.getElementById('currentAdminBadge');
    if (badge && /·\s*SUPER\b/i.test(badge.textContent || '')) return true;
    return false;
  }

  function showMiniSkinNotice(msg) {
    var el = document.getElementById('itkSkinNoticeToast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'itkSkinNoticeToast';
      el.style.cssText = 'position:fixed;bottom:22px;left:50%;transform:translateX(-50%);z-index:9999;padding:10px 18px;border-radius:999px;background:#0f172a;color:#f8fafc;border:1px solid rgba(52,211,153,0.45);font-weight:800;font-size:13px;box-shadow:0 12px 30px rgba(0,0,0,0.45);transition:opacity .25s ease;pointer-events:none;';
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.style.opacity = '1';
    clearTimeout(showMiniSkinNotice._tm);
    showMiniSkinNotice._tm = setTimeout(function () { el.style.opacity = '0'; }, 2800);
  }

  async function toggleCentralSkinBySuperAdmin() {
    if (!isCurrentUserSuperAdmin()) return;
    var next = currentSkin === 'executive' ? 'classic' : 'executive';
    applySkin(next, true);

    var tok = getSuperToken();
    var postUrl = resolveAssetOrigin() + '/api/ui-skin';

    try {
      var resp = await fetch(postUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(tok ? { 'Authorization': 'Bearer ' + tok } : {}),
        },
        body: JSON.stringify({ skin: next }),
      });
      var data = await resp.json().catch(function () { return {}; });
      if (!resp.ok || !data.ok) {
        showMiniSkinNotice('⚠️ ' + (data.error || 'تعذر حفظ المظهر مركزياً على السيرفر'));
        return;
      }
      showMiniSkinNotice(
        next === 'executive'
          ? '✨ تم تفعيل «النظام الفضائي ELKHAWAGA Spatial OS» للجميع'
          : '🏛️ تمت العودة إلى «المظهر الكلاسيكي الأصلي» للجميع'
      );
    } catch (e) {
      showMiniSkinNotice('🎨 تم تبديل المظهر محلياً (تعذر الوصول المؤقت لخدمة المزامنة)');
    }
  }

  function syncSuperSkinButton() {
    var badge = document.getElementById('currentAdminBadge');
    if (!badge || !badge.parentNode) return;
    var btn = document.getElementById('superSkinToggleBtn');
    var isSuper = isCurrentUserSuperAdmin();

    if (!isSuper) {
      if (btn) btn.style.display = 'none';
      return;
    }

    if (!btn) {
      btn = document.createElement('button');
      btn.type = 'button';
      btn.id = 'superSkinToggleBtn';
      btn.className = 'itk-skin-switcher';
      btn.addEventListener('click', function (e) {
        e.preventDefault();
        toggleCentralSkinBySuperAdmin();
      });
      badge.parentNode.insertBefore(btn, badge);
    }

    btn.style.display = 'inline-flex';
    var isExec = currentSkin === 'executive';
    btn.innerHTML =
      '<span class="skin-dot"></span>' +
      '<span>' + (isExec ? '✨ النظام الفضائي ⇄ الأصلي' : '🏛️ المظهر الأصلي ⇄ الفضائي') + '</span>';
    btn.title = 'خاص بالسوبر أدمن فقط: اضغط للتبديل الفوري بين النظام الفضائي الحديث والثيم الأصلي لجميع المستخدمين والموبايل';
  }

  async function pullCentralSkin() {
    var urls = resolveSkinApiCandidates();
    for (var i = 0; i < urls.length; i++) {
      try {
        var r = await fetch(urls[i] + (urls[i].indexOf('?') === -1 ? '?t=' : '&t=') + Date.now(), { cache: 'no-store' });
        if (!r.ok) continue;
        var d = await r.json();
        if (d && (d.skin === 'classic' || d.skin === 'executive')) {
          if (d.skin !== currentSkin) {
            applySkin(d.skin, true);
          }
          return;
        }
      } catch (e) {}
    }
  }

  applySkin(preferredSkin(), false);
  apply(preferred());

  var assetBust = '565';
  function ensureSpatialAssets() {
    try {
      var head = document.head || document.documentElement;
      var base = resolveAssetOrigin();
      var link = document.getElementById('itkExecutiveSkinCss');
      if (!link) {
        link = document.createElement('link');
        link.rel = 'stylesheet';
        link.id = 'itkExecutiveSkinCss';
        link.href = base + '/styles/skin-executive.css?v=' + assetBust;
        head.appendChild(link);
      } else if (head.lastElementChild !== link) {
        head.appendChild(link);
      }

      var scripts = [
        ['itkSpatialOsJs', '/styles/spatial-os.js'],
        ['itkSpatialDevicesJs', '/styles/spatial-devices.js'],
        ['itkSpatialSectionsJs', '/styles/spatial-sections.js'],
      ];
      for (var i = 0; i < scripts.length; i++) {
        var sid = scripts[i][0];
        var spath = scripts[i][1];
        if (!document.getElementById(sid)) {
          var sc = document.createElement('script');
          sc.id = sid;
          sc.defer = true;
          sc.src = base + spath + '?v=' + assetBust;
          head.appendChild(sc);
        }
      }
    } catch (e) {}
  }
  ensureSpatialAssets();
  setTimeout(ensureSpatialAssets, 0);

  document.addEventListener('click', function (e) {
    var targetEl = (e.target && e.target.nodeType === 3) ? e.target.parentElement : e.target;
    var btn = targetEl && targetEl.closest && targetEl.closest('[data-theme-toggle]');
    if (btn) { e.preventDefault(); toggle(); }
  });

  document.addEventListener('DOMContentLoaded', function () {
    ensureSpatialAssets();
    apply(root.getAttribute('data-theme') || 'dark');
    syncSuperSkinButton();
    pullCentralSkin();

    var navItems = document.querySelectorAll('.sidebar .nav-item');
    for (var ni = 0; ni < navItems.length; ni++) {
      var item = navItems[ni];
      if (item.querySelector('.nav-lbl')) continue;
      var nodes = Array.prototype.slice.call(item.childNodes);
      for (var ci = 0; ci < nodes.length; ci++) {
        var nd = nodes[ci];
        if (nd.nodeType === 3 && nd.nodeValue && nd.nodeValue.trim()) {
          var sp = document.createElement('span');
          sp.className = 'nav-lbl';
          sp.textContent = nd.nodeValue.trim();
          item.replaceChild(sp, nd);
        }
      }
    }

    var badge = document.getElementById('currentAdminBadge');
    if (badge && typeof MutationObserver !== 'undefined') {
      var obs = new MutationObserver(function () { syncSuperSkinButton(); });
      obs.observe(badge, { childList: true, characterData: true, subtree: true });
    }
    if (document.body && typeof MutationObserver !== 'undefined') {
      var bObs = new MutationObserver(function () { syncSuperSkinButton(); });
      bObs.observe(document.body, { attributes: true, attributeFilter: ['class'] });
    }
    setInterval(syncSuperSkinButton, 1500);
    setInterval(pullCentralSkin, 18000);
  });

  window.itkTheme = {
    toggle: toggle,
    get: function () { return root.getAttribute('data-theme'); },
    getSkin: function () { return currentSkin; },
    toggleSkin: toggleCentralSkinBySuperAdmin,
  };
})();

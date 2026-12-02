/* ==========================================================================
   ELKHAWAGA SPATIAL OS — INTERIOR REDESIGN ENGINE FOR ALL SECTIONS (2..6)
   يحوّل كافة الأقسام المتبقية من الداخل إلى قُمرات تحكم فضائية موحّدة:
   - شريط تنقل داخلي مترابط بين أقسام «درع الحماية» وأقسام «النظام»
   - تمييز بصري مضيء لأي كارت مفتاح (iOS Toggle Card) مفعّل في بوت واتساب والإعدادات
   - تحسين شارات وعدّادات البصمة والكاميرات والأرشيف والمديرين
   يعمل حصرياً تحت html[data-ui-skin="executive"] دون لمس أي وظيفة برمجية أصلية!
   ========================================================================== */
(function () {
  if (window.__ITK_SPATIAL_SECTIONS_LOADED__) return;
  window.__ITK_SPATIAL_SECTIONS_LOADED__ = true;

  function isExec() {
    return document.documentElement.getAttribute('data-ui-skin') === 'executive';
  }

  var SUITE_TABS = {
    shield: [
      ['sites',  '🌐 جدار المواقع (المسموح والمحظور)'],
      ['groups', '🏢 مجموعات الفروع والأقسام'],
      ['alerts', '🚨 التنبيهات الأمنية وDLP'],
      ['relay',  '☁️ الربط السحابي وخادم RustDesk'],
    ],
    sys: [
      ['settings',  '⚙️ الإعدادات وحماية DLP والنسخ الاحتياطي'],
      ['admins',    '👥 المديرين والصلاحيات ورابط iPad'],
      ['logs',      '📜 سجل العمليات الطرفي (Terminal)'],
      ['dashboard', '🏠 حالة هذا الجهاز والمؤشرات'],
    ],
  };

  function injectSuiteSubbars() {
    Object.keys(SUITE_TABS).forEach(function (suiteKey) {
      var tabs = SUITE_TABS[suiteKey];
      tabs.forEach(function (entry) {
        var viewId = entry[0];
        var sec = document.getElementById('view-' + viewId);
        if (!sec || sec.querySelector('.sp-suite-subbar')) return;

        var bar = document.createElement('div');
        bar.className = 'sp-suite-subbar spatial-only';
        bar.innerHTML = tabs.map(function (t) {
          var active = t[0] === viewId ? ' active' : '';
          return '<button type="button" class="sp-suite-tab' + active + '" data-sp-open="' + t[0] + '">' + t[1] + '</button>';
        }).join('');

        var winBar = sec.querySelector('.sp-injected-winbar');
        if (winBar && winBar.nextSibling) sec.insertBefore(bar, winBar.nextSibling);
        else sec.insertBefore(bar, sec.firstChild);
      });
    });
  }

  function enhanceSwitchCards() {
    // يضيف كلاس .sp-sw-active تلقائياً لأي كارت .switch-row يحتوي على مفتاح مفعّل ليضيء بإطار زمردي!
    var rows = document.querySelectorAll('.switch-row');
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i];
      var chk = row.querySelector('input[type="checkbox"]');
      if (!chk) continue;
      row.classList.toggle('sp-sw-active', Boolean(chk.checked));
      if (!chk.getAttribute('data-sp-bound')) {
        chk.setAttribute('data-sp-bound', '1');
        chk.addEventListener('change', (function (r, c) {
          return function () { r.classList.toggle('sp-sw-active', Boolean(c.checked)); };
        })(row, chk));
      }
    }

    // تحويل خانات التصفح النظيف وقفل USB في إنشاء المجموعة إلى كروت مفاتيح أنيقة
    ['newGroupEphemeral', 'newGroupUsbBlock'].forEach(function (id) {
      var inp = document.getElementById(id);
      if (inp && inp.parentElement && inp.parentElement.tagName === 'LABEL') {
        inp.parentElement.classList.add('sp-inline-checkcard');
        inp.parentElement.classList.toggle('sp-sw-active', Boolean(inp.checked));
        if (!inp.getAttribute('data-sp-cbound')) {
          inp.setAttribute('data-sp-cbound', '1');
          inp.addEventListener('change', function () {
            inp.parentElement.classList.toggle('sp-sw-active', Boolean(inp.checked));
          });
        }
      }
    });
  }

  function enhanceTerminalHeader() {
    var logsView = document.getElementById('view-logs');
    var logsBox = document.getElementById('logsBox');
    if (!logsView || !logsBox || document.getElementById('spTermBar')) return;
    var bar = document.createElement('div');
    bar.id = 'spTermBar';
    bar.className = 'sp-term-head spatial-only';
    bar.innerHTML =
      '<div class="sp-dots">' +
        '<span class="sp-dot close" data-sp-back-stage="1" title="العودة لغرفة القيادة"></span>' +
        '<span class="sp-dot split" data-sp-split-with="logs" title="تقسيم الشاشة"></span>' +
        '<span class="sp-dot max" data-sp-max-win="logs" title="تكبير النافذة"></span>' +
      '</div>' +
      '<span dir="ltr" class="mono" style="font-size:11.5px;color:#6ee7b7;font-weight:700;">elkhawaga-os://audit-console/live.log</span>' +
      '<span style="font-size:11px;color:var(--muted);">مراقبة حية</span>';
    logsBox.parentNode.insertBefore(bar, logsBox);
  }

  function mountSpatialLockScreen() {
    var modal = document.getElementById('loginModal');
    if (!modal || document.getElementById('spLockTopBar')) return;

    // 1. خلفية الهولوجرام وحلقات الرادار الفضائية خلف نافذة القفل
    var bg = document.createElement('div');
    bg.id = 'spLockBackdrop';
    bg.className = 'sp-lock-backdrop sp-lock-only';
    bg.setAttribute('aria-hidden', 'true');
    bg.innerHTML =
      '<div class="sp-lock-ring r1"></div>' +
      '<div class="sp-lock-ring r2"></div>' +
      '<div class="sp-lock-ring r3"></div>' +
      '<div class="sp-lock-sweep"></div>';
    modal.insertBefore(bg, modal.firstChild);

    // 2. شريط القفل العلوي بنمط macOS Sonoma / visionOS
    var topBar = document.createElement('header');
    topBar.id = 'spLockTopBar';
    topBar.className = 'sp-lock-topbar sp-lock-only';
    topBar.innerHTML =
      '<div class="sp-lock-tb-side">' +
        '<div class="sp-lock-os-pill">' +
          '<img src="assets/company-logo-tight.png" alt="ELKHAWAGA" onerror="this.style.display=\'none\'">' +
          '<strong dir="ltr">ELKHAWAGA OS</strong>' +
          '<span class="sp-lock-tag" dir="ltr">LOCK SCREEN</span>' +
        '</div>' +
        '<div class="sp-lock-srv ok" id="spLockSrvPill">' +
          '<span class="dot"></span>' +
          '<span id="spLockSrvTxt">🔒 اتصال مشفّر وآمن — بوابة الإدارة المعتمدة</span>' +
        '</div>' +
      '</div>' +
      '<div class="sp-lock-tb-side">' +
        '<span class="sp-lock-date-pill" id="spLockDatePill">--</span>' +
        '<button type="button" class="sp-lock-theme-pill" data-theme-toggle title="تبديل الوضع الليلي الزمردي / اللؤلؤي الفاتح">' +
          '<span>◐</span><span>المظهر</span>' +
        '</button>' +
      '</div>';
    modal.appendChild(topBar);

    // 3. الساعة الرقمية الفضائية أعلى كبسولة الدخول + ميدالية اللوجو الرسمي + شريط القدرات أسفلها
    var cardHead = modal.querySelector('.auth-card-head');
    if (cardHead && !cardHead.querySelector('.auth-company-logo-box')) {
      var logoBox = document.createElement('div');
      logoBox.className = 'auth-company-logo-box sp-lock-only';
      logoBox.innerHTML = '<img src="assets/company-logo-tight.png" alt="ELKHAWAGA Logo">';
      cardHead.insertBefore(logoBox, cardHead.firstChild);
    }

    var formSide = modal.querySelector('.auth-form-side');
    var form = document.getElementById('loginForm');
    if (formSide && form) {
      var hero = document.createElement('div');
      hero.id = 'spLockClockHero';
      hero.className = 'sp-lock-clock-hero sp-lock-only';
      hero.innerHTML =
        '<div class="sp-lock-big-time" id="spLockBigClock" dir="ltr">--:--</div>' +
        '<div class="sp-lock-hero-sub">منظومة الإدارة المركزية وحماية بيانات المؤسسة · <strong>شركة الخواجة</strong></div>';
      formSide.insertBefore(hero, form);

      var dock = document.createElement('div');
      dock.id = 'spLockDockBar';
      dock.className = 'sp-lock-dockbar sp-lock-only';
      dock.innerHTML =
        '<div class="sp-lock-cap"><span>🛡️</span><strong>تحكم لحظي بالإنترنت وUSB والأقسام</strong></div>' +
        '<div class="sp-lock-cap"><span>📁</span><strong>درع حماية الملفات (DLP) والأرشفة</strong></div>' +
        '<div class="sp-lock-cap"><span>📹</span><strong>غرفة عمليات موحّدة (الشبكة · الكاميرات · البصمة)</strong></div>';
      formSide.appendChild(dock);
    }

    syncSpatialLockClock();
  }

  function syncSpatialLockClock() {
    var now = new Date();
    var clk = document.getElementById('spLockBigClock');
    if (clk) {
      clk.textContent = now.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });
    }
    var dt = document.getElementById('spLockDatePill');
    if (dt) {
      try {
        dt.textContent = now.toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
      } catch (e) {
        dt.textContent = now.toDateString();
      }
    }
    var origSrv = document.getElementById('authServerStatus');
    var lockSrv = document.getElementById('spLockSrvPill');
    var lockTxt = document.getElementById('spLockSrvTxt');
    if (origSrv && lockSrv && lockTxt) {
      lockSrv.classList.toggle('ok', origSrv.classList.contains('ok'));
      var t = origSrv.textContent.trim();
      if (t) lockTxt.textContent = t;
    }
  }

  function boot() {
    mountSpatialLockScreen();
    injectSuiteSubbars();
    enhanceSwitchCards();
    enhanceTerminalHeader();
    setInterval(function () {
      if (isExec() && document.visibilityState !== 'hidden') {
        enhanceSwitchCards();
        syncSpatialLockClock();
      }
    }, 1800);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();

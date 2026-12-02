/* ==========================================================================
   ELKHAWAGA SPATIAL DESKTOP OS ENGINE (v3.0 — Architecture #1)
   يعمل حصرياً فوق html[data-ui-skin="executive"] دون تعديل أو تعطيل أي كود أصلي.
   يقدّم:
   1) شريط حالة علوي بنمط macOS/visionOS + ساعة حية + مؤشرات فورية
   2) كبسولة أوامر وبحث لحظي Spotlight (Ctrl+K) عبر الأجهزة والفروع والكاميرات
   3) غرفة القيادة الفضائية بـ 3 نوافذ متجاورة (البث الحي CCTV + مصفوفة الأجهزة + رادار الشبكة وUSB)
   4) نوافذ زجاجية كاملة لكافة الـ 13 قسماً مع دعم تقسيم الشاشة لنافذتين معاً (Split View)
   5) شريط Dock زجاجي سفلي ثلاثي الأبعاد بتأثير التكبير عند مرور الماوس
   ========================================================================== */
(function () {
  if (typeof Node !== 'undefined' && Node.prototype && !Node.prototype.closest) {
    Node.prototype.closest = function (sel) {
      var el = this.nodeType === 1 ? this : this.parentElement;
      return el && el.closest ? el.closest(sel) : null;
    };
  }
  if (window.__ITK_SPATIAL_OS_LOADED__) return;
  window.__ITK_SPATIAL_OS_LOADED__ = true;

  var state = {
    mode: 'stage', // 'stage' | 'window' | 'split'
    primaryView: 'devices',
    secondaryView: 'cameras',
    podFilter: 'all',
    devices: [],
    groups: [],
    dvrs: [],
    bioOnline: 0,
    bioTotal: 0,
    allowedCount: 0,
    blockedCount: 0,
    cctvTick: 0,
  };

  function esc(s) {
    var d = document.createElement('div');
    d.textContent = s == null ? '' : String(s);
    return d.innerHTML;
  }

  function isExecutive() {
    return document.documentElement.getAttribute('data-ui-skin') === 'executive';
  }

  function isAuthed() {
    return document.body && !document.body.classList.contains('auth-locked');
  }

  function getApi() {
    return window.electronAPI || null;
  }

  function getToken() {
    var api = getApi();
    if (api && typeof api.getAuthToken === 'function') {
      var t = api.getAuthToken();
      if (t) return t;
    }
    try {
      return sessionStorage.getItem('ibp_auth_token') || localStorage.getItem('ibp_auth_token') || '';
    } catch (e) {
      return '';
    }
  }

  var VIEW_META = {
    dashboard: { title: '🏠 التحكم السريع وحالة السيرفر', dock: 'sys' },
    devices: { title: '🖥️ إدارة الأجهزة والتحكم بالإنترنت وUSB', dock: 'devices' },
    cameras: { title: '📹 غرفة عمليات كاميرات الفروع (Dahua CCTV)', dock: 'cctv' },
    biometrics: { title: '👆 بوابة البصمة والحضور والانصراف', dock: 'bio' },
    groups: { title: '🏢 مجموعات الأقسام والفروع وصلاحياتها', dock: 'shield' },
    sites: { title: '🌐 جدار الحماية وقوائم المواقع المسموحة والمحظورة', dock: 'shield' },
    alerts: { title: '🚨 مركز التنبيهات الأمنية وحماية البيانات (DLP)', dock: 'shield' },
    relay: { title: '☁️ الربط السحابي للأجهزة خارج الشبكة (Relay)', dock: 'relay' },
    wabot: { title: '💬 بوت واتساب الذكي والإشعارات الفورية', dock: 'wa' },
    archive: { title: '📁 أرشيف الملفات المرفوعة والنسخ طبق الأصل', dock: 'arch' },
    settings: { title: '⚙️ إعدادات المنظومة والنسخ الاحتياطي التلقائي', dock: 'sys' },
    admins: { title: '👥 إدارة المديرين والصلاحيات ورابط الـ iPad', dock: 'sys' },
    logs: { title: '📜 سجل العمليات والأحداث التفصيلي', dock: 'sys' },
  };

  var DOCK_SVG = {
    stage: '<svg viewBox="0 0 24 24"><rect x="3" y="3" width="8" height="8" rx="2"/><rect x="13" y="3" width="8" height="8" rx="2"/><rect x="3" y="13" width="8" height="8" rx="2"/><circle cx="17" cy="17" r="4"/></svg>',
    devices: '<svg viewBox="0 0 24 24"><rect x="2" y="4" width="15" height="11" rx="2"/><path d="M6 19h7M9.5 15v4"/><rect x="18" y="9" width="4" height="10" rx="1"/></svg>',
    relay: '<svg viewBox="0 0 24 24"><path d="M17.5 19H7a5 5 0 01-.5-9.97A6.5 6.5 0 0119 10.5a4.25 4.25 0 01-1.5 8.5z"/></svg>',
    cctv: '<svg viewBox="0 0 24 24"><path d="M23 7l-6 4.5 6 4.5V7z"/><rect x="2" y="6" width="15" height="11" rx="2.5"/><circle cx="9.5" cy="11.5" r="2.2"/></svg>',
    bio: '<svg viewBox="0 0 24 24"><path d="M12 10a2 2 0 00-2 2c0 2.4-.7 4.7-2 6.7M14 12c0 2.8-.9 5.5-2.5 7.8M8.2 7.8A6 6 0 0118 12c0 2.1-.4 4.1-1.2 6M5 15a9 9 0 0114-7.5"/></svg>',
    shield: '<svg viewBox="0 0 24 24"><path d="M12 2l8 3.6v5.8c0 5.3-3.4 9.7-8 11.4-4.6-1.7-8-6.1-8-11.4V5.6L12 2z"/><rect x="9" y="11" width="6" height="5" rx="1"/><path d="M10 11V9a2 2 0 014 0v2"/></svg>',
    wa: '<svg viewBox="0 0 24 24"><path d="M20.5 11.5a8.5 8.5 0 01-12.6 7.5L3 20.5l1.6-4.7A8.5 8.5 0 1120.5 11.5z"/><path d="M9.5 9c.3-.5.7-.5 1-.3l1 1.4c.2.3.1.6-.1.9l-.5.5c.6 1.1 1.5 1.9 2.6 2.5l.5-.5c.3-.2.6-.3.9-.1l1.4 1c.2.3.2.7-.3 1-.8.6-2 .7-3.2.2-2.2-.9-4-2.7-4.9-4.9-.5-1.2-.4-2.4.2-3.2z"/></svg>',
    arch: '<svg viewBox="0 0 24 24"><path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V6a2 2 0 012-2h5l2 2.5h9a2 2 0 012 2V19z"/><path d="M9 13h6"/></svg>',
    sys: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09a1.65 1.65 0 00-1-1.51 1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 110-4h.09a1.65 1.65 0 001.51-1 1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06a1.65 1.65 0 001.82.33h.08a1.65 1.65 0 001-1.51V3a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82v.08a1.65 1.65 0 001.51 1H21a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z"/></svg>',
  };

  /* ── بناء هيكل النظام الفضائي ── */
  function mountSpatialShell() {
    if (document.getElementById('spTopMenuBar')) return;
    var main = document.querySelector('.main');
    if (!main) return;

    // 1. الشريط العلوي macOS Menu Bar (مدمج به لوجو الشركة الواضح + كبسولة البحث الفوري)
    var mb = document.createElement('header');
    mb.id = 'spTopMenuBar';
    mb.className = 'sp-menubar spatial-only';
    mb.innerHTML =
      '<div class="sp-mb-right">' +
        '<div class="sp-os-brand" id="spHomeBrandBtn" title="العودة إلى غرفة القيادة الفضائية (3 نوافذ) — تصميم وتطوير: م. أحمد وهبة (Eng. Ahmed Wahba)">' +
          '<img src="assets/company-logo-tight.png" alt="ELKHAWAGA" onerror="this.style.display=\'none\'">' +
          '<div style="display:flex;flex-direction:column;line-height:1.12;gap:1px;">' +
            '<strong dir="ltr" style="font-size:12.5px;">ELKHAWAGA OS</strong>' +
            '<span class="sp-dev-sig-sub" dir="ltr">Eng. Ahmed Wahba</span>' +
          '</div>' +
        '</div>' +
        '<div class="sp-spotlight-bar" id="spSpotlightBar">' +
          '<span class="sp-spot-icon">🔍</span>' +
          '<input type="search" id="spSpotlightInput" placeholder="بحث فوري عن جهاز، فرع، كاميرا، أو قسم..." autocomplete="off">' +
          '<span class="sp-spot-kbd" dir="ltr">⌘K</span>' +
        '</div>' +
        '<button type="button" class="sp-mb-pill" id="spStagePresetBtn" title="عرض النوافذ الثلاث معاً (الكاميرات + الأجهزة + الرادار)">⊞ غرفة القيادة</button>' +
        '<button type="button" class="sp-mb-pill" id="spDockMenuBtn" title="إظهار / إخفاء شريط الأقسام السفلي (سريع للآيباد واللمس)">🧭 الأقسام</button>' +
        '<button type="button" class="sp-mb-pill sp-mb-hide-sm" id="spSplitPresetBtn" title="فتح الكاميرات والأجهزة معاً جنباً إلى جنب">◫ تقسيم الشاشة</button>' +
        '<button type="button" class="sp-mb-pill sp-scoped-only active" id="spScopedCctvPill" data-sp-open="cameras" style="display:none;">📹 الكاميرات والتسجيلات</button>' +
        '<button type="button" class="sp-mb-pill sp-scoped-only" id="spScopedBioPill" data-sp-open="biometrics" style="display:none;">👆 الحضور والانصراف (البصمة)</button>' +
      '</div>' +
      '<div class="sp-mb-left">' +
        '<button type="button" class="sp-mb-pill ok" id="spSrvPill" title="حالة الاتصال بالسيرفر — اضغط للفحص">● متصل</button>' +
        '<button type="button" class="sp-mb-pill ok sp-mb-hide-sm" id="spOnlinePill" title="الأجهزة المتصلة حالياً"><span id="spOnlineCnt">0</span> متصل</button>' +
        '<button type="button" class="sp-mb-pill danger sp-mb-hide-sm" id="spBlockedPill" title="الأجهزة المقفول عنها الإنترنت"><span id="spBlockedCnt">0</span> مقفول</button>' +
        '<button type="button" class="sp-mb-pill" id="spAlertsPill" title="التنبيهات الأمنية ومحاولات المواقع المحظورة">🔔 <span id="spAlertsCnt">0</span></button>' +
        '<button type="button" class="sp-mb-pill" data-theme-toggle title="تبديل الوضع الليلي / اللؤلؤي الفاتح">◐</button>' +
        '<button type="button" class="sp-mb-pill gold" id="spSuperSkinBtn" style="display:none;" title="خاص بالسوبر أدمن: التبديل بين النظام الفضائي والنظام الكلاسيكي للجميع">✨ الفضائي ⇄ الأصلي</button>' +
        '<span class="sp-mb-pill sp-mb-hide-sm" id="spAdminRolePill" dir="ltr">ADMIN</span>' +
        '<button type="button" class="sp-mb-pill" id="spLogoutBtn" style="display:none;" title="قفل الشاشة وتسجيل الخروج">🔒 قفل</button>' +
        '<span class="sp-clock" id="spLiveClock" dir="ltr">--:--</span>' +
      '</div>';
    document.body.appendChild(mb);

    var spotRes = document.createElement('div');
    spotRes.id = 'spSpotlightResults';
    spotRes.className = 'sp-spot-results spatial-only';
    document.body.appendChild(spotRes);

    // 3. غرفة القيادة الفضائية (3 نوافذ زجاجية متجاورة مطابقة للنموذج 1)
    var stage = document.createElement('section');
    stage.id = 'spCommandStage';
    stage.className = 'sp-command-stage spatial-only';
    stage.innerHTML =
      /* النافذة اليمنى: البث المباشر للفروع CCTV */
      '<div class="sp-window">' +
      '<div class="sp-win-head">' +
      '<div class="sp-win-title">📹 البث المباشر للفروع - CCTV</div>' +
      '<div class="sp-win-actions">' +
      '<button type="button" class="sp-win-btn" data-sp-open="cameras">غرفة الكاميرات ↗</button>' +
      '<div class="sp-dots">' +
      '<button type="button" class="sp-dot max" data-sp-open="cameras" title="تكبير غرفة الكاميرات"></button>' +
      '<button type="button" class="sp-dot split" id="spCctvSplitBtn" title="فتح الكاميرات بجانب الأجهزة"></button>' +
      '</div>' +
      '</div>' +
      '</div>' +
      '<div class="sp-win-body">' +
      '<div class="sp-cctv-grid" id="spStageCctvGrid"></div>' +
      '</div>' +
      '</div>' +

      /* النافذة الوسطى: إدارة الأجهزة الذكية */
      '<div class="sp-window">' +
      '<div class="sp-win-head">' +
      '<div class="sp-win-title">🖥️ إدارة الأجهزة الذكية</div>' +
      '<div class="sp-win-actions">' +
      '<button type="button" class="sp-win-btn" id="spQuickBlockAllBtn" style="border-color:rgba(239,68,68,0.45);color:#fca5a5;">🔒 قفل الكل</button>' +
      '<button type="button" class="sp-win-btn" id="spQuickUnblockAllBtn" style="border-color:rgba(16,185,129,0.45);color:#6ee7b7;">🔓 فتح الكل</button>' +
      '<button type="button" class="sp-win-btn" data-sp-open="devices">كل التفاصيل ↗</button>' +
      '<div class="sp-dots">' +
      '<button type="button" class="sp-dot max" data-sp-open="devices" title="تكبير نافذة الأجهزة"></button>' +
      '</div>' +
      '</div>' +
      '</div>' +
      '<div class="sp-win-body">' +
      '<div class="sp-devices-topstrip">' +
      '<div class="sp-pod-filters" id="spPodFilters">' +
      '<button type="button" class="sp-pod-chip active" data-pod-f="all">الكل</button>' +
      '<button type="button" class="sp-pod-chip" data-pod-f="online">متصل</button>' +
      '<button type="button" class="sp-pod-chip" data-pod-f="blocked">مقفول</button>' +
      '<button type="button" class="sp-pod-chip" data-pod-f="usb">USB محمي</button>' +
      '</div>' +
      '<span class="sp-mat-stats-badge" id="spMatStatsTxt">جاري مزامنة الأجهزة...</span>' +
      '</div>' +
      '<div class="sp-pods-matrix" id="spPodsMatrix"></div>' +
      '</div>' +
      '</div>' +

      /* النافذة اليسرى: رادار الشبكة وأمن USB & DLP */
      '<div class="sp-window">' +
      '<div class="sp-win-head">' +
      '<div class="sp-win-title">🛡️ رادار الشبكة وأمن USB</div>' +
      '<div class="sp-win-actions">' +
      '<button type="button" class="sp-win-btn" data-sp-open="sites">السياسات ↗</button>' +
      '</div>' +
      '</div>' +
      '<div class="sp-win-body">' +
      '<div class="sp-radar-wrap">' +
      '<div class="sp-radar-circle" id="spRadarCircle">' +
      '<div class="sp-radar-ring r1"></div>' +
      '<div class="sp-radar-ring r2"></div>' +
      '<div class="sp-radar-cross-h"></div>' +
      '<div class="sp-radar-cross-v"></div>' +
      '<div class="sp-radar-sweep"></div>' +
      '<div id="spRadarBlips"></div>' +
      '</div>' +
      '</div>' +
      '<div class="sp-sec-strips">' +
      '<button type="button" class="sp-sec-strip" data-sp-open="devices">' +
      '<span>🔌 منافذ USB محمية</span>' +
      '<span class="sp-sec-dots" id="spStripUsb"><i style="background:#34d399"></i><i style="background:#D9A05B"></i> نشط</span>' +
      '</button>' +
      '<button type="button" class="sp-sec-strip" data-sp-open="sites">' +
      '<span>🛡️ جدار الحماية والمواقع</span>' +
      '<span class="sp-sec-dots" id="spStripFirewall"><i style="background:#34d399"></i> نشط</span>' +
      '</button>' +
      '<button type="button" class="sp-sec-strip" data-sp-open="biometrics">' +
      '<span>👆 بوابة البصمة والحضور</span>' +
      '<span class="sp-sec-dots" id="spStripBio"><i style="background:#34d399"></i> مراقبة حية</span>' +
      '</button>' +
      '<button type="button" class="sp-sec-strip" data-sp-open="archive">' +
      '<span>📁 درع أرشفة الملفات (DLP)</span>' +
      '<span class="sp-sec-dots"><i style="background:#EAC089"></i> محمي</span>' +
      '</button>' +
      '</div>' +
      '</div>' +
      '</div>';

    main.insertBefore(stage, main.firstChild);

    // 4. حقن شريط نافذة زجاجي بأزرار macOS أعلى كل قسم أصلي
    var allViews = main.querySelectorAll(':scope > section.view');
    for (var vi = 0; vi < allViews.length; vi++) {
      var sec = allViews[vi];
      var vId = (sec.id || '').replace(/^view-/, '');
      if (!vId || sec.querySelector('.sp-injected-winbar')) continue;
      var meta = VIEW_META[vId] || { title: vId };
      var wb = document.createElement('div');
      wb.className = 'sp-injected-winbar spatial-only';
      wb.innerHTML =
        '<div class="sp-win-title">' + esc(meta.title) + '</div>' +
        '<div class="sp-win-actions">' +
        '<button type="button" class="sp-win-btn" data-sp-split-with="' + esc(vId) + '" title="تقسيم الشاشة لفتح نافذة ثانية بجانب هذه النافذة">◫ تقسيم الشاشة</button>' +
        '<button type="button" class="sp-win-btn" data-sp-back-stage="1">⊞ العودة لغرفة القيادة</button>' +
        '<div class="sp-dots">' +
        '<button type="button" class="sp-dot max" data-sp-max-win="' + esc(vId) + '" title="ملء النافذة"></button>' +
        '<button type="button" class="sp-dot split" data-sp-split-with="' + esc(vId) + '" title="تقسيم الشاشة نافذتين"></button>' +
        '<button type="button" class="sp-dot close" data-sp-back-stage="1" title="إغلاق والعودة لغرفة القيادة"></button>' +
        '</div>' +
        '</div>';
      sec.insertBefore(wb, sec.firstChild);
    }

    // 5. شريط الـ Dock الزجاجي السفلي المكبّر + القوائم المنبثقة السريعة
    var pop = document.createElement('div');
    pop.id = 'spDockPopover';
    pop.className = 'sp-dock-popover spatial-only';
    document.body.appendChild(pop);

    var dockWrap = document.createElement('nav');
    dockWrap.id = 'spBottomDock';
    dockWrap.className = 'sp-dock-wrap spatial-only';
    dockWrap.innerHTML =
      '<div class="sp-dock" id="spDockTrack">' +
      dockBtnHtml('stage', 'c-stage', DOCK_SVG.stage, 'غرفة القيادة', 'stage') +
      '<div class="sp-dock-sep"></div>' +
      dockBtnHtml('devices', 'c-devices', DOCK_SVG.devices, 'الأجهزة', 'view:devices', 'spDockDevBadge') +
      dockBtnHtml('relay', 'c-relay', DOCK_SVG.relay, 'السحابي', 'view:relay', 'spDockRelayBadge') +
      dockBtnHtml('cctv', 'c-cctv', DOCK_SVG.cctv, 'الكاميرات', 'view:cameras') +
      dockBtnHtml('bio', 'c-bio', DOCK_SVG.bio, 'البصمة', 'view:biometrics') +
      dockBtnHtml('shield', 'c-shield', DOCK_SVG.shield, 'درع الحماية', 'pop:shield', 'spDockAlertBadge') +
      dockBtnHtml('wa', 'c-wa', DOCK_SVG.wa, 'بوت واتساب', 'view:wabot') +
      dockBtnHtml('arch', 'c-arch', DOCK_SVG.arch, 'الأرشيف', 'view:archive') +
      '<div class="sp-dock-sep"></div>' +
      dockBtnHtml('sys', 'c-sys', DOCK_SVG.sys, 'النظام', 'pop:sys') +
      '</div>';
    document.body.appendChild(dockWrap);

    var dockSensor = document.createElement('div');
    dockSensor.id = 'spDockSensor';
    dockSensor.className = 'sp-dock-sensor spatial-only';
    dockSensor.innerHTML = '<span class="sp-dock-sensor-pill" title="مرّر الماوس أو اضغط لإظهار شريط الأقسام"></span>';
    document.body.appendChild(dockSensor);

    document.body.setAttribute('data-sp-mode', 'stage');
    bindSpatialEvents();
    updateClock();
    syncBadgesFromLegacyUi();
    refreshStageData();
  }

  function dockBtnHtml(key, colorCls, svg, label, action, badgeId) {
    return (
      '<button type="button" class="sp-dock-item' + (key === 'stage' ? ' active' : '') + '" data-dock-key="' + key + '" data-dock-act="' + action + '">' +
      '<div class="sp-dock-ico ' + colorCls + '">' +
      svg +
      (badgeId ? '<span class="sp-dock-badge" id="' + badgeId + '" style="display:none;">0</span>' : '') +
      '</div>' +
      '<span class="sp-dock-lbl">' + label + '</span>' +
      '<span class="sp-dock-dot"></span>' +
      '</button>'
    );
  }

  function isScopedRoleActive() {
    if (document.body && document.body.classList.contains('scoped-branch-role')) return true;
    var r = String(window.currentAdminRole || '').trim().toLowerCase();
    return r === 'branch_manager' || r === 'area_manager' || r === 'sales_manager';
  }

  /* ── إدارة النوافذ والتنقل دون كسر أي وظيفة أصلية ── */
  function openSpatialStage() {
    if (isScopedRoleActive()) {
      openSpatialWindow('cameras');
      return;
    }
    closePopovers();
    state.mode = 'stage';
    document.body.setAttribute('data-sp-mode', 'stage');
    clearSecondaryViews();
    highlightDock('stage');
    refreshStageData();
  }

  function clearSecondaryViews() {
    var secs = document.querySelectorAll('.main > section.view.sp-secondary-active');
    for (var i = 0; i < secs.length; i++) secs[i].classList.remove('sp-secondary-active');
  }

  var _inNativeTrigger = false;
  function triggerNativeViewLoad(viewName) {
    var navBtn = document.querySelector('.sidebar .nav-item[data-view="' + viewName + '"]');
    if (navBtn) {
      _inNativeTrigger = true;
      try { navBtn.click(); } finally { _inNativeTrigger = false; }
    }
  }

  function openSpatialWindow(viewName) {
    if (isScopedRoleActive() && viewName !== 'cameras' && viewName !== 'biometrics') {
      viewName = 'cameras';
    }
    closePopovers();
    clearSecondaryViews();
    stopStageLivePlayers();
    document.body.classList.remove('sp-dock-peek');
    state.mode = 'window';
    state.primaryView = viewName;
    document.body.setAttribute('data-sp-mode', 'window');
    triggerNativeViewLoad(viewName);
    var meta = VIEW_META[viewName];
    highlightDock(meta ? meta.dock : 'stage');
    var cPill = document.getElementById('spScopedCctvPill');
    var bPill = document.getElementById('spScopedBioPill');
    if (cPill) cPill.classList.toggle('active', viewName === 'cameras');
    if (bPill) bPill.classList.toggle('active', viewName === 'biometrics');
  }

  window.openSpatialWindow = openSpatialWindow;
  window.itkOpenScopedCamerasPortal = function () {
    openSpatialWindow('cameras');
  };

  function openSpatialSplit(primaryView, secondaryView) {
    closePopovers();
    clearSecondaryViews();
    stopStageLivePlayers();
    document.body.classList.remove('sp-dock-peek');
    state.mode = 'split';
    var vA = primaryView || 'devices';
    var vB = secondaryView || (vA === 'cameras' ? 'devices' : 'cameras');
    // إذا كانت الكاميرات إحدى النافذتين نجعلها دائماً النافذة النشطة الثانية حتى لا يُوقف محرك الـ CCTV البث المباشر!
    if (vB === 'cameras' && vA !== 'cameras') {
      state.primaryView = 'cameras';
      state.secondaryView = vA;
    } else {
      state.primaryView = vA;
      state.secondaryView = vB;
    }
    document.body.setAttribute('data-sp-mode', 'split');
    triggerNativeViewLoad(state.secondaryView);
    setTimeout(function () {
      triggerNativeViewLoad(state.primaryView);
      var secEl = document.getElementById('view-' + state.secondaryView);
      if (secEl) secEl.classList.add('sp-secondary-active');
    }, 60);
    var meta = VIEW_META[vA];
    highlightDock(meta ? meta.dock : 'devices');
  }

  function highlightDock(dockKey) {
    var items = document.querySelectorAll('#spDockTrack .sp-dock-item');
    for (var i = 0; i < items.length; i++) {
      items[i].classList.toggle('active', items[i].getAttribute('data-dock-key') === dockKey);
    }
  }

  function showDockPopover(kind) {
    var pop = document.getElementById('spDockPopover');
    if (!pop) return;
    if (pop.classList.contains('open') && pop.getAttribute('data-kind') === kind) {
      pop.classList.remove('open');
      return;
    }
    pop.setAttribute('data-kind', kind);
    var list = kind === 'shield'
      ? [
        ['sites', '🌐 المواقع المسموحة والمحظورة'],
        ['groups', '🏢 مجموعات الأقسام والفروع'],
        ['alerts', '🚨 التنبيهات الأمنية وDLP'],
        ['relay', '☁️ أجهزة الـ Relay السحابية'],
      ]
      : [
        ['settings', '⚙️ الإعدادات والنسخ الاحتياطي'],
        ['admins', '👥 إدارة المديرين ورابط iPad'],
        ['logs', '📜 سجل العمليات التفصيلي'],
        ['dashboard', '🏠 حالة هذا الجهاز والمؤشرات'],
      ];
    pop.innerHTML = list.map(function (it) {
      return '<button type="button" class="sp-win-btn" style="height:32px;padding:0 14px;font-size:12.5px;" data-sp-open="' + it[0] + '">' + it[1] + '</button>';
    }).join('');
    pop.classList.add('open');
  }

  function closePopovers() {
    var pop = document.getElementById('spDockPopover');
    if (pop) pop.classList.remove('open');
    var sr = document.getElementById('spSpotlightResults');
    if (sr) sr.classList.remove('open');
  }

  /* ── تحديث بيانات غرفة القيادة الفضائية (الكاميرات + المصفوفة + الرادار) ── */
  async function refreshStageData() {
    if (!isExecutive() || !isAuthed()) return;
    if (isScopedRoleActive()) {
      if (state.mode === 'stage') openSpatialWindow('cameras');
      return;
    }
    var api = getApi();
    if (!api) return;

    try {
      var grRes = api.getRelayGroups ? await api.getRelayGroups().catch(function () { return null; }) : null;
      if (grRes && Array.isArray(grRes.groups)) state.groups = grRes.groups;
      else if (Array.isArray(grRes)) state.groups = grRes;
    } catch (e) { }

    try {
      var lan = api.getDevices ? await api.getDevices().catch(function () { return []; }) : [];
      var relRaw = api.getRelayDevices ? await api.getRelayDevices().catch(function () { return []; }) : [];
      var rel = Array.isArray(relRaw) ? relRaw : ((relRaw && relRaw.devices) || []);
      var merged = [];
      var seen = {};
      if (Array.isArray(rel)) {
        for (var ri = 0; ri < rel.length; ri++) {
          var rd = Object.assign({}, rel[ri], { _transport: 'relay' });
          seen[rd.device_id] = true;
          merged.push(rd);
        }
      }
      if (Array.isArray(lan)) {
        for (var li = 0; li < lan.length; li++) {
          var ld = Object.assign({}, lan[li], { _transport: 'lan' });
          if (!seen[ld.device_id]) {
            seen[ld.device_id] = true;
            merged.push(ld);
          }
        }
      }
      state.devices = merged;
      state.relayCount = Array.isArray(rel) ? rel.length : 0;
    } catch (e) { }

    try {
      if (api.cctvListDvrs) {
        var cRes = await api.cctvListDvrs().catch(function () { return null; });
        var dvrs = (cRes && Array.isArray(cRes.dvrs)) ? cRes.dvrs : (Array.isArray(cRes) ? cRes : []);
        state.dvrs = dvrs.filter(function (d) { return d && d.enabled !== false; });
      }
    } catch (e) { }

    renderStageCctv();
    renderStagePods();
    renderStageRadar();
  }

  var stageCctvPlayers = [];
  var stageCctvSig = '';

  function resolveRelayOrigin() {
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

  function stopStageLivePlayers() {
    for (var i = 0; i < stageCctvPlayers.length; i++) {
      try { stageCctvPlayers[i].stop(); } catch (e) { }
    }
    stageCctvPlayers = [];
    stageCctvSig = '';
    var grid = document.getElementById('spStageCctvGrid');
    if (grid) {
      var imgs = grid.querySelectorAll('img');
      for (var j = 0; j < imgs.length; j++) {
        try { imgs[j].removeAttribute('src'); } catch (e2) { }
      }
    }
  }

  function createStageLiveTilePlayer(cell, slot) {
    var vid = cell.querySelector('video.sp-cctv-vid');
    var img = cell.querySelector('img[data-sp-cam]');
    var ph = cell.querySelector('.sp-cctv-placeholder');
    var badge = cell.querySelector('.sp-cctv-live');
    var stopped = false;
    var abortCtrl = null;
    var mediaSource = null;
    var msUrl = '';
    var retryTm = null;

    function cleanupMse() {
      if (abortCtrl) {
        try { abortCtrl.abort(); } catch (e) { }
        abortCtrl = null;
      }
      if (vid) {
        try { vid.pause(); vid.removeAttribute('src'); vid.load(); } catch (e) { }
      }
      if (msUrl) {
        try { URL.revokeObjectURL(msUrl); } catch (e) { }
        msUrl = '';
      }
      mediaSource = null;
    }

    async function startMse(mode) {
      var MseCtor = (typeof window !== 'undefined') ? (window.MediaSource || window.ManagedMediaSource || null) : null;
      if (stopped || !vid) return;
      if (!MseCtor) {
        if (vid.canPlayType && vid.canPlayType('application/vnd.apple.mpegurl')) {
          var hTok = getToken();
          var hBase = resolveRelayOrigin();
          vid.src = hBase + '/api/cctv/hls/' + encodeURIComponent(slot.dvrId) + '/' + encodeURIComponent(slot.channel) + '/sub/index.m3u8' + (hTok ? ('?token=' + encodeURIComponent(hTok)) : '');
          vid.style.display = 'block';
          if (img) img.style.display = 'none';
          vid.play().catch(function () {});
        }
        return;
      }
      cleanupMse();
      abortCtrl = new AbortController();
      var tok = getToken();
      var base = resolveRelayOrigin();
      var qs = 'dvr_id=' + encodeURIComponent(slot.dvrId) +
        '&channel=' + encodeURIComponent(slot.channel) +
        '&hd=0&mode=' + encodeURIComponent(mode || 'copy') +
        '&_t=' + Date.now() +
        (tok ? '&token=' + encodeURIComponent(tok) : '');

      var connTm = setTimeout(function () {
        if (abortCtrl) { try { abortCtrl.abort(); } catch (e) { } }
      }, 12000);

      try {
        var resp = await fetch(base + '/api/cctv/mse?' + qs, {
          method: 'GET',
          headers: tok ? { Authorization: 'Bearer ' + tok } : {},
          signal: abortCtrl.signal,
        });
        clearTimeout(connTm);
        if (!resp.ok || !resp.body) throw new Error('HTTP ' + resp.status);

        var detectedCodec = resp.headers.get('X-Video-Codec') || 'H.264';
        var detectedMime = resp.headers.get('X-Codec-Mime') || 'video/mp4; codecs="avc1.640020"';
        var mimeOk = false;
        try { mimeOk = Boolean(MseCtor.isTypeSupported && MseCtor.isTypeSupported(detectedMime)); } catch (e) {}
        if (
          mode === 'copy' &&
          (!mimeOk ||
            detectedMime.indexOf('hev1') !== -1 ||
            detectedMime.indexOf('hvc1') !== -1 ||
            detectedCodec.indexOf('H.265') !== -1 ||
            detectedCodec.indexOf('HEVC') !== -1)
        ) {
          cleanupMse();
          return startMse('h264');
        }

        mediaSource = new MseCtor();
        msUrl = URL.createObjectURL(mediaSource);
        try { vid.playsInline = true; vid.disableRemotePlayback = true; vid.setAttribute('disableremoteplayback', ''); } catch (e) {}
        vid.src = msUrl;

        await new Promise(function (resolve, reject) {
          var tm = setTimeout(function () { reject(new Error('sourceopen timeout')); }, 3000);
          mediaSource.addEventListener('sourceopen', function () {
            clearTimeout(tm);
            resolve();
          }, { once: true });
        });
        if (stopped) return;

        var sb = mediaSource.addSourceBuffer(detectedMime);
        sb.mode = 'segments';
        var queue = [];
        var appending = false;
        var playing = false;

        function pump() {
          if (stopped || !sb || !mediaSource || mediaSource.readyState !== 'open') return;
          if (appending || sb.updating || !queue.length) return;
          appending = true;
          var chunk;
          if (queue.length === 1) {
            chunk = queue.shift();
          } else {
            var total = 0;
            for (var i = 0; i < queue.length; i++) total += queue[i].byteLength;
            chunk = new Uint8Array(total);
            var off = 0;
            while (queue.length) {
              var p = queue.shift();
              chunk.set(p, off);
              off += p.byteLength;
            }
          }
          try {
            sb.appendBuffer(chunk);
          } catch (err) {
            appending = false;
            try {
              if (vid.currentTime > 4 && !sb.updating) sb.remove(0, vid.currentTime - 2);
            } catch (e2) { }
          }
        }

        sb.addEventListener('updateend', function () {
          appending = false;
          if (!playing && vid.readyState >= 2 && vid.videoWidth > 0) {
            playing = true;
            try {
              if (vid.buffered && vid.buffered.length > 0) {
                var bi = vid.buffered.length - 1;
                var bEnd = vid.buffered.end(bi);
                var bStart = vid.buffered.start(bi);
                if (bEnd - bStart > 0.9) vid.currentTime = Math.max(bStart, bEnd - 0.35);
              }
            } catch (e3) { }
            vid.style.display = 'block';
            if (img) img.style.display = 'none';
            if (ph) ph.style.display = 'none';
            if (badge) badge.textContent = 'LIVE · MSE';
            vid.play().catch(function () { });
          }
          try {
            if (sb && !sb.updating && vid.buffered && vid.buffered.length > 0) {
              var s0 = vid.buffered.start(0);
              if (vid.currentTime - s0 > 16) {
                sb.remove(s0, vid.currentTime - 3);
                return;
              }
            }
          } catch (e4) { }
          pump();
        });

        var reader = resp.body.getReader();
        while (!stopped) {
          var r = await reader.read();
          if (r.done || stopped) break;
          if (r.value && r.value.byteLength > 0) {
            queue.push(r.value);
            pump();
          }
        }
      } catch (err) {
        clearTimeout(connTm);
      }

      if (!stopped) {
        cleanupMse();
        retryTm = setTimeout(function () {
          if (!stopped && isExecutive() && isAuthed() && state.mode === 'stage' && !document.hidden) {
            startMse('copy');
          }
        }, 4500);
      }
    }

    startMse('copy');

    return {
      stop: function () {
        stopped = true;
        if (retryTm) clearTimeout(retryTm);
        cleanupMse();
      },
    };
  }

  function renderStageCctv() {
    var grid = document.getElementById('spStageCctvGrid');
    if (!grid) return;
    if (state.mode !== 'stage' || document.hidden || !isExecutive() || !isAuthed()) {
      stopStageLivePlayers();
      return;
    }

    var tok = getToken();
    var base = resolveRelayOrigin();
    var slots = [];
    for (var d = 0; d < state.dvrs.length && slots.length < 4; d++) {
      var dvr = state.dvrs[d];
      var maxCh = Math.min(Number(dvr.channels_count || dvr.channels || 4), 8);
      var offChs = (dvr.health && Array.isArray(dvr.health.offline_channels)) ? dvr.health.offline_channels : [];
      var hidChs = Array.isArray(dvr.hidden_channels) ? dvr.hidden_channels : [];
      var isOct = /october|أكتوبر|اكتوبر/i.test(String(dvr.name || ''));
      for (var ch = 1; ch <= maxCh && slots.length < 4; ch++) {
        if (offChs.indexOf(ch) !== -1 || hidChs.indexOf(ch) !== -1) continue;
        if (isOct && ch === 1 && maxCh >= 2) continue;
        slots.push({
          dvrId: dvr.id,
          channel: ch,
          label: (dvr.name || 'فرع') + (state.dvrs.length === 1 ? (' · كاميرا ' + ch) : ''),
        });
        if (state.dvrs.length >= 4) break;
      }
    }

    if (!slots.length) {
      stopStageLivePlayers();
      var demoLabels = ['الفرع الرئيسي', 'فرع النزهة', 'معرض 6 أكتوبر', 'المخزن المركزي'];
      grid.innerHTML = demoLabels.map(function (lb) {
        return (
          '<div class="sp-cctv-cell" data-sp-open="cameras">' +
          '<span class="sp-cctv-live">LIVE</span>' +
          '<div class="sp-cctv-placeholder">📹<span>اضغط لفتح البث المباشر</span></div>' +
          '<span class="sp-cctv-label">' + esc(lb) + '</span>' +
          '</div>'
        );
      }).join('');
      return;
    }

    var sig = slots.map(function (s) { return s.dvrId + ':' + s.channel; }).join('|');
    if (stageCctvSig === sig && stageCctvPlayers.length === slots.length && grid.children.length === slots.length) {
      return;
    }

    stopStageLivePlayers();
    stageCctvSig = sig;

    grid.innerHTML = slots.map(function (s, idx) {
      var qs = 'dvr_id=' + encodeURIComponent(s.dvrId) + '&channel=' + s.channel + '&hd=0&_t=' + Date.now() + '_' + idx + (tok ? '&token=' + encodeURIComponent(tok) : '');
      return (
        '<div class="sp-cctv-cell" data-sp-open="cameras" title="اضغط لفتح غرفة الكاميرات الكاملة">' +
        '<video class="sp-cctv-vid" muted autoplay playsinline style="display:none;"></video>' +
        '<img data-sp-cam="1" src="' + base + '/api/cctv/frame?' + qs + '" alt="" onload="if(this.previousElementSibling&&this.previousElementSibling.style.display===\'none\')this.style.display=\'block\';if(this.nextElementSibling)this.nextElementSibling.style.display=\'none\'" onerror="this.style.display=\'none\';if(this.previousElementSibling&&this.previousElementSibling.style.display===\'none\'&&this.nextElementSibling)this.nextElementSibling.style.display=\'flex\'">' +
        '<div class="sp-cctv-placeholder" style="display:none;">📹<span>اضغط للبث المباشر</span></div>' +
        '<span class="sp-cctv-live">LIVE</span>' +
        '<span class="sp-cctv-label">' + esc(s.label) + '</span>' +
        '</div>'
      );
    }).join('');

    var cells = grid.querySelectorAll('.sp-cctv-cell');
    for (var ci = 0; ci < cells.length && ci < slots.length; ci++) {
      (function (cellEl, slotInfo, idxDelay) {
        var imgEl = cellEl.querySelector('img[data-sp-cam]');
        var stopped = false;
        var tm = setInterval(function () {
          if (stopped || state.mode !== 'stage' || document.hidden || !isExecutive() || !isAuthed()) return;
          if (imgEl) {
            var tk = getToken();
            var q = 'dvr_id=' + encodeURIComponent(slotInfo.dvrId) + '&channel=' + slotInfo.channel + '&hd=0&_t=' + Date.now() + (tk ? '&token=' + encodeURIComponent(tk) : '');
            imgEl.src = resolveRelayOrigin() + '/api/cctv/frame?' + q;
          }
        }, 6500 + idxDelay * 700);
        stageCctvPlayers.push({
          stop: function () {
            stopped = true;
            clearInterval(tm);
            if (imgEl) { try { imgEl.removeAttribute('src'); } catch (_) {} }
          }
        });
      })(cells[ci], slots[ci], ci);
    }
  }

  function renderStagePods() {
    var box = document.getElementById('spPodsMatrix');
    if (!box) return;
    var grpMap = {};
    for (var g = 0; g < state.groups.length; g++) grpMap[state.groups[g].id] = state.groups[g].name;

    var list = state.devices.filter(function (d) {
      if (state.podFilter === 'online') return Boolean(d.online);
      if (state.podFilter === 'blocked') return Boolean(d.online && d.blocked);
      if (state.podFilter === 'usb') return Boolean(d.usb_blocked);
      return true;
    });

    if (!list.length) {
      box.innerHTML =
        '<div style="grid-column:1/-1;text-align:center;padding:28px 12px;color:var(--muted);font-size:13px;font-weight:700;">' +
        'لا توجد أجهزة مطابقة حالياً — <button type="button" class="sp-win-btn" data-sp-open="devices">فتح إدارة الأجهزة</button>' +
        '</div>';
      return;
    }

    var totOn = state.devices.filter(function (x) { return x.online; }).length;
    var totBl = state.devices.filter(function (x) { return x.online && x.blocked; }).length;
    var stEl = document.getElementById('spMatStatsTxt');
    if (stEl) {
      stEl.textContent = 'إجمالي ' + state.devices.length + ' جهاز · 🟢 ' + totOn + ' متصل · 🔒 ' + totBl + ' مقفول';
    }

    box.innerHTML = list.slice(0, 24).map(function (d) {
      var on = Boolean(d.online);
      var bl = Boolean(d.blocked);
      var usb = Boolean(d.usb_blocked);
      var cls = !on ? 'is-offline' : (bl ? 'is-blocked' : (usb ? 'is-open is-usb' : 'is-open'));
      var name = d.label || d.hostname || d.device_id;
      var gName = (d.group_id && grpMap[d.group_id]) ? grpMap[d.group_id] : 'القسم العام';
      var tr = d._transport || 'lan';
      var ipTxt = (tr === 'relay' ? '☁️ ' : '') + (d.ip || (tr === 'relay' ? 'Relay' : 'LAN'));
      var isNetOpen = on && !bl;
      return (
        '<div class="sp-pod ' + cls + '">' +
        '<span class="sp-pod-dot"></span>' +
        (d.rustdesk_id
          ? '<button type="button" class="sp-pod-rd" data-sp-rd="' + esc(d.rustdesk_id) + '" data-sp-rdp="' + esc(d.rustdesk_password || '') + '" data-sp-ip="' + esc(d.ip || '') + '" title="دعم فني فوري عبر RustDesk">🛠</button>'
          : '') +
        '<div class="sp-pod-ico" data-sp-focus-dev="' + esc(d.device_id) + '" data-sp-tr="' + tr + '" style="cursor:pointer;" title="اضغط لعرض كل خيارات الجهاز">' +
        '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>' +
        '</div>' +
        '<div style="width:100%;min-width:0;">' +
        '<div class="sp-pod-name" data-sp-focus-dev="' + esc(d.device_id) + '" data-sp-tr="' + tr + '" title="' + esc(name) + '">' + esc(name) + '</div>' +
        '<div class="sp-pod-sub">' + esc(gName) + (usb ? ' · 🔌 USB' : '') + '</div>' +
        '</div>' +
        '<div class="sp-pod-foot">' +
        '<span class="sp-pod-ip" dir="ltr">' + esc(ipTxt) + '</span>' +
        '<button type="button" class="sp-net-pill ' + (!on ? 'is-off' : (bl ? 'is-locked' : 'is-open')) + '"' +
        (!on ? ' disabled' : '') +
        ' data-sp-toggle-net="' + esc(d.device_id) + '"' +
        ' data-sp-tr="' + tr + '"' +
        ' data-sp-next="' + (bl ? 'unblock' : 'block') + '"' +
        ' title="' + (!on ? 'الجهاز غير متصل' : (bl ? 'الإنترنت مقفول حالياً — اضغط هنا لفتحه' : 'الإنترنت مفتوح حالياً — اضغط هنا لقفله فوراً')) + '">' +
        (!on ? '⚪ أوفلاين' : (bl ? '🔒 مقفول' : '🌐 مفتوح')) +
        '</button>' +
        '</div>' +
        '</div>'
      );
    }).join('');
  }

  function renderStageRadar() {
    var blipsEl = document.getElementById('spRadarBlips');
    if (!blipsEl) return;
    var devs = state.devices.slice(0, 24);
    var usbCnt = 0;
    var blipsHtml = '';

    for (var i = 0; i < devs.length; i++) {
      var d = devs[i];
      if (d.usb_blocked) usbCnt++;
      if (!d.online) continue;
      // موقع ثابت لكل جهاز على حلقات الرادار بدون اهتزاز عشوائي
      var hash = 0;
      var s = String(d.device_id || i);
      for (var c = 0; c < s.length; c++) hash = ((hash << 5) - hash + s.charCodeAt(c)) | 0;
      var angle = (Math.abs(hash) % 360) * (Math.PI / 180);
      var dist = 18 + (Math.abs(hash >> 4) % 27); // 18%..45% from center
      var x = (50 + Math.cos(angle) * dist).toFixed(1);
      var y = (50 + Math.sin(angle) * dist).toFixed(1);
      var bCls = d.blocked ? ' blocked' : (d.usb_blocked ? ' usb' : '');
      var tip = (d.label || d.hostname || d.device_id) + ' (' + (d.ip || '') + ') — ' + (d.blocked ? 'مقفول' : 'متصل وآمن');
      blipsHtml += '<span class="sp-radar-blip' + bCls + '" style="left:' + x + '%;top:' + y + '%;" title="' + esc(tip) + '" data-sp-focus-dev="' + esc(d.device_id) + '"></span>';
    }
    blipsEl.innerHTML = blipsHtml;

    var usbStrip = document.getElementById('spStripUsb');
    if (usbStrip) {
      usbStrip.innerHTML = '<i style="background:#34d399"></i><i style="background:#EAC089"></i> ' + (usbCnt ? (usbCnt + ' جهاز محمي') : 'نشط');
    }
  }

  /* ── البحث والأوامر الفورية Spotlight ── */
  function renderSpotlightResults(q) {
    var box = document.getElementById('spSpotlightResults');
    if (!box) return;
    var query = String(q || '').trim().toLowerCase();
    var items = [];

    var quickNav = [
      { label: '🌌 غرفة القيادة الفضائية (3 نوافذ معاً)', sub: 'عرض الكاميرات + الأجهزة + الرادار', act: 'stage' },
      { label: '◫ وضع الشاشة المقسّمة: كاميرات + أجهزة معاً', sub: 'فتح نافذتين جنباً إلى جنب', act: 'split:devices:cameras' },
      { label: '🖥️ نافذة إدارة الأجهزة الكاملة', sub: 'كل الأجهزة والأقسام والأوامر', act: 'view:devices' },
      { label: '📹 غرفة عمليات كاميرات الفروع (CCTV)', sub: 'البث المباشر والتسجيلات', act: 'view:cameras' },
      { label: '👆 بوابة البصمة والحضور والانصراف', sub: 'ZKTeco & Hikvision', act: 'view:biometrics' },
      { label: '🏢 مجموعات الأقسام والفروع', sub: 'صلاحيات المواقع لكل قسم', act: 'view:groups' },
      { label: '🌐 جدار الحماية وقوائم المواقع', sub: 'المسموح والمحظور', act: 'view:sites' },
      { label: '🚨 التنبيهات الأمنية وحماية الملفات', sub: 'DLP Alerts', act: 'view:alerts' },
      { label: '📁 أرشيف الملفات المرفوعة', sub: 'نسخ الملفات المؤرشفة', act: 'view:archive' },
      { label: '💬 بوت واتساب الذكي', sub: 'ربط QR والإشعارات', act: 'view:wabot' },
      { label: '⚙️ الإعدادات والنسخ الاحتياطي التلقائي', sub: 'النظام وموقع elkhawaga.uk', act: 'view:settings' },
    ];

    state.devices.forEach(function (d) {
      var name = d.label || d.hostname || d.device_id || '';
      var hay = (name + ' ' + (d.ip || '') + ' ' + (d.hostname || '') + ' ' + (d.rustdesk_id || '')).toLowerCase();
      if (query && hay.indexOf(query) !== -1) {
        items.push({
          label: '🖥️ ' + name,
          sub: (d.ip || 'LAN') + ' · ' + (d.online ? (d.blocked ? '🔒 مقفول' : '🟢 مفتوح') : '⚪ غير متصل'),
          act: 'focusdev:' + d.device_id,
        });
      }
    });

    state.groups.forEach(function (g) {
      if (query && String(g.name || '').toLowerCase().indexOf(query) !== -1) {
        items.push({
          label: '🏢 فرع / قسم: ' + g.name,
          sub: 'فتح أجهزة هذا القسم',
          act: 'group:' + g.id,
        });
      }
    });

    quickNav.forEach(function (n) {
      if (!query || n.label.toLowerCase().indexOf(query) !== -1 || n.sub.toLowerCase().indexOf(query) !== -1) {
        items.push(n);
      }
    });

    box.innerHTML = items.slice(0, 10).map(function (it) {
      return (
        '<button type="button" class="sp-spot-item" data-spot-act="' + esc(it.act) + '">' +
        '<span>' + esc(it.label) + '</span>' +
        '<small>' + esc(it.sub) + '</small>' +
        '</button>'
      );
    }).join('');
    box.classList.add('open');
  }

  /* ── مزامنة المؤشرات الحية من العناصر الأصلية ── */
  function syncBadgesFromLegacyUi() {
    var onTxt = (document.getElementById('tbOnline') || {}).textContent || '0';
    var blTxt = (document.getElementById('tbBlocked') || {}).textContent || '0';
    var alTxt = (document.getElementById('tbAlerts') || {}).textContent || '0';
    var baTxt = (document.getElementById('blockedAttemptsBadge') || {}).textContent || '0';
    var srvTxt = (document.getElementById('adminServerConnText') || {}).textContent || 'متصل';
    var admTxt = (document.getElementById('currentAdminBadge') || {}).textContent || 'ADMIN';
    var devCnt = (parseInt((document.getElementById('navDeviceCount') || {}).textContent || '0', 10) || 0);
    var relCnt = state.relayCount || (parseInt((document.getElementById('navRelayCount') || {}).textContent || '0', 10) || 0);
    var combinedTotal = state.devices.length || (devCnt + relCnt);
    var liveOn = state.devices.length ? state.devices.filter(function (x) { return x.online; }).length : (parseInt(onTxt, 10) || 0);
    var liveBl = state.devices.length ? state.devices.filter(function (x) { return x.online && x.blocked; }).length : (parseInt(blTxt, 10) || 0);

    var elOn = document.getElementById('spOnlineCnt');
    if (elOn) elOn.textContent = String(liveOn);
    var elBl = document.getElementById('spBlockedCnt');
    if (elBl) elBl.textContent = String(liveBl);

    var totalAlerts = (parseInt(alTxt, 10) || 0) + (parseInt(baTxt, 10) || 0);
    var elAl = document.getElementById('spAlertsCnt');
    if (elAl) elAl.textContent = String(totalAlerts);

    var dDev = document.getElementById('spDockDevBadge');
    if (dDev) {
      dDev.textContent = String(combinedTotal);
      dDev.style.display = combinedTotal > 0 ? 'flex' : 'none';
    }
    var dRel = document.getElementById('spDockRelayBadge');
    if (dRel) {
      dRel.textContent = String(relCnt);
      dRel.style.display = relCnt > 0 ? 'flex' : 'none';
    }
    var dAl = document.getElementById('spDockAlertBadge');
    if (dAl) {
      dAl.textContent = String(totalAlerts);
      dAl.style.display = totalAlerts > 0 ? 'flex' : 'none';
    }

    var srvPill = document.getElementById('spSrvPill');
    if (srvPill) {
      srvPill.title = srvTxt;
      var srvBad = /غير|فشل|انقطاع|خطأ/i.test(srvTxt);
      srvPill.textContent = srvBad ? '● غير متصل' : '● متصل';
      srvPill.classList.toggle('ok', !srvBad);
      srvPill.classList.toggle('danger', srvBad);
    }

    var admPill = document.getElementById('spAdminRolePill');
    if (admPill) admPill.textContent = admTxt;

    var isSuper = /SUPER/i.test(admTxt) || String(window.currentAdminRole || '').toLowerCase() === 'super';
    var sBtn = document.getElementById('spSuperSkinBtn');
    if (sBtn) sBtn.style.display = (isAuthed() && isSuper) ? 'inline-flex' : 'none';

    var loOrig = document.getElementById('logoutBtn');
    var loSp = document.getElementById('spLogoutBtn');
    if (loSp && loOrig) loSp.style.display = (loOrig.style.display === 'none' || !isAuthed()) ? 'none' : 'inline-flex';
  }

  function updateClock() {
    var el = document.getElementById('spLiveClock');
    if (!el) return;
    var now = new Date();
    el.textContent = now.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
  }

  /* ── ربط جميع التفاعلات ── */
  function bindSpatialEvents() {
    // تأثير التكبير المغناطيسي لأيقونات الـ Dock (macOS Fisheye)
    var dock = document.getElementById('spDockTrack');
    if (dock) {
      var dItems = Array.prototype.slice.call(dock.querySelectorAll('.sp-dock-item'));
      dItems.forEach(function (btn, idx) {
        btn.addEventListener('mouseenter', function () {
          dItems.forEach(function (other, j) {
            other.classList.toggle('neighbor', Math.abs(j - idx) === 1);
          });
        });
      });
      dock.addEventListener('mouseleave', function () {
        dItems.forEach(function (other) { other.classList.remove('neighbor'); });
      });
    }

    // انبثاق شريط الـ Dock السفلي تلقائياً عند اقتراب الماوس من حافة الشاشة السفلية داخل الأقسام (توفير كامل ارتفاع الشاشة!)
    var dockHideTimer = null;
    document.addEventListener('mousemove', function (ev) {
      if (state.mode === 'stage' || !isExecutive()) return;
      var nearBottom = (window.innerHeight - ev.clientY) <= 18;
      var overDock = ev.target && ev.target.closest && (ev.target.closest('#spBottomDock') || ev.target.closest('#spDockPopover') || ev.target.closest('#spDockSensor'));
      if (nearBottom || overDock) {
        if (dockHideTimer) { clearTimeout(dockHideTimer); dockHideTimer = null; }
        document.body.classList.add('sp-dock-peek');
      } else if (document.body.classList.contains('sp-dock-peek')) {
        if (!dockHideTimer) {
          dockHideTimer = setTimeout(function () {
            dockHideTimer = null;
            var popOpen = document.getElementById('spDockPopover');
            if (popOpen && popOpen.classList.contains('open')) return;
            document.body.classList.remove('sp-dock-peek');
          }, 380);
        }
      }
    });

    var sensorEl = document.getElementById('spDockSensor');
    if (sensorEl) {
      sensorEl.addEventListener('click', function () {
        document.body.classList.toggle('sp-dock-peek');
      });
    }
    var dockMenuBtn = document.getElementById('spDockMenuBtn');
    if (dockMenuBtn) {
      dockMenuBtn.addEventListener('click', function (ev) {
        ev.stopPropagation();
        if (state.mode === 'stage') {
          var dk = document.getElementById('spBottomDock');
          if (dk) {
            dk.style.transform = 'translateX(-50%) scale(1.04)';
            setTimeout(function () { dk.style.transform = ''; }, 240);
          }
          return;
        }
        document.body.classList.toggle('sp-dock-peek');
      });
    }

    document.addEventListener('keydown', function (e) {
      if (!isExecutive() || !isAuthed()) return;
      if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        var inp = document.getElementById('spSpotlightInput');
        if (inp) { inp.focus(); renderSpotlightResults(inp.value); }
      } else if (e.key === 'Escape') {
        closePopovers();
      }
    });

    var spotInp = document.getElementById('spSpotlightInput');
    if (spotInp) {
      spotInp.addEventListener('focus', function () { renderSpotlightResults(spotInp.value); });
      spotInp.addEventListener('input', function () { renderSpotlightResults(spotInp.value); });
    }

    document.addEventListener('click', async function (e) {
      var t = (e.target && e.target.nodeType === 3) ? e.target.parentElement : e.target;
      if (!t || !t.closest) return;

      // إغلاق القوائم المنبثقة عند الضغط خارجها
      if (!t.closest('#spSpotlightBar') && !t.closest('#spSpotlightResults')) {
        var sr = document.getElementById('spSpotlightResults');
        if (sr) sr.classList.remove('open');
      }
      if (!t.closest('#spBottomDock') && !t.closest('#spDockPopover')) {
        var pop = document.getElementById('spDockPopover');
        if (pop) pop.classList.remove('open');
      }

      var navItem = !_inNativeTrigger ? t.closest('.nav-item[data-view]') : null;
      if (navItem && isExecutive() && isAuthed() && state.mode === 'stage') {
        var targetVw = navItem.getAttribute('data-view');
        if (targetVw && targetVw !== 'dashboard') {
          openSpatialWindow(targetVw);
          return;
        }
      }

      if (t.closest('#spHomeBrandBtn') || t.closest('#spStagePresetBtn') || t.closest('[data-sp-back-stage]')) {
        e.preventDefault();
        openSpatialStage();
        return;
      }

      if (t.closest('#spSplitPresetBtn') || t.closest('#spCctvSplitBtn')) {
        e.preventDefault();
        openSpatialSplit('devices', 'cameras');
        return;
      }

      var splitBtn = t.closest('[data-sp-split-with]');
      if (splitBtn) {
        e.preventDefault();
        var cur = splitBtn.getAttribute('data-sp-split-with');
        if (state.mode === 'split') openSpatialWindow(cur);
        else openSpatialSplit(cur, cur === 'cameras' ? 'devices' : 'cameras');
        return;
      }

      var maxBtn = t.closest('[data-sp-max-win]');
      if (maxBtn) {
        e.preventDefault();
        openSpatialWindow(maxBtn.getAttribute('data-sp-max-win'));
        return;
      }

      var openBtn = t.closest('[data-sp-open]');
      if (openBtn) {
        e.preventDefault();
        openSpatialWindow(openBtn.getAttribute('data-sp-open'));
        return;
      }

      var dockBtn = t.closest('[data-dock-act]');
      if (dockBtn) {
        e.preventDefault();
        var act = dockBtn.getAttribute('data-dock-act');
        if (act === 'stage') openSpatialStage();
        else if (act.indexOf('view:') === 0) openSpatialWindow(act.slice(5));
        else if (act.indexOf('pop:') === 0) showDockPopover(act.slice(4));
        return;
      }

      var podF = t.closest('[data-pod-f]');
      if (podF) {
        e.preventDefault();
        state.podFilter = podF.getAttribute('data-pod-f') || 'all';
        var chips = document.querySelectorAll('#spPodFilters .sp-pod-chip');
        for (var ci = 0; ci < chips.length; ci++) chips[ci].classList.toggle('active', chips[ci] === podF);
        renderStagePods();
        return;
      }

      var netToggle = t.closest('[data-sp-toggle-net]');
      if (netToggle) {
        e.preventDefault();
        var devId = netToggle.getAttribute('data-sp-toggle-net');
        var nextCmd = netToggle.getAttribute('data-sp-next');
        var trKind = netToggle.getAttribute('data-sp-tr') || 'lan';
        var api = getApi();
        if (api) {
          netToggle.classList.toggle('is-open', nextCmd === 'unblock');
          netToggle.classList.toggle('is-locked', nextCmd === 'block');
          netToggle.textContent = nextCmd === 'block' ? '🔒 مقفول' : '🌐 مفتوح';
          var sendFn = (trKind === 'relay' && api.sendRelayCommand) ? api.sendRelayCommand : api.sendDeviceCommand;
          if (sendFn) {
            await sendFn(devId, nextCmd, window.currentAdminUser || 'admin', window.currentAdminRole || 'super').catch(function () { });
          }
          setTimeout(refreshStageData, 450);
        }
        return;
      }

      var rdBtn = t.closest('[data-sp-rd]');
      if (rdBtn) {
        e.preventDefault();
        var apiRd = getApi();
        if (apiRd && apiRd.openSupportSession) {
          apiRd.openSupportSession(
            rdBtn.getAttribute('data-sp-rd'),
            rdBtn.getAttribute('data-sp-rdp') || '',
            'support',
            rdBtn.getAttribute('data-sp-ip') || ''
          );
        }
        return;
      }

      var focDev = t.closest('[data-sp-focus-dev]');
      if (focDev) {
        e.preventDefault();
        var fId = focDev.getAttribute('data-sp-focus-dev');
        var fTr = focDev.getAttribute('data-sp-tr') || '';
        openSpatialWindow('devices');
        if (window.itkSpatialSelectDevice) window.itkSpatialSelectDevice(fId, fTr);
        return;
      }

      var spotItem = t.closest('[data-spot-act]');
      if (spotItem) {
        e.preventDefault();
        var sa = spotItem.getAttribute('data-spot-act') || '';
        closePopovers();
        if (sa === 'stage') openSpatialStage();
        else if (sa.indexOf('view:') === 0) openSpatialWindow(sa.slice(5));
        else if (sa.indexOf('split:') === 0) {
          var p = sa.split(':');
          openSpatialSplit(p[1], p[2]);
        } else if (sa.indexOf('focusdev:') === 0) {
          var targetId = sa.slice(9);
          openSpatialWindow('devices');
          if (window.itkSpatialSelectDevice) window.itkSpatialSelectDevice(targetId);
        } else if (sa.indexOf('group:') === 0) {
          var gid = sa.slice(6);
          openSpatialWindow('devices');
          setTimeout(function () {
            var b = document.querySelector('#devicesBodyDeptBento [data-bento-group="' + gid + '"]');
            if (b) b.click();
          }, 250);
        }
        return;
      }

      if (t.closest('#spQuickBlockAllBtn')) {
        var bBtnId = (state.relayCount || 0) > 0 ? 'relayBlockAllBtn' : 'blockAllBtn';
        var bAll = document.getElementById(bBtnId) || document.getElementById('blockAllBtn');
        if (bAll) bAll.click();
        return;
      }
      if (t.closest('#spQuickUnblockAllBtn')) {
        var uBtnId = (state.relayCount || 0) > 0 ? 'relayUnblockAllBtn' : 'unblockAllBtn';
        var uAll = document.getElementById(uBtnId) || document.getElementById('unblockAllBtn');
        if (uAll) uAll.click();
        return;
      }
      if (t.closest('#spSrvPill')) {
        var origSrv = document.getElementById('adminServerConnPill');
        if (origSrv) origSrv.click();
        return;
      }
      if (t.closest('#spOnlinePill') || t.closest('#spBlockedPill')) {
        openSpatialWindow('devices');
        return;
      }
      if (t.closest('#spAlertsPill')) {
        openSpatialWindow('alerts');
        return;
      }
      if (t.closest('#spSuperSkinBtn')) {
        if (window.itkTheme && window.itkTheme.toggleSkin) window.itkTheme.toggleSkin();
        return;
      }
      if (t.closest('#spLogoutBtn')) {
        var lo = document.getElementById('logoutBtn');
        if (lo) lo.click();
        return;
      }
    });
  }

  /* ── التهيئة والمؤقتات الخفيفة جداً (صفر حمل على السيرفر) ── */
  function boot() {
    mountSpatialShell();
    setInterval(updateClock, 15000);
    setInterval(syncBadgesFromLegacyUi, 1200);
    setInterval(function () {
      if (!isExecutive() || !isAuthed() || document.visibilityState === 'hidden') return;
      if (state.mode === 'stage') {
        refreshStageData();
      }
    }, 12000);

    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        stopStageLivePlayers();
      } else if (isExecutive() && isAuthed() && state.mode === 'stage') {
        renderStageCctv();
      }
    });

    if (document.body && typeof MutationObserver !== 'undefined') {
      var lastAuthExecKey = '';
      var obs = new MutationObserver(function () {
        syncBadgesFromLegacyUi();
        var curKey = (isAuthed() ? '1' : '0') + ':' + (isExecutive() ? '1' : '0');
        if (curKey === lastAuthExecKey) return;
        lastAuthExecKey = curKey;
        if (!isAuthed() || !isExecutive()) {
          stopStageLivePlayers();
        } else if (state.mode === 'stage') {
          refreshStageData();
        }
      });
      obs.observe(document.body, { attributes: true, attributeFilter: ['class'] });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();

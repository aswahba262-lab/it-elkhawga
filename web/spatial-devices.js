/* ==========================================================================
   ELKHAWAGA SPATIAL OS — SECTION 1 INTERIOR: DEVICES COCKPIT & LIVE INSPECTOR
   يحوّل قسم الأجهزة (#view-devices) من الداخل إلى:
   1) شريط علوي فضائي يدمج (أجهزة الشبكة LAN + الأجهزة السحابية Relay) في مكان واحد
   2) عمود شجرة الفروع والأقسام والفلاتر التشخيصية على اليمين
   3) مصفوفة كبسولات الأجهزة النقية بدون زحام أزرار في المنتصف
   4) لوحة «مراقب الجهاز المباشر» (Live Device Inspector) على اليسار:
      - معاينة حية لشاشة الموظف داخل الإطار
      - عدّادات دائرية حية للـ RAM والقرص C:
      - مفاتيح سحب زجاجية كبيرة بنمط iOS لقفل الإنترنت وUSB
      - أزرار دعم RustDesk ومشاهدة وكاميرا وصيانة وطاقة وسرعة ومواقع
   مع الحفاظ 100% على إمكانية التبديل لعرض الأشرطة (☰) وعدم المساس بأي كود أصلي!
   ========================================================================== */
(function () {
  if (window.__ITK_SPATIAL_DEVICES_LOADED__) return;
  window.__ITK_SPATIAL_DEVICES_LOADED__ = true;

  var st = {
    source: 'all', // 'all' | 'relay' | 'lan'
    groupFilter: '',
    statusFilter: 'all',
    search: '',
    selectedId: '',
    lanDevices: [],
    relayDevices: [],
    groups: [],
    shotCache: {}, // deviceId -> dataUrl
    busy: false,
  };

  function esc(s) {
    var d = document.createElement('div');
    d.textContent = s == null ? '' : String(s);
    return d.innerHTML;
  }

  function getApi() {
    return window.electronAPI || null;
  }

  function isExec() {
    return document.documentElement.getAttribute('data-ui-skin') === 'executive';
  }

  var SPEED_PRESETS = [
    [0, 'بدون حد (السرعة الكاملة)'],
    [512, '512 Kbps'],
    [1024, '1 Mbps'],
    [2048, '2 Mbps'],
    [4096, '4 Mbps'],
    [8192, '8 Mbps'],
    [16384, '16 Mbps'],
    [32768, '32 Mbps'],
    [51200, '50 Mbps'],
  ];

  function agoShort(ts) {
    if (!ts) return '—';
    var ms = ts > 1e12 ? (Date.now() - ts) : (Date.now() - ts * 1000);
    var sec = Math.max(0, Math.floor(ms / 1000));
    if (sec < 45) return 'الآن';
    if (sec < 3600) return 'منذ ' + Math.floor(sec / 60) + ' د';
    if (sec < 86400) return 'منذ ' + Math.floor(sec / 3600) + ' س';
    return 'منذ ' + Math.floor(sec / 86400) + ' يوم';
  }

  function mountCockpit() {
    var view = document.getElementById('view-devices');
    if (!view || document.getElementById('spDevCockpit')) return;

    var root = document.createElement('div');
    root.id = 'spDevCockpit';
    root.className = 'spdc-root spatial-only';
    root.innerHTML =
      /* الشريط العلوي الفضائي لقسم الأجهزة */
      '<div class="spdc-topbar">' +
        '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;flex:1 1 auto;min-width:0;">' +
          '<div class="spdc-seg">' +
            '<button type="button" class="spdc-seg-btn active" data-spdc-src="all">⚡ الكل <span id="spdcCntAll" style="opacity:0.85;font-size:11px;"></span></button>' +
            '<button type="button" class="spdc-seg-btn" data-spdc-src="relay">☁️ الربط السحابي <span id="spdcCntRelay" style="opacity:0.85;font-size:11px;"></span></button>' +
            '<button type="button" class="spdc-seg-btn" data-spdc-src="lan">🌐 الشبكة المحلية <span id="spdcCntLan" style="opacity:0.85;font-size:11px;"></span></button>' +
          '</div>' +
          '<button type="button" class="spdc-pill-btn gold" data-sp-open="relay" title="فتح إعدادات الربط السحابي ورموز ربط الفروع وخادم RustDesk">☁️ إعدادات السحابي</button>' +
          '<div class="spdc-search">' +
            '<span>🔍</span>' +
            '<input type="search" id="spdcSearchInput" placeholder="ابحث باسم الموظف، IP، الفرع، أو RustDesk...">' +
          '</div>' +
        '</div>' +
        '<div class="spdc-bulk-actions">' +
          '<button type="button" class="spdc-pill-btn danger" id="spdcBlockAll">🔒 قفل الكل</button>' +
          '<button type="button" class="spdc-pill-btn success" id="spdcUnblockAll">🔓 فتح الكل</button>' +
          '<button type="button" class="spdc-pill-btn" id="spdcOptAll" title="تنظيف Temp وDNS لتسريع كل الأجهزة">🧹 تسريع الكل</button>' +
          '<button type="button" class="spdc-pill-btn" id="spdcMsgAll" title="رسالة تنبيه فورية لكل الشاشات">📢 رسالة جماعية</button>' +
          '<button type="button" class="spdc-pill-btn gold" id="spdcExcelBtn" title="تصدير جرد مواصفات الأجهزة إلى Excel">📊 Excel</button>' +
          '<button type="button" class="spdc-pill-btn gold" id="spdcPairInfoBtn" title="إضافة فرع جديد عبر الربط السحابي مع تحديد مجموعته تلقائياً أو نسخ بيانات الشبكة المحلية">➕ ربط جهاز / فرع</button>' +
          '<button type="button" class="spdc-pill-btn" id="spdcRefreshBtn" title="تحديث فوري">🔄</button>' +
          '<button type="button" class="spdc-pill-btn" id="spdcSwitchStripsBtn" title="التبديل إلى عرض الأشرطة الأفقية">☰ الأشرطة</button>' +
        '</div>' +
      '</div>' +

      /* درج إضافة فرع سحابي جديد مع تعيين المجموعة والحجب التلقائي الفوري + بيانات LAN */
      '<div id="spdcPairDrawer" style="display:none;flex-direction:column;padding:12px 14px;border-radius:14px;background:rgba(16,185,129,0.08);border:1px solid rgba(52,211,153,0.35);gap:10px;">' +
        '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">' +
          '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;flex:1 1 auto;">' +
            '<strong style="font-size:12.5px;color:#6ee7b7;">☁️ إضافة فرع عبر الربط السحابي (حجب فوري):</strong>' +
            '<input type="text" id="spdcCloudLabelInp" class="spdc-select" style="min-width:165px;max-width:210px;" placeholder="اسم الجهاز (مثال: Mall sales-3)">' +
            '<select id="spdcCloudGroupSel" class="spdc-select" style="min-width:155px;max-width:200px;"><option value="">— القسم العام —</option></select>' +
            '<button type="button" class="spdc-pill-btn gold" id="spdcGenCloudTokenBtn">⚡ توليد ونسخ كود الربط السحابي</button>' +
          '</div>' +
          '<div id="spdcCloudTokenResult" style="display:none;align-items:center;gap:8px;background:rgba(15,23,42,0.75);padding:5px 10px;border-radius:10px;border:1px solid rgba(234,192,137,0.45);">' +
            '<span style="font-size:11.5px;color:#cbd5e1;">كود الربط:</span>' +
            '<code id="spdcCloudTokenCode" class="mono" dir="ltr" style="font-size:13px;font-weight:800;color:#F5D096;user-select:all;"></code>' +
            '<button type="button" class="spdc-pill-btn" id="spdcCopyCloudTokenBtn" style="height:26px;padding:0 9px;font-size:11.5px;">📋 نسخ</button>' +
          '</div>' +
        '</div>' +
        '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding-top:8px;border-top:1px solid rgba(255,255,255,0.09);font-size:12px;">' +
          '<div>🌐 ربط داخل نفس الشبكة المحلية (LAN): <span class="mono" dir="ltr" id="spdcSrvUrlTxt" style="color:#6ee7b7;margin:0 5px;">—</span> · المفتاح: <span class="mono" dir="ltr" id="spdcSrvTokTxt" style="color:#F5D096;margin:0 5px;">—</span></div>' +
          '<div style="display:flex;gap:6px;">' +
            '<button type="button" class="spdc-pill-btn" data-copy="serverUrl">📋 نسخ العنوان</button>' +
            '<button type="button" class="spdc-pill-btn" data-copy="serverToken">🔑 نسخ المفتاح</button>' +
          '</div>' +
        '</div>' +
      '</div>' +

      /* جسم القمرة الثلاثي الأعمدة */
      '<div class="spdc-body">' +
        '<aside class="spdc-sidebar" id="spdcSidebar"></aside>' +
        '<div class="spdc-grid-wrap" id="spdcGrid"></div>' +
        '<aside class="spdc-inspector" id="spdcInspector"></aside>' +
      '</div>';

    // نضع زر للعودة للقمرة الفضائية أعلى وضع الأشرطة أيضاً لو بدّل المستخدم إليه
    var bulkBar = view.querySelector('.dev-compact-bulkbar') || view.querySelector('.hero-actions');
    if (bulkBar && !document.getElementById('spdcBackToCockpitBtn')) {
      var backBtn = document.createElement('button');
      backBtn.type = 'button';
      backBtn.id = 'spdcBackToCockpitBtn';
      backBtn.className = 'spdc-pill-btn gold spatial-only';
      backBtn.textContent = '⊞ العودة للمصفوفة والمراقب الفضائي';
      backBtn.addEventListener('click', function () {
        view.removeAttribute('data-dev-layout');
        refreshCockpitData();
      });
      bulkBar.insertBefore(backBtn, bulkBar.firstChild);
    }

    var winBar = view.querySelector('.sp-injected-winbar');
    if (winBar && winBar.nextSibling) view.insertBefore(root, winBar.nextSibling);
    else view.insertBefore(root, view.firstChild);

    bindCockpitEvents();
    refreshCockpitData();
  }

  function currentList() {
    if (st.source === 'relay') return st.relayDevices;
    if (st.source === 'lan') return st.lanDevices;
    var merged = [];
    var seen = {};
    for (var i = 0; i < st.relayDevices.length; i++) {
      var r = st.relayDevices[i];
      seen[r.device_id] = true;
      merged.push(r);
    }
    for (var j = 0; j < st.lanDevices.length; j++) {
      var l = st.lanDevices[j];
      if (!seen[l.device_id]) {
        seen[l.device_id] = true;
        merged.push(l);
      }
    }
    return merged;
  }

  function filteredList() {
    var list = currentList();
    var q = st.search.toLowerCase();
    return list.filter(function (d) {
      if (st.groupFilter && (d.group_id || '') !== st.groupFilter) return false;
      var on = Boolean(d.online);
      var bl = Boolean(d.blocked);
      var usb = Boolean(d.usb_blocked);
      var lowD = Number(d.disk_total_gb || 0) > 0 && Number(d.disk_free_gb || 0) < 12;
      var unNet = Number(d.net_drops_today || 0) >= 2 || Number(d.net_downtime_secs_today || 0) >= 600;
      if (st.statusFilter === 'online' && !on) return false;
      if (st.statusFilter === 'offline' && on) return false;
      if (st.statusFilter === 'blocked' && !(on && bl)) return false;
      if (st.statusFilter === 'open' && !(on && !bl)) return false;
      if (st.statusFilter === 'usb' && !usb) return false;
      if (st.statusFilter === 'low_disk' && !lowD) return false;
      if (st.statusFilter === 'unstable' && !unNet) return false;
      if (q) {
        var gObj = st.groups.find(function (g) { return g.id === d.group_id; });
        var hay = [d.label, d.hostname, d.ip, d.rustdesk_id, d.device_id, gObj ? gObj.name : ''].join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  async function refreshCockpitData() {
    if (!isExec() || st.busy) return;
    var api = getApi();
    if (!api) return;
    st.busy = true;
    try {
      if (api.getRelayGroups) {
        var gr = await api.getRelayGroups().catch(function () { return null; });
        if (gr && Array.isArray(gr.groups)) st.groups = gr.groups;
        else if (Array.isArray(gr)) st.groups = gr;
      }
      if (api.getDevices) {
        var lan = await api.getDevices().catch(function () { return []; });
        if (Array.isArray(lan)) {
          st.lanDevices = lan.map(function (x) { return Object.assign({}, x, { _transport: 'lan' }); });
        }
      }
      if (api.getRelayDevices) {
        var rel = await api.getRelayDevices().catch(function () { return []; });
        var relArr = Array.isArray(rel) ? rel : ((rel && rel.devices) || []);
        st.relayDevices = relArr.map(function (x) { return Object.assign({}, x, { _transport: 'relay' }); });
        if (st.relayDevices.length > 0 && !st._syncedLegacyRelay) {
          var legRefBtn = document.getElementById('refreshRelayBtn');
          if (legRefBtn) {
            st._syncedLegacyRelay = true;
            setTimeout(function () { try { legRefBtn.click(); } catch (e) { } }, 150);
          }
        }
      }
      var cAll = document.getElementById('spdcCntAll');
      var cRel = document.getElementById('spdcCntRelay');
      var cLan = document.getElementById('spdcCntLan');
      var allLen = st.relayDevices.length + st.lanDevices.filter(function (l) {
        return !st.relayDevices.some(function (r) { return r.device_id === l.device_id; });
      }).length;
      if (cAll) cAll.textContent = '(' + allLen + ')';
      if (cRel) cRel.textContent = '(' + st.relayDevices.length + ')';
      if (cLan) cLan.textContent = '(' + st.lanDevices.length + ')';

      var list = filteredList();
      if (!st.selectedId || !currentList().some(function (x) { return x.device_id === st.selectedId; })) {
        var firstOn = list.find(function (x) { return x.online; }) || list[0] || currentList()[0];
        st.selectedId = firstOn ? firstOn.device_id : '';
      }

      renderSidebar();
      renderGrid();
      renderInspector();
    } finally {
      st.busy = false;
    }
  }

  function renderSidebar() {
    var sb = document.getElementById('spdcSidebar');
    if (!sb) return;
    var all = currentList();
    var onCnt = all.filter(function (d) { return d.online; }).length;
    var blCnt = all.filter(function (d) { return d.online && d.blocked; }).length;
    var usbCnt = all.filter(function (d) { return d.usb_blocked; }).length;
    var offCnt = all.length - onCnt;
    var lowDCnt = all.filter(function (d) { return Number(d.disk_total_gb || 0) > 0 && Number(d.disk_free_gb || 0) < 12; }).length;
    var unNetCnt = all.filter(function (d) { return Number(d.net_drops_today || 0) >= 2; }).length;

    var html = '<div class="spdc-sec-lbl">🏢 الفروع والأقسام</div>';
    html +=
      '<button type="button" class="spdc-tree-btn' + (st.groupFilter === '' ? ' active' : '') + '" data-spdc-grp="">' +
        '<span class="spdc-tree-name"><i class="spdc-tree-dot"></i><span>كل الأقسام والفروع</span></span>' +
        '<span class="spdc-tree-cnt">' + all.length + '</span>' +
      '</button>';

    st.groups.forEach(function (g) {
      var gDevs = all.filter(function (d) { return d.group_id === g.id; });
      var gOn = gDevs.filter(function (d) { return d.online; }).length;
      var dotClr = gDevs.some(function (d) { return d.online && d.blocked; }) ? '#ef4444' : (gOn > 0 ? '#34d399' : '#64748b');
      html +=
        '<button type="button" class="spdc-tree-btn' + (st.groupFilter === g.id ? ' active' : '') + '" data-spdc-grp="' + esc(g.id) + '">' +
          '<span class="spdc-tree-name"><i class="spdc-tree-dot" style="background:' + dotClr + '"></i><span>' + esc(g.name) + '</span></span>' +
          '<span class="spdc-tree-cnt">' + gDevs.length + '</span>' +
        '</button>';
    });

    html += '<div class="spdc-sec-lbl" style="margin-top:8px;">⚡ الفلترة التشخيصية</div>';
    var filters = [
      ['all',      'الكل',              all.length, '#34d399'],
      ['online',   'متصل الآن',          onCnt,      '#10b981'],
      ['blocked',  'مقفول الإنترنت',     blCnt,      '#ef4444'],
      ['usb',      'منافذ USB محمية',    usbCnt,     '#EAC089'],
      ['low_disk', 'قرص C ممتلئ',       lowDCnt,    '#f97316'],
      ['unstable', 'خط إنترنت متقطع',    unNetCnt,   '#f59e0b'],
      ['offline',  'غير متصل',           offCnt,     '#64748b'],
    ];
    filters.forEach(function (f) {
      html +=
        '<button type="button" class="spdc-tree-btn' + (st.statusFilter === f[0] ? ' active' : '') + '" data-spdc-st="' + f[0] + '">' +
          '<span class="spdc-tree-name"><i class="spdc-tree-dot" style="background:' + f[3] + '"></i><span>' + f[1] + '</span></span>' +
          '<span class="spdc-tree-cnt">' + f[2] + '</span>' +
        '</button>';
    });

    sb.innerHTML = html;
  }

  function renderGrid() {
    var grid = document.getElementById('spdcGrid');
    if (!grid) return;
    var list = filteredList();
    var grpMap = {};
    st.groups.forEach(function (g) { grpMap[g.id] = g.name; });

    if (!list.length) {
      grid.innerHTML =
        '<div style="grid-column:1/-1;padding:42px 18px;text-align:center;border-radius:18px;background:rgba(255,255,255,0.03);border:1px dashed rgba(255,255,255,0.14);color:var(--muted);font-weight:700;">' +
          'لا توجد أجهزة مطابقة للفلتر أو البحث الحالي' +
        '</div>';
      return;
    }

    grid.innerHTML = list.map(function (d) {
      var on = Boolean(d.online);
      var bl = Boolean(d.blocked);
      var usb = Boolean(d.usb_blocked);
      var isSel = d.device_id === st.selectedId;
      var cls = (!on ? 'is-offline' : (bl ? 'is-blocked' : 'is-open')) + (usb ? ' is-usb' : '') + (isSel ? ' selected' : '');
      var name = d.label || d.hostname || d.device_id;
      var grpName = (d.group_id && grpMap[d.group_id]) ? grpMap[d.group_id] : (d.hostname || 'القسم العام');
      var tr = d._transport || 'relay';
      var isNetOpen = on && !bl;

      return (
        '<div class="spdc-tile ' + cls + '" data-spdc-select="' + esc(d.device_id) + '">' +
          '<span class="sp-pod-dot" style="background:' + (!on ? '#64748b' : (bl ? '#f87171' : '#34d399')) + '"></span>' +
          (d.rustdesk_id
            ? '<button type="button" class="sp-pod-rd" data-support-device="' + esc(d.rustdesk_id) + '" data-rd-pass="' + esc(d.rustdesk_password || '') + '" data-dev-ip="' + esc(d.ip || '') + '" data-transport="' + tr + '" data-device-name="' + esc(name) + '" title="دعم فني فوري عبر RustDesk">🛠</button>'
            : '') +
          '<div class="spdc-tile-ico">' +
            '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>' +
          '</div>' +
          '<div class="spdc-tile-name" title="' + esc(name) + '">' + esc(name) + '</div>' +
          '<div class="spdc-tile-grp">' + (tr === 'relay' ? '☁️ ' : '🌐 ') + esc(grpName) + (usb ? ' · 🔌' : '') + '</div>' +
          '<div class="spdc-tile-foot">' +
            '<span class="spdc-tile-ip" dir="ltr">' + esc(d.ip || '—') + '</span>' +
            '<button type="button" class="sp-net-pill ' + (!on ? 'is-off' : (bl ? 'is-locked' : 'is-open')) + '"' +
              (!on ? ' disabled' : '') +
              ' data-dev-cmd="' + (bl ? 'unblock' : 'block') + '"' +
              ' data-id="' + esc(d.device_id) + '"' +
              ' data-transport="' + tr + '"' +
              ' data-device-name="' + esc(name) + '"' +
              ' title="' + (!on ? 'غير متصل' : (bl ? 'الإنترنت مقفول حالياً — اضغط هنا لفتحه' : 'الإنترنت مفتوح حالياً — اضغط هنا لقفله فوراً')) + '">' +
              (!on ? '⚪ أوفلاين' : (bl ? '🔒 مقفول' : '🌐 مفتوح')) +
            '</button>' +
          '</div>' +
        '</div>'
      );
    }).join('');
  }

  function gaugeCircleHtml(pct, color, valTxt, label, subTxt) {
    var r = 29;
    var c = 2 * Math.PI * r;
    var clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    var offset = (c - (clamped / 100) * c).toFixed(1);
    return (
      '<div class="spdc-gauge-card">' +
        '<div class="spdc-ring-wrap">' +
          '<svg viewBox="0 0 72 72">' +
            '<circle class="spdc-ring-bg" cx="36" cy="36" r="' + r + '"></circle>' +
            '<circle class="spdc-ring-fg" cx="36" cy="36" r="' + r + '" stroke="' + color + '" stroke-dasharray="' + c.toFixed(1) + '" stroke-dashoffset="' + offset + '"></circle>' +
          '</svg>' +
          '<div class="spdc-ring-val">' + esc(valTxt) + '</div>' +
        '</div>' +
        '<div class="spdc-gauge-lbl">' + esc(label) + '</div>' +
        '<div class="spdc-gauge-sub" dir="ltr">' + esc(subTxt) + '</div>' +
      '</div>'
    );
  }

  function buildSpatialEventAndNetHtml(d, pfx, name, on) {
    var html = '';
    // 1. مراقب ثبات خط الإنترنت بالفرع اليوم
    var netDrops = Number(d.net_drops_today || 0);
    var netDownSecs = Number(d.net_downtime_secs_today || 0);
    var netFirstSeen = Number(d.net_first_seen_at || 0);
    if (on || netFirstSeen > 0 || netDrops > 0) {
      var elapsed = netFirstSeen > 0 ? Math.max(300, Math.round((Date.now() - netFirstSeen) / 1000)) : 3600;
      var stabPct = netDrops === 0
        ? 100
        : Math.max(10, Math.min(99, Math.round(((elapsed - Math.min(elapsed * 0.9, netDownSecs)) / elapsed) * 100)));
      var downMins = Math.max(1, Math.round(netDownSecs / 60));
      var nClr = netDrops === 0 ? '#34d399' : (netDrops <= 2 && netDownSecs < 900 ? '#fbbf24' : '#f87171');
      var nBg = netDrops === 0 ? 'rgba(16,185,129,0.10)' : (netDrops <= 2 && netDownSecs < 900 ? 'rgba(245,158,11,0.13)' : 'rgba(239,68,68,0.14)');
      var nTxt = netDrops === 0
        ? ('🟢 خط الإنترنت مستقر 100% اليوم')
        : ('🟠 ثبات الإنترنت ' + stabPct + '% · ' + netDrops + ' انقطاع (' + downMins + ' د)');
      html +=
        '<div class="spdc-net-bar" style="background:' + nBg + ';border-color:' + nClr + '33;color:' + nClr + ';">' +
          '<span>' + esc(nTxt) + '</span>' +
          (d.net_ip_changes_today ? '<small dir="ltr">IP×' + Number(d.net_ip_changes_today) + '</small>' : '') +
        '</div>';
    }

    // 2. نتائج الخدمات الفورية + أزرار إزالة البرامج الثقيلة بضغطة واحدة
    var ev = String(d.last_event || '');
    if (ev === 'unblock_password' && d.last_event_at) {
      html += '<div class="spdc-svc-box warn">🔓 تم فتح الإنترنت محلياً بكلمة السر · ' + agoShort(d.last_event_at) + '</div>';
    } else if (ev === 'block_password' && d.last_event_at) {
      html += '<div class="spdc-svc-box">🔒 تم قفل الإنترنت محلياً · ' + agoShort(d.last_event_at) + '</div>';
    } else if (ev.indexOf('svc:') === 0) {
      var msg = ev.slice(4);
      var chipsHtml = '';
      var brk = msg.match(/\[\s*([^\]]+)\s*\]/);
      if (brk && brk[1] && /Startup|بدء التشغيل/i.test(msg)) {
        var apps = brk[1].split('|').map(function (x) { return x.trim(); }).filter(Boolean);
        if (apps.length) {
          chipsHtml =
            '<div class="spdc-startup-chips">' +
              '<span style="font-size:10.5px;color:#cbd5e1;width:100%;margin-bottom:2px;">اضغط على أي برنامج ثقيل لإلغائه وتعطيله فوراً:</span>' +
              apps.map(function (appName) {
                return (
                  '<button type="button" class="spdc-kill-chip" ' + (!on ? 'disabled' : '') +
                    ' data-spdc-rm-startup="' + esc(appName) + '"' +
                    ' data-id="' + esc(d.device_id) + '"' +
                    ' data-transport="' + pfx + '"' +
                    ' data-device-name="' + esc(name) + '"' +
                    ' title="تعطيل وإزالة «' + esc(appName) + '» من بدء التشغيل عن بُعد">' +
                    '✂️ إزالة ' + esc(appName) +
                  '</button>'
                );
              }).join('') +
            '</div>';
        }
      }
      html +=
        '<div class="spdc-svc-box">' +
          '<div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">' +
            '<strong style="font-size:11px;color:#6ee7b7;">⚡ آخر نتيجة خدمة منفذة</strong>' +
            '<span style="font-size:10.5px;color:var(--muted);">' + agoShort(d.last_event_at) + '</span>' +
          '</div>' +
          '<div style="font-size:11.5px;line-height:1.5;color:var(--text);word-break:break-word;">' + esc(msg) + '</div>' +
          chipsHtml +
        '</div>';
    }
    return html;
  }

  function renderInspector() {
    var box = document.getElementById('spdcInspector');
    if (!box) return;
    // لا نعيد رسم خانة الـ select لو المستخدم يفتحها الآن
    var ae = document.activeElement;
    if (ae && ae.tagName === 'SELECT' && box.contains(ae)) return;

    var d = currentList().find(function (x) { return x.device_id === st.selectedId; });
    if (!d) {
      box.innerHTML =
        '<div style="flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;color:var(--muted);gap:8px;padding:24px;">' +
          '<div style="font-size:32px;">🖥️</div>' +
          '<div style="font-weight:800;font-size:14px;color:var(--text);">مراقب الجهاز المباشر</div>' +
          '<div style="font-size:12px;">اختر أي جهاز من المصفوفة لعرض شاشته وعدّاداته وأدوات التحكم الكاملة</div>' +
        '</div>';
      return;
    }

    var on = Boolean(d.online);
    var bl = Boolean(d.blocked);
    var usb = Boolean(d.usb_blocked);
    var name = d.label || d.hostname || d.device_id;
    var pfx = d._transport || (st.source === 'lan' ? 'lan' : 'relay');

    // حساب نسب الرام والقرص C:
    var ramPct = Number(d.ram_used_pct || 0);
    var ramTot = Number(d.ram_total_gb || 0);
    var ramClr = ramPct >= 88 ? '#ef4444' : '#34d399';
    var ramSub = ramTot > 0 ? (ramTot + ' GB RAM' + (d.uptime_hours ? (' · ' + Math.round(d.uptime_hours) + 'h') : '')) : 'اضغط فحص الهارد';

    var diskTot = Number(d.disk_total_gb || 0);
    var diskFree = Number(d.disk_free_gb || 0);
    var diskUsedPct = diskTot > 0 ? Math.round(((diskTot - diskFree) / diskTot) * 100) : 0;
    var diskClr = (diskTot > 0 && diskFree < 12) ? '#ef4444' : ((diskTot > 0 && diskFree < 25) ? '#f59e0b' : '#EAC089');
    var diskSub = diskTot > 0 ? ('متاح ' + diskFree + 'G / ' + diskTot + 'G') : 'غير مقروء بعد';

    var cachedShot = st.shotCache[d.device_id] || '';
    var grpOpts = '<option value="">— القسم العام (افتراضي) —</option>' + st.groups.map(function (g) {
      return '<option value="' + esc(g.id) + '"' + (d.group_id === g.id ? ' selected' : '') + '>' + esc(g.name) + '</option>';
    }).join('');

    var spdCur = Number(d.throttle_kbps || 0);
    var spdOpts = SPEED_PRESETS.map(function (p) {
      return '<option value="' + p[0] + '"' + (p[0] === spdCur ? ' selected' : '') + '>' + p[1] + '</option>';
    }).join('');

    var sitesList = Array.isArray(d.sites) ? d.sites.filter(Boolean) : [];
    var deniedList = Array.isArray(d.denied) ? d.denied.filter(Boolean) : [];

    box.innerHTML =
      /* 1. رأس مراقب الجهاز */
      '<div class="spdc-ins-head">' +
        '<div style="min-width:0;flex:1;">' +
          '<div class="spdc-ins-title">' + esc(name) + '</div>' +
          '<div class="spdc-ins-sub">' +
            '<span style="color:' + (!on ? '#94a3b8' : (bl ? '#f87171' : '#34d399')) + '">● ' + (!on ? 'غير متصل' : (bl ? 'الإنترنت مقفول' : 'متصل ومفتوح')) + '</span>' +
            '<span class="mono" dir="ltr">' + esc(d.ip || '—') + '</span>' +
            '<span>· ' + agoShort(d.last_seen) + '</span>' +
          '</div>' +
        '</div>' +
        '<div style="display:flex;gap:5px;flex-shrink:0;">' +
          '<button type="button" class="sp-win-btn" data-rename-device="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-current-name="' + esc(d.label || '') + '" title="تعديل اسم الجهاز">✎</button>' +
          '<button type="button" class="sp-win-btn" style="color:#f87171;border-color:rgba(239,68,68,0.35);" data-delete-device="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="حذف الجهاز">🗑</button>' +
        '</div>' +
      '</div>' +

      /* 2. شاشة المعاينة الحية للموظف */
      '<div class="spdc-screen-frame">' +
        (cachedShot ? '<img src="' + cachedShot + '" alt="screen" id="spdcLiveShotImg">' : '') +
        '<span class="spdc-screen-badge" dir="ltr">' + esc(d.hostname || 'WORKSTATION') + ' · v' + esc(d.app_version || '1.0') + '</span>' +
        '<div class="spdc-screen-overlay">' +
          '<button type="button" class="spdc-pill-btn gold" id="spdcGrabInlineShotBtn" data-dev-id="' + esc(d.device_id) + '" ' + (!on ? 'disabled' : '') + '>📸 التقاط الشاشة هنا</button>' +
          '<button type="button" class="spdc-pill-btn" data-screen-device="' + esc(d.device_id) + '" data-rd-id="' + esc(d.rustdesk_id || '') + '" data-rd-pass="' + esc(d.rustdesk_password || '') + '" data-dev-ip="' + esc(d.ip || '') + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '">🗖 تكبير</button>' +
        '</div>' +
      '</div>' +

      /* 3. العدّادات الدائرية للرامات والقرص C: */
      '<div class="spdc-gauges">' +
        gaugeCircleHtml(ramPct, ramClr, (ramTot ? (ramPct + '%') : '—'), 'الرامات (RAM)', ramSub) +
        gaugeCircleHtml(diskUsedPct, diskClr, (diskTot ? (diskUsedPct + '%') : '—'), 'القرص C:', diskSub) +
      '</div>' +

      /* 4. لوحة التحكم المباشر والواضح بالحماية (قفل/فتح صريح بدون أي التباس) */
      '<div class="spdc-switches">' +
        '<div class="spdc-sw-box">' +
          '<div class="spdc-sw-lbl" style="margin-bottom:6px;color:' + (bl ? '#fca5a5' : '#6ee7b7') + ';">' + (bl ? '🔒 الإنترنت مقفول' : '🌐 الإنترنت مفتوح') + '</div>' +
          '<div class="spdc-dual-btns">' +
            '<button type="button" class="spdc-state-btn danger' + (bl ? ' active' : '') + '" ' + (!on ? 'disabled' : '') +
              ' data-dev-cmd="block" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '">🔒 قفل</button>' +
            '<button type="button" class="spdc-state-btn success' + (!bl && on ? ' active' : '') + '" ' + (!on ? 'disabled' : '') +
              ' data-dev-cmd="unblock" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '">🔓 فتح</button>' +
          '</div>' +
        '</div>' +
        '<div class="spdc-sw-box">' +
          '<div class="spdc-sw-lbl" style="margin-bottom:6px;color:' + (usb ? '#F5D096' : '#cbd5e1') + ';">' + (usb ? '🔌 منافذ USB مقفولة' : '🔓 منافذ USB مفتوحة') + '</div>' +
          '<div class="spdc-dual-btns">' +
            '<button type="button" class="spdc-state-btn gold' + (usb ? ' active' : '') + '" ' + (!on ? 'disabled' : '') +
              ' data-dev-cmd="usb_block" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '">🔌 قفل</button>' +
            '<button type="button" class="spdc-state-btn neutral' + (!usb && on ? ' active' : '') + '" ' + (!on ? 'disabled' : '') +
              ' data-dev-cmd="usb_unblock" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '">🔓 فتح</button>' +
          '</div>' +
        '</div>' +
      '</div>' +

      /* 5. شريط أيقونات الدعم والرقابة الفورية (4 أزرار كبيرة واضحة) */
      '<div class="spdc-dock-4">' +
        (d.rustdesk_id
          ? '<button type="button" class="spdc-act-tile" data-support-device="' + esc(d.rustdesk_id) + '" data-rd-pass="' + esc(d.rustdesk_password || '') + '" data-dev-ip="' + esc(d.ip || '') + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '"><span class="ic">🛠</span><span>RustDesk</span></button>'
          : '<a class="spdc-act-tile" href="https://rustdesk.com" target="_blank" rel="noopener" style="text-decoration:none;"><span class="ic">⬇</span><span>RustDesk</span></a>') +
        '<button type="button" class="spdc-act-tile" data-watch-device="' + esc(d.device_id) + '" data-rd-id="' + esc(d.rustdesk_id || '') + '" data-rd-pass="' + esc(d.rustdesk_password || '') + '" data-dev-ip="' + esc(d.ip || '') + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '"><span class="ic">👁</span><span>مشاهدة</span></button>' +
        '<button type="button" class="spdc-act-tile" data-camera-device="' + esc(d.device_id) + '" data-rd-id="' + esc(d.rustdesk_id || '') + '" data-rd-pass="' + esc(d.rustdesk_password || '') + '" data-dev-ip="' + esc(d.ip || '') + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '"><span class="ic">📷</span><span>الكاميرا</span></button>' +
        '<button type="button" class="spdc-act-tile" data-open-inventory="' + esc(d.device_id) + '" data-transport="' + pfx + '"><span class="ic">📋</span><span>المواصفات</span></button>' +
      '</div>' +

      /* 5b. شريط ثبات خط الإنترنت ونتائج فحص البرامج الثقيلة والخدمات الفورية */
      buildSpatialEventAndNetHtml(d, pfx, name, on) +

      /* 6. مصفوفة الصيانة الذكية واكتشاف وإزالة البرامج الثقيلة والطاقة عن بُعد (مكتملة 100%) */
      '<div class="spdc-maint-grid">' +
        '<button type="button" class="spdc-maint-btn" ' + (!on ? 'disabled' : '') + ' data-dev-cmd="scan_startup" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="اكتشاف البرامج الثقيلة التي تعمل مع بدء تشغيل الويندوز وتبطئ الجهاز">🚀 كشف البرامج الثقيلة</button>' +
        '<button type="button" class="spdc-maint-btn" ' + (!on ? 'disabled' : '') + ' data-dev-prompt-cmd="remove_startup" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="إلغاء وتعطيل برنامج ثقيل من بدء التشغيل عن بُعد">✂️ إزالة برنامج ثقيل</button>' +
        '<button type="button" class="spdc-maint-btn" ' + (!on ? 'disabled' : '') + ' data-dev-cmd="optimize_pc" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="مسح الملفات المؤقتة Temp وPrefetch وتفريغ سلة المحذوفات وDNS">🧹 تنظيف وتسريع</button>' +
        '<button type="button" class="spdc-maint-btn" ' + (!on ? 'disabled' : '') + ' data-dev-cmd="fix_printers" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="إصلاح خدمة Print Spooler ومسح مهام الطباعة المعلقة">🖨️ إصلاح الطابعات</button>' +
        '<button type="button" class="spdc-maint-btn" ' + (!on ? 'disabled' : '') + ' data-dev-prompt-cmd="msg" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="إظهار رسالة تنبيه فورية أعلى شاشة الموظف">📢 رسالة على الشاشة</button>' +
        '<button type="button" class="spdc-maint-btn" ' + (!on ? 'disabled' : '') + ' data-dev-cmd="refresh_health" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="فحص مساحة القرص C: واستهلاك الرامات الآن">💻 فحص C: والـ RAM</button>' +
        '<button type="button" class="spdc-maint-btn" ' + (!on ? 'disabled' : '') + ' data-dev-cmd="collect_inventory" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="سحب وتحديث بطاقة مواصفات الهاردوير الكاملة للجهاز">📋 سحب المواصفات</button>' +
        '<button type="button" class="spdc-maint-btn" ' + (!on ? 'disabled' : '') + ' data-dev-cmd="update_client" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="تحديث نسخة برنامج الموظف في الخلفية بصمت">⬆ تحديث الكلاينت</button>' +
        '<button type="button" class="spdc-maint-btn" ' + (!on ? 'disabled' : '') + ' data-dev-cmd="restart" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '">⟳ إعادة تشغيل</button>' +
        '<button type="button" class="spdc-maint-btn danger" ' + (!on ? 'disabled' : '') + ' data-dev-cmd="shutdown" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '">⏻ إيقاف التشغيل</button>' +
        '<button type="button" class="spdc-maint-btn" style="grid-column:1/-1;" ' + (!on ? 'disabled' : '') + ' data-dev-cmd="cancel_power" data-id="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-device-name="' + esc(name) + '" title="إلغاء مؤقت إيقاف التشغيل أو إعادة التشغيل خلال مهلة الـ 60 ثانية">✕ إلغاء الإيقاف / الريستارت المعلّق</button>' +
      '</div>' +

      /* 7. إعدادات القسم، السرعة، كلمة RustDesk، والمواقع */
      '<div class="spdc-policy-card">' +
        '<div class="spdc-form-row">' +
          '<label>القسم:</label>' +
          '<select class="spdc-select" data-dev-group="' + esc(d.device_id) + '" data-transport="' + pfx + '">' + grpOpts + '</select>' +
        '</div>' +
        '<div class="spdc-form-row">' +
          '<label>السرعة:</label>' +
          '<select class="spdc-select" data-throttle-input="' + esc(d.device_id) + '" data-transport="' + pfx + '">' + spdOpts + '</select>' +
          '<button type="button" class="sp-win-btn" data-throttle-apply="' + esc(d.device_id) + '" data-transport="' + pfx + '">تطبيق</button>' +
        '</div>' +
        (d.rustdesk_id
          ? '<div class="spdc-form-row" style="justify-content:space-between;">' +
              '<span class="mono" dir="ltr" style="font-size:11px;color:var(--muted);">ID: ' + esc(d.rustdesk_id) + '</span>' +
              '<button type="button" class="sp-win-btn" data-rdpass-device="' + esc(d.device_id) + '" data-transport="' + pfx + '" data-current-rdpass="' + esc(d.rustdesk_password || '') + '">🔑 كلمة RustDesk</button>' +
            '</div>'
          : '') +
        ((sitesList.length || deniedList.length)
          ? '<div style="display:flex;flex-wrap:wrap;gap:4px;padding-top:4px;border-top:1px solid rgba(255,255,255,0.08);">' +
              sitesList.slice(0, 4).map(function (s) { return '<span class="badge green" style="font-size:10px;padding:2px 7px;">✓ ' + esc(s) + '</span>'; }).join('') +
              deniedList.slice(0, 3).map(function (s) { return '<span class="badge red" style="font-size:10px;padding:2px 7px;">🚫 ' + esc(s) + '</span>'; }).join('') +
            '</div>'
          : '') +
      '</div>';
  }

  async function grabInlineScreenshot(devId) {
    var api = getApi();
    if (!api || !api.requestScreenshot || !api.getScreenshot) return;
    var found = currentList().find(function (x) { return x.device_id === devId; });
    var tr = (found && found._transport) ? found._transport : (st.source === 'lan' ? 'lan' : 'relay');
    var btn = document.getElementById('spdcGrabInlineShotBtn');
    if (btn) btn.textContent = '⏳ جاري الالتقاط...';
    try {
      await api.requestScreenshot(devId, tr, 'screen');
      setTimeout(async function () {
        try {
          var res = await api.getScreenshot(devId, tr);
          var b64 = res && (res.image_base64 || res.data || res.screenshot);
          if (b64) {
            st.shotCache[devId] = b64.indexOf('data:') === 0 ? b64 : ('data:image/jpeg;base64,' + b64);
            renderInspector();
          } else if (btn) {
            btn.textContent = '📸 التقاط الشاشة هنا';
          }
        } catch (e) {
          if (btn) btn.textContent = '📸 التقاط الشاشة هنا';
        }
      }, 1800);
    } catch (e) {
      if (btn) btn.textContent = '📸 التقاط الشاشة هنا';
    }
  }


  /* ── نافذة إرسال الرسائل الإدارية الفخمة متعددة الأسطر (فردية / لقسم محدد / جماعية للكل) ── */
  var bcTarget = { mode: 'all', deviceId: '', transport: 'relay', deviceName: '' };

  function ensureBroadcastModal() {
    if (document.getElementById('itkBroadcastModal')) return;
    var wrap = document.createElement('div');
    wrap.id = 'itkBroadcastModal';
    wrap.style.cssText = 'display:none;position:fixed;inset:0;z-index:99999;background:rgba(2,6,23,0.76);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);align-items:center;justify-content:center;padding:16px;';
    wrap.innerHTML =
      '<div style="width:100%;max-width:520px;border-radius:18px;background:#0f172a;border:1px solid rgba(217,160,91,0.55);box-shadow:0 24px 60px rgba(0,0,0,0.72);overflow:hidden;color:#f8fafc;font-family:inherit;" dir="rtl">' +
        '<div style="display:flex;align-items:center;justify-content:space-between;padding:14px 18px;background:linear-gradient(135deg,#131e33,#0f172a);border-bottom:1px solid rgba(255,255,255,0.09);">' +
          '<div style="display:flex;align-items:center;gap:10px;">' +
            '<span style="font-size:20px;">📢</span>' +
            '<div>' +
              '<strong id="itkBcTitle" style="font-size:14.5px;color:#F5D096;display:block;">إرسال رسالة تنبيه إدارية فورية</strong>' +
              '<span style="font-size:11px;color:#94a3b8;">تظهر في منتصف شاشة الموظف بتصميم رسمي ولا تُغلق بالخطأ أثناء الكتابة</span>' +
            '</div>' +
          '</div>' +
          '<button type="button" id="itkBcCloseBtn" style="background:transparent;border:1px solid rgba(255,255,255,0.16);color:#cbd5e1;border-radius:8px;width:30px;height:30px;cursor:pointer;font-weight:800;">✕</button>' +
        '</div>' +
        '<div style="padding:16px 18px;display:flex;flex-direction:column;gap:12px;">' +
          '<div id="itkBcScopeRow" style="display:flex;flex-direction:column;gap:5px;">' +
            '<label style="font-size:12px;font-weight:800;color:#cbd5e1;">الجهة المستهدفة:</label>' +
            '<select id="itkBcScopeSel" class="spdc-select" style="width:100%;height:36px;font-size:12.5px;background:#1e293b;color:#f8fafc;border:1px solid rgba(255,255,255,0.16);border-radius:10px;padding:0 10px;"></select>' +
          '</div>' +
          '<div style="display:flex;flex-wrap:wrap;gap:6px;">' +
            '<button type="button" class="spdc-pill-btn" data-bc-tpl="يرجى حفظ كافة الفواتير والعمل المفتوح فوراً لإجراء تحديث تقني سريع.">💾 حفظ العمل المفتوح</button>' +
            '<button type="button" class="spdc-pill-btn" data-bc-tpl="تنبيه من قسم IT: يرجى عدم إغلاق الجهاز الآن حتى اكتمال الصيانة الدورية.">🛠 صيانة عن بُعد</button>' +
            '<button type="button" class="spdc-pill-btn" data-bc-tpl="تذكير نهاية الشيفت: يرجى إغلاق المتصفح وحفظ التقارير قبل المغادرة.">🕒 تذكير نهاية الشيفت</button>' +
          '</div>' +
          '<div style="display:flex;flex-direction:column;gap:5px;">' +
            '<label style="font-size:12px;font-weight:800;color:#cbd5e1;">نص الرسالة (يدعم عدة أسطر):</label>' +
            '<textarea id="itkBcText" rows="4" maxlength="400" placeholder="اكتب رسالتك للموظفين هنا..." style="width:100%;box-sizing:border-box;border-radius:12px;background:#1e293b;color:#f8fafc;border:1px solid rgba(255,255,255,0.18);padding:11px 13px;font-family:inherit;font-size:14px;line-height:1.65;resize:vertical;"></textarea>' +
          '</div>' +
        '</div>' +
        '<div style="display:flex;align-items:center;justify-content:space-between;padding:12px 18px;background:#0b1220;border-top:1px solid rgba(255,255,255,0.08);">' +
          '<span id="itkBcHint" style="font-size:11.5px;color:#6ee7b7;font-weight:700;">✓ سيصلك إشعار تأكيد فور ضغط الموظف على «تم الاطلاع»</span>' +
          '<div style="display:flex;gap:8px;">' +
            '<button type="button" class="spdc-pill-btn" id="itkBcCancelBtn">إلغاء</button>' +
            '<button type="button" class="spdc-pill-btn gold" id="itkBcSendBtn" style="padding:0 18px;height:34px;font-size:13px;">📢 إرسال الآن</button>' +
          '</div>' +
        '</div>' +
      '</div>';
    document.body.appendChild(wrap);

    function closeBc() { wrap.style.display = 'none'; }
    document.getElementById('itkBcCloseBtn').addEventListener('click', closeBc);
    document.getElementById('itkBcCancelBtn').addEventListener('click', closeBc);
    wrap.addEventListener('click', function (ev) { if (ev.target === wrap) closeBc(); });

    wrap.addEventListener('click', function (ev) {
      var tplBtn = ev.target && ev.target.closest && ev.target.closest('[data-bc-tpl]');
      if (tplBtn) {
        var ta = document.getElementById('itkBcText');
        if (ta) { ta.value = tplBtn.getAttribute('data-bc-tpl') || ''; ta.focus(); }
      }
    });

    document.getElementById('itkBcSendBtn').addEventListener('click', async function () {
      var ta = document.getElementById('itkBcText');
      var txt = ta ? ta.value.trim() : '';
      if (!txt) { if (ta) ta.focus(); return; }
      var api = getApi();
      if (!api) return;
      var btn = document.getElementById('itkBcSendBtn');
      btn.disabled = true;
      var oldLbl = btn.textContent;
      btn.textContent = '⏳ جاري الإرسال...';
      var cmdPayload = 'msg:' + txt;
      var actor = window.currentAdminUser || 'admin';
      var role = window.currentAdminRole || 'super';
      try {
        if (bcTarget.mode === 'device') {
          var fn = (bcTarget.transport === 'relay' && api.sendRelayCommand) ? api.sendRelayCommand : api.sendDeviceCommand;
          if (fn) await fn(bcTarget.deviceId, cmdPayload, actor, role);
        } else {
          var scopeVal = (document.getElementById('itkBcScopeSel') || {}).value || 'all';
          if (scopeVal === 'all') {
            var jobs = [];
            if (api.sendRelayCommand) jobs.push(api.sendRelayCommand('*', cmdPayload, actor, role).catch(function () {}));
            if (api.sendDeviceCommand) jobs.push(api.sendDeviceCommand('*', cmdPayload, actor, role).catch(function () {}));
            await Promise.all(jobs);
          } else if (scopeVal === 'relay' && api.sendRelayCommand) {
            await api.sendRelayCommand('*', cmdPayload, actor, role);
          } else if (scopeVal === 'lan' && api.sendDeviceCommand) {
            await api.sendDeviceCommand('*', cmdPayload, actor, role);
          } else if (scopeVal.indexOf('grp:') === 0 && api.sendGroupCommand) {
            await api.sendGroupCommand(scopeVal.slice(4), cmdPayload, actor, role);
          }
        }
        closeBc();
        var toastEl = document.getElementById('toast');
        if (toastEl) {
          toastEl.textContent = bcTarget.mode === 'device'
            ? ('📢 تم إرسال الرسالة إلى "' + bcTarget.deviceName + '"')
            : '📢 تم إرسال الرسالة الإدارية بنجاح';
          toastEl.className = 'toast show';
          setTimeout(function () { toastEl.classList.remove('show'); }, 3200);
        }
        setTimeout(refreshCockpitData, 1200);
      } finally {
        btn.disabled = false;
        btn.textContent = oldLbl;
      }
    });
  }

  function openBroadcastComposer(opts) {
    ensureBroadcastModal();
    bcTarget = Object.assign({ mode: 'all', deviceId: '', transport: 'relay', deviceName: '' }, opts || {});
    var modal = document.getElementById('itkBroadcastModal');
    var titleEl = document.getElementById('itkBcTitle');
    var scopeRow = document.getElementById('itkBcScopeRow');
    var scopeSel = document.getElementById('itkBcScopeSel');
    var ta = document.getElementById('itkBcText');
    if (bcTarget.mode === 'device') {
      if (titleEl) titleEl.textContent = '📢 رسالة تنبيه فورية إلى: ' + (bcTarget.deviceName || 'الموظف');
      if (scopeRow) scopeRow.style.display = 'none';
    } else {
      if (titleEl) titleEl.textContent = '📢 إرسال رسالة إدارية جماعية للشاشات';
      if (scopeRow) scopeRow.style.display = 'flex';
      if (scopeSel) {
        scopeSel.innerHTML =
          '<option value="all">⚡ جميع الأجهزة المتصلة (الفروع السحابية + الشبكة المحلية)</option>' +
          '<option value="relay">☁️ أجهزة الفروع السحابية فقط (Relay)</option>' +
          '<option value="lan">🌐 أجهزة الشبكة المحلية فقط (LAN)</option>' +
          st.groups.map(function (g) {
            return '<option value="grp:' + esc(g.id) + '">🏢 قسم / مجموعة: ' + esc(g.name) + '</option>';
          }).join('');
        if (st.groupFilter) scopeSel.value = 'grp:' + st.groupFilter;
        else if (st.source === 'relay') scopeSel.value = 'relay';
        else if (st.source === 'lan') scopeSel.value = 'lan';
        else scopeSel.value = 'all';
      }
    }
    if (ta && !ta.value.trim()) {
      ta.value = 'تنبيه من إدارة تكنولوجيا المعلومات (IT): يرجى حفظ العمل المفتوح.';
    }
    modal.style.display = 'flex';
    setTimeout(function () { if (ta) { ta.focus(); ta.select(); } }, 40);
  }

  function bindCockpitEvents() {
    var sInp = document.getElementById('spdcSearchInput');
    if (sInp) {
      sInp.addEventListener('input', function () {
        st.search = sInp.value.trim();
        renderGrid();
      });
    }

    document.addEventListener('click', function (ev) {
      var el = (ev.target && ev.target.nodeType === 3) ? ev.target.parentElement : ev.target;
      if (!el || !el.closest) return;
      var singleMsg = el.closest('[data-dev-prompt-cmd="msg"]');
      if (singleMsg) {
        ev.preventDefault();
        ev.stopPropagation();
        var menu = singleMsg.closest('details.power-menu');
        if (menu) menu.open = false;
        openBroadcastComposer({
          mode: 'device',
          deviceId: singleMsg.getAttribute('data-id') || '',
          transport: singleMsg.getAttribute('data-transport') || 'relay',
          deviceName: singleMsg.getAttribute('data-device-name') || 'الجهاز'
        });
        return;
      }
      if (el.closest('#broadcastAllLanBtn')) {
        ev.preventDefault();
        ev.stopPropagation();
        openBroadcastComposer({ mode: 'all' });
        var sel1 = document.getElementById('itkBcScopeSel');
        if (sel1) sel1.value = 'lan';
        return;
      }
      if (el.closest('#relayBroadcastAllBtn')) {
        ev.preventDefault();
        ev.stopPropagation();
        openBroadcastComposer({ mode: 'all' });
        var sel2 = document.getElementById('itkBcScopeSel');
        if (sel2) sel2.value = 'relay';
        return;
      }
    }, true);

    document.addEventListener('click', function (e) {
      var t = (e.target && e.target.nodeType === 3) ? e.target.parentElement : e.target;
      if (!t || !t.closest) return;

      var srcBtn = t.closest('[data-spdc-src]');
      if (srcBtn) {
        st.source = srcBtn.getAttribute('data-spdc-src') || 'all';
        st.selectedId = '';
        var sBtns = document.querySelectorAll('[data-spdc-src]');
        for (var i = 0; i < sBtns.length; i++) sBtns[i].classList.toggle('active', sBtns[i] === srcBtn);
        refreshCockpitData();
        return;
      }

      var grpBtn = t.closest('[data-spdc-grp]');
      if (grpBtn) {
        st.groupFilter = grpBtn.getAttribute('data-spdc-grp') || '';
        renderSidebar();
        renderGrid();
        return;
      }

      var stBtn = t.closest('[data-spdc-st]');
      if (stBtn) {
        st.statusFilter = stBtn.getAttribute('data-spdc-st') || 'all';
        renderSidebar();
        renderGrid();
        return;
      }

      // اختيار بلاطة جهاز من المصفوفة (مع تجاهل الضغط المباشر على زر السويتش أو RustDesk داخلها)
      var tile = t.closest('[data-spdc-select]');
      if (tile && !t.closest('button')) {
        st.selectedId = tile.getAttribute('data-spdc-select') || '';
        renderGrid();
        renderInspector();
        return;
      }

      if (t.closest('#spdcGrabInlineShotBtn')) {
        var did = t.closest('#spdcGrabInlineShotBtn').getAttribute('data-dev-id');
        if (did) grabInlineScreenshot(did);
        return;
      }

      var useRelayBulk = st.source === 'relay' || (st.source === 'all' && st.relayDevices.length >= st.lanDevices.length);
      if (t.closest('#spdcBlockAll')) {
        var b = document.getElementById(useRelayBulk ? 'relayBlockAllBtn' : 'blockAllBtn');
        if (b) b.click();
        setTimeout(refreshCockpitData, 600);
        return;
      }
      if (t.closest('#spdcUnblockAll')) {
        var u = document.getElementById(useRelayBulk ? 'relayUnblockAllBtn' : 'unblockAllBtn');
        if (u) u.click();
        setTimeout(refreshCockpitData, 600);
        return;
      }
      if (t.closest('#spdcOptAll')) {
        var o = document.getElementById(useRelayBulk ? 'relayOptimizeAllBtn' : 'optimizeAllLanBtn');
        if (o) o.click();
        return;
      }
      if (t.closest('#spdcMsgAll')) {
        openBroadcastComposer({ mode: 'all' });
        return;
      }
      if (t.closest('#spdcExcelBtn')) {
        var ex = document.getElementById(useRelayBulk ? 'exportRelayInventoryCsvBtn' : 'exportLanInventoryCsvBtn') || document.getElementById('exportLanInventoryCsvBtn');
        if (ex) ex.click();
        return;
      }
      if (t.closest('#spdcPairInfoBtn')) {
        var dr = document.getElementById('spdcPairDrawer');
        if (dr) {
          var show = dr.style.display === 'none';
          dr.style.display = show ? 'flex' : 'none';
          var uEl = document.getElementById('serverUrl');
          var tEl = document.getElementById('serverToken');
          if (uEl && document.getElementById('spdcSrvUrlTxt')) document.getElementById('spdcSrvUrlTxt').textContent = uEl.textContent;
          if (tEl && document.getElementById('spdcSrvTokTxt')) document.getElementById('spdcSrvTokTxt').textContent = tEl.textContent;
          var cgSel = document.getElementById('spdcCloudGroupSel');
          if (cgSel) {
            var curVal = cgSel.value;
            var salesGrp = st.groups.find(function (g) { return /sales|سيلز|مبيعات/i.test(g.name || ''); });
            cgSel.innerHTML = '<option value="">— القسم العام (حجب افتراضي) —</option>' + st.groups.map(function (g) {
              return '<option value="' + esc(g.id) + '">' + esc(g.name) + ' (حجب تلقائي)</option>';
            }).join('');
            if (curVal) cgSel.value = curVal;
            else if (st.groupFilter) cgSel.value = st.groupFilter;
            else if (salesGrp) cgSel.value = salesGrp.id;
          }
        }
        return;
      }
      if (t.closest('#spdcGenCloudTokenBtn')) {
        var genBtn = t.closest('#spdcGenCloudTokenBtn');
        var apiPair = getApi();
        if (apiPair && apiPair.createPairingToken) {
          var lblInp = document.getElementById('spdcCloudLabelInp');
          var grpSel = document.getElementById('spdcCloudGroupSel');
          var lblVal = lblInp ? lblInp.value.trim() : '';
          var grpVal = grpSel ? grpSel.value : '';
          genBtn.disabled = true;
          var oldTxt = genBtn.textContent;
          genBtn.textContent = '⏳ جاري التوليد...';
          apiPair.createPairingToken(lblVal, grpVal).then(function (res) {
            genBtn.disabled = false;
            genBtn.textContent = oldTxt;
            var tok = res && res.token;
            if (tok) {
              var box = document.getElementById('spdcCloudTokenResult');
              var codeEl = document.getElementById('spdcCloudTokenCode');
              if (codeEl) codeEl.textContent = tok;
              if (box) box.style.display = 'inline-flex';
              try { navigator.clipboard.writeText(tok); } catch (e) { }
            }
          }).catch(function () {
            genBtn.disabled = false;
            genBtn.textContent = oldTxt;
          });
        }
        return;
      }
      if (t.closest('#spdcCopyCloudTokenBtn')) {
        var cEl = document.getElementById('spdcCloudTokenCode');
        if (cEl && cEl.textContent) {
          try { navigator.clipboard.writeText(cEl.textContent); } catch (e) { }
          var cpBtn = t.closest('#spdcCopyCloudTokenBtn');
          cpBtn.textContent = '✓ تم النسخ';
          setTimeout(function () { cpBtn.textContent = '📋 نسخ'; }, 1400);
        }
        return;
      }
      if (t.closest('#spdcRefreshBtn')) {
        refreshCockpitData();
        return;
      }
      if (t.closest('#spdcSwitchStripsBtn')) {
        var v = document.getElementById('view-devices');
        if (v) v.setAttribute('data-dev-layout', 'strips');
        return;
      }

      // إزالة برنامج بدء تشغيل ثقيل بضغطة واحدة مباشرة من شارة النتيجة داخل المراقب الفضائي
      var rmChip = t.closest('[data-spdc-rm-startup]');
      if (rmChip) {
        var appTarget = rmChip.getAttribute('data-spdc-rm-startup') || '';
        var rmDid = rmChip.getAttribute('data-id') || '';
        var rmTr = rmChip.getAttribute('data-transport') || 'relay';
        var rmDevName = rmChip.getAttribute('data-device-name') || 'الجهاز';
        if (appTarget && rmDid && confirm('✂️ هل تريد تعطيل وإزالة البرنامج الثقيل «' + appTarget + '» من بدء التشغيل على "' + rmDevName + '"؟')) {
          var apiRm = getApi();
          if (apiRm) {
            rmChip.disabled = true;
            rmChip.textContent = '⏳ جاري الإزالة...';
            var sendRm = (rmTr === 'relay' && apiRm.sendRelayCommand) ? apiRm.sendRelayCommand : apiRm.sendDeviceCommand;
            if (sendRm) {
              sendRm(rmDid, 'remove_startup:' + appTarget, window.currentAdminUser || 'admin', window.currentAdminRole || 'super')
                .then(function () {
                  setTimeout(refreshCockpitData, 1400);
                  setTimeout(refreshCockpitData, 3200);
                })
                .catch(function () { rmChip.disabled = false; });
            }
          }
        }
        return;
      }

      if (t.closest('#spDevCockpit [data-dev-prompt-cmd]')) {
        setTimeout(refreshCockpitData, 1500);
        setTimeout(refreshCockpitData, 3500);
      }

            // بعد أي أمر قفل/فتح/USB نحدّث المصفوفة والمراقب فوراً وتلقائياً
      var cmdBtn = t.closest('#spDevCockpit [data-dev-cmd]');
      if (cmdBtn) {
        var cType = cmdBtn.getAttribute('data-dev-cmd');
        var cDid = cmdBtn.getAttribute('data-id');
        var targetDev = currentList().find(function (x) { return x.device_id === cDid; });
        if (targetDev) {
          if (cType === 'block') targetDev.blocked = true;
          else if (cType === 'unblock') targetDev.blocked = false;
          else if (cType === 'usb_block') targetDev.usb_blocked = true;
          else if (cType === 'usb_unblock') targetDev.usb_blocked = false;
          renderSidebar();
          renderGrid();
          renderInspector();
        }
        setTimeout(refreshCockpitData, 550);
        setTimeout(refreshCockpitData, 2200);
        setTimeout(refreshCockpitData, 4200);
      }
    });

    // عند تغيير مجموعة الجهاز (مثل نقله إلى Sales) داخل الوضع الفضائي: إلغاء تركيز القائمة وتحديث الحالة فوراً
    document.addEventListener('change', function (e) {
      var t = e.target;
      if (!t || !t.closest) return;
      var sel = t.closest('#spDevCockpit [data-dev-group]');
      if (!sel) return;
      var did = sel.getAttribute('data-dev-group');
      var gid = sel.value || '';
      try { sel.blur(); } catch (_) { }
      var devObj = currentList().find(function (x) { return x.device_id === did; });
      var grpObj = st.groups.find(function (g) { return g.id === gid; });
      if (devObj) {
        devObj.group_id = gid;
        if (!grpObj || grpObj.mode !== 'blacklist') {
          devObj.blocked = true;
        }
        if (grpObj && typeof grpObj.usb_block === 'boolean') {
          devObj.usb_blocked = grpObj.usb_block;
        }
        renderSidebar();
        renderGrid();
        renderInspector();
      }
      setTimeout(refreshCockpitData, 500);
      setTimeout(refreshCockpitData, 1800);
    });
  }

  // واجهة عامة ليتمكن شريط Spotlight وغرفة القيادة من تحديد جهاز مباشر داخل المراقب
  window.itkSpatialSelectDevice = function (deviceId, transportHint) {
    if (!deviceId) return;
    if (transportHint && st.source !== 'all' && st.source !== transportHint) {
      st.source = 'all';
      var sBtns = document.querySelectorAll('[data-spdc-src]');
      for (var i = 0; i < sBtns.length; i++) {
        sBtns[i].classList.toggle('active', sBtns[i].getAttribute('data-spdc-src') === 'all');
      }
    }
    st.selectedId = deviceId;
    var v = document.getElementById('view-devices');
    if (v) v.removeAttribute('data-dev-layout');
    refreshCockpitData();
  };

  function boot() {
    mountCockpit();
    setInterval(function () {
      var v = document.getElementById('view-devices');
      if (!isExec() || document.visibilityState === 'hidden') return;
      if (v && (v.classList.contains('active') || v.classList.contains('sp-secondary-active'))) {
        refreshCockpitData();
      }
    }, 3500);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();

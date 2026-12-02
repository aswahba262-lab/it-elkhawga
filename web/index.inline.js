(function () {
  const api = window.electronAPI;
  const $ = (id) => document.getElementById(id);

  let isBlocked = false;
  let selectedMode = 'whitelist';
  let devicesTimer = null;
  let relayTimer = null;
  let authToken = (api && api.getAuthToken && api.getAuthToken()) || '';
  let currentAdminUser = '';
  let currentAdminRole = '';
  window.currentAdminUser = '';
  window.currentAdminRole = '';

  const esc = (s) => {
    const d = document.createElement('div');
    d.textContent = s == null ? '' : String(s);
    return d.innerHTML;
  };
  const TRASH = '<svg class="icon" viewBox="0 0 24 24"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 002 2h6a2 2 0 002-2l1-12M9 7V4h6v3"/></svg>';

  function toast(msg, type = 'success') {
    const t = $('toast');
    if (!t) return;
    t.textContent = msg;
    t.className = 'toast ' + type + ' show';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { t.className = 'toast'; }, 3000);
  }

  /* ---------- Auth & Session ---------- */
  function getTokenPayload(tok = authToken) {
    if (!tok) return null;
    try {
      const parts = tok.split('.');
      if (parts.length < 2) return null;
      const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
      const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
      const json = decodeURIComponent(escape(atob(padded)));
      return JSON.parse(json);
    } catch (e) {
      return null;
    }
  }

  function isTokenValid(tok = authToken) {
    const p = getTokenPayload(tok);
    if (!p || !p.sub) return false;
    const now = Math.floor(Date.now() / 1000);
    return !p.exp || p.exp > now;
  }

  const SCOPED_MANAGER_ROLES = new Set(['branch_manager', 'area_manager', 'sales_manager']);
  const ROLE_AR_LABELS = {
    super: 'سوبر أدمن (Super)',
    admin: 'مدير نظام (Admin)',
    support: 'دعم فني (Support)',
    viewer: 'مشاهدة فقط (Viewer)',
    branch_manager: '🏢 مدير فرع',
    area_manager: '🗺️ مدير منطقة',
    sales_manager: '📊 مدير مبيعات',
  };

  function isScopedBranchRole(roleVal = currentAdminRole) {
    return SCOPED_MANAGER_ROLES.has(String(roleVal || '').trim().toLowerCase());
  }

  function hasSuperAdminAccess() {
    return String(currentAdminRole || '').toLowerCase() === 'super';
  }

  function canManageAdminUsers() {
    return hasSuperAdminAccess() && Boolean((currentAdminUser || '').trim());
  }

  function updateAdminUi() {
    const isSuper = hasSuperAdminAccess();
    const roleLower = String(currentAdminRole || '').toLowerCase();
    const isViewer = roleLower === 'viewer' || isScopedBranchRole(roleLower);
    const isScoped = isScopedBranchRole(roleLower);
    document.body.classList.toggle('scoped-branch-role', Boolean(currentAdminUser && isScoped));
    window.isScopedBranchManager = Boolean(currentAdminUser && isScoped);

    document.querySelectorAll('[data-admin-edit],[data-admin-remove]').forEach((el) => {
      el.style.display = isSuper ? '' : 'none';
    });
    const saveAdminBtn = $('saveAdminBtn');
    if (saveAdminBtn) saveAdminBtn.disabled = !isSuper;

    const badge = $('currentAdminBadge');
    if (badge) {
      if (currentAdminUser) {
        const niceRole = ROLE_AR_LABELS[roleLower] || String(currentAdminRole || 'admin').toUpperCase();
        badge.textContent = currentAdminUser + ' · ' + niceRole;
      } else {
        badge.textContent = 'ADMIN';
      }
    }
    const logoutBtn = $('logoutBtn');
    if (logoutBtn) {
      logoutBtn.style.display = currentAdminUser ? '' : 'none';
    }
    if (isViewer) {
      if ($('blockBtn')) $('blockBtn').disabled = true;
      if ($('unblockBtn')) $('unblockBtn').disabled = true;
    }
    if ($('cctvSubTabDvrAdminBtn')) {
      $('cctvSubTabDvrAdminBtn').style.display = isViewer ? 'none' : '';
    }
    if ($('cctvSubTabManageBtn')) {
      $('cctvSubTabManageBtn').style.display = isViewer ? 'none' : '';
    }
  }

  let latestClientVersion = '1.2.5';
  const SAVED_LOGIN_KEY = 'ibp_saved_admin_creds_v1';

  function compareSemver(a, b) {
    const pa = String(a || '0.0.0').trim().replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
    const pb = String(b || '0.0.0').trim().replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
    for (let i = 0; i < 3; i++) {
      const da = pa[i] || 0;
      const db = pb[i] || 0;
      if (da !== db) return da - db;
    }
    return 0;
  }

  function loadRememberedLogin() {
    try {
      const raw = localStorage.getItem(SAVED_LOGIN_KEY);
      if (!raw) return null;
      const obj = JSON.parse(decodeURIComponent(escape(atob(raw))));
      if (obj && typeof obj.u === 'string') return obj;
    } catch (e) { }
    return null;
  }

  function persistRememberedLogin(username, password, remember) {
    try {
      if (remember && username) {
        const enc = btoa(unescape(encodeURIComponent(JSON.stringify({ u: username, p: password || '' }))));
        localStorage.setItem(SAVED_LOGIN_KEY, enc);
      } else {
        localStorage.removeItem(SAVED_LOGIN_KEY);
      }
    } catch (e) { }
  }

  function applyRememberedLoginFields() {
    const saved = loadRememberedLogin();
    const uEl = $('loginUser');
    const pEl = $('loginPass');
    const rEl = $('loginRemember');
    if (saved) {
      if (uEl && !uEl.value) uEl.value = saved.u || '';
      if (pEl && !pEl.value) pEl.value = saved.p || '';
      if (rEl) rEl.checked = true;
    }
  }

  function syncSessionIdentity(username, role, token, remember) {
    authToken = token || '';
    currentAdminUser = username || '';
    currentAdminRole = role || '';
    window.currentAdminUser = currentAdminUser;
    window.currentAdminRole = currentAdminRole;
    if (api && api.setAuthToken) api.setAuthToken(authToken, remember);
    updateAdminUi();
  }

  function showLoginModal(errMsg = '') {
    const modal = $('loginModal');
    if (!modal) return;
    const errEl = $('loginError');
    if (errEl) {
      errEl.textContent = errMsg;
      errEl.style.display = errMsg ? 'block' : 'none';
    }
    applyRememberedLoginFields();
    modal.classList.add('show');
    document.body.classList.add('auth-locked');
    setTimeout(() => {
      const u = $('loginUser');
      const p = $('loginPass');
      if (u && !u.value) u.focus();
      else if (p && !p.value) p.focus();
    }, 60);
  }

  function hideLoginModal() {
    const modal = $('loginModal');
    if (modal) modal.classList.remove('show');
    document.body.classList.remove('auth-locked');
    const errEl = $('loginError');
    if (errEl) {
      errEl.textContent = '';
      errEl.style.display = 'none';
    }
  }

  async function submitModalLogin() {
    const username = ($('loginUser') && $('loginUser').value || '').trim();
    const password = ($('loginPass') && $('loginPass').value) || '';
    const remember = $('loginRemember') ? Boolean($('loginRemember').checked) : true;
    if (!username || !password) {
      showLoginModal('أدخل اسم المستخدم وكلمة المرور');
      return;
    }
    const btn = $('loginBtn');
    const orig = btn ? btn.innerHTML : 'دخول';
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> جاري التحقق...';
    }
    try {
      const res = await api.adminLogin(username, password, remember);
      if (res && res.success) {
        persistRememberedLogin(username, password, remember);
        syncSessionIdentity(res.username || username, res.role || 'admin', res.token || '', remember);
        if (!remember && $('loginPass')) $('loginPass').value = '';
        hideLoginModal();
        toast('مرحباً ' + (res.username || username));
        await bootDashboardData();
      } else {
        showLoginModal((res && res.error) || 'اسم المستخدم أو كلمة المرور غير صحيحة');
      }
    } catch (e) {
      showLoginModal('حدث خطأ أثناء تسجيل الدخول: ' + (e.message || e));
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = orig;
      }
    }
  }

  // الفورم يستقبل Enter وزر "دخول" معاً عبر submit (بدون إرسال مزدوج).
  if ($('loginForm')) {
    $('loginForm').addEventListener('submit', (e) => {
      e.preventDefault();
      if (!$('loginBtn').disabled) submitModalLogin();
    });
  }
  if ($('loginPassToggle')) {
    $('loginPassToggle').addEventListener('click', () => {
      const p = $('loginPass');
      const show = p.type === 'password';
      p.type = show ? 'text' : 'password';
      $('loginPassToggle').classList.toggle('on', show);
      $('loginPassToggle').title = show ? 'إخفاء كلمة المرور' : 'إظهار كلمة المرور';
      p.focus();
    });
  }

  if ($('loginRemember')) {
    $('loginRemember').addEventListener('change', (e) => {
      if (!e.target.checked) {
        persistRememberedLogin('', '', false);
      }
    });
  }

  // لا نعرض عنوان IP الداخلي للسيرفر في شاشة الدخول قبل المصادقة حفاظاً على سرية الشبكة الداخلية.
  function updateAuthServerStatus() {
    const el = $('authServerStatus');
    if (!el) return;
    el.classList.add('ok');
    if (el.lastElementChild) {
      el.lastElementChild.textContent = '🔒 اتصال مشفّر وآمن — بوابة الإدارة المعتمدة';
    }
  }
  updateAuthServerStatus();

  if ($('logoutBtn')) {
    $('logoutBtn').addEventListener('click', () => {
      syncSessionIdentity('', '', '');
      if (devicesTimer) { clearInterval(devicesTimer); devicesTimer = null; }
      stopRelayTimer();
      stopBlockedAttempts();
      showLoginModal();
      toast('تم تسجيل الخروج');
    });
  }

  /* ---------- Navigation ---------- */
  document.querySelectorAll('.nav-item').forEach((item) => {
    item.addEventListener('click', () => {
      document.querySelectorAll('.nav-item').forEach((n) => n.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      item.classList.add('active');
      $('view-' + item.dataset.view).classList.add('active');
      $('pageTitle').textContent = item.dataset.title;
      $('pageSub').textContent = item.dataset.sub;
      if (item.dataset.view === 'logs') loadLogs();
      if (item.dataset.view === 'devices') { loadServerInfo(); loadDevices(); }
      if (item.dataset.view === 'admins') loadAdminUsers();
      if (item.dataset.view === 'relay') { loadRelayConfig(); loadRelayDevices(); startRelayTimer(); }
      if (item.dataset.view === 'alerts') { loadAlerts(); loadAudit(); startRelayTimer(); }
      else if (item.dataset.view === 'archive') { loadArchiveFiles(); startRelayTimer(); }
      else if (item.dataset.view === 'dashboard') { startRelayTimer(); loadKpis(); }
      else if (item.dataset.view !== 'relay') { stopRelayTimer(); }
      if (item.dataset.view === 'groups') { loadGroups(); }
      if (item.dataset.view === 'wabot') { loadWaBotStatus(false); startWaBotPoll(); }
      else { stopWaBotPoll(); }
      if (item.dataset.view === 'cameras') { openCamerasView(); }
      else { stopCctvWall(); }
      if (item.dataset.view === 'biometrics') { openBiometricsView(); }
      else { stopBiometricsPoll(); }
    });
  });

  /* ---------- Status ---------- */
  function renderStatus() {
    $('hero').classList.toggle('blocked', isBlocked);
    $('ringIcon').textContent = isBlocked ? '🔒' : '🌐';
    $('heroTitle').textContent = isBlocked ? 'الإنترنت مقفول' : 'الإنترنت مفتوح';
    $('heroTitle').className = 'hero-title ' + (isBlocked ? 'blocked' : 'ok');
    $('heroDesc').textContent = isBlocked ? 'المواقع المسموحة فقط متاحة على هذا الجهاز' : 'جميع المواقع متاحة على هذا الجهاز';
    $('sideDot').className = 'dot' + (isBlocked ? ' blocked' : '');
    $('sideStatus').textContent = isBlocked ? 'الإنترنت مقفول' : 'الإنترنت مفتوح';
    const isViewer = String(currentAdminRole || '').toLowerCase() === 'viewer';
    $('blockBtn').disabled = isViewer || isBlocked;
    $('unblockBtn').disabled = isViewer || !isBlocked;
  }

  async function loadStatus() {
    isBlocked = await api.getStatus();
    renderStatus();
  }

  api.onStatusUpdate((s) => { isBlocked = s; renderStatus(); });

  async function runAction(btn, busyText, fn, okMsg, failMsg) {
    const original = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> ' + busyText;
    try {
      const r = await fn();
      if (r && r.success) toast(okMsg);
      else toast((r && r.error) || failMsg, 'error');
    } catch (e) {
      toast('حدث خطأ: ' + (e && e.message ? e.message : e), 'error');
    }
    btn.innerHTML = original;
    await loadStatus();
  }

  $('blockBtn').addEventListener('click', () =>
    runAction($('blockBtn'), 'جاري القفل...', () => api.blockInternet(currentAdminUser, currentAdminRole), 'تم قفل الإنترنت', 'فشل القفل')
  );

  function doUnblock(pw) {
    runAction($('unblockBtn'), 'جاري الفتح...', () => api.unblockInternet(pw, currentAdminUser, currentAdminRole), 'تم فتح الإنترنت', 'فشل الفتح');
  }

  $('unblockBtn').addEventListener('click', async () => {
    const c = await api.getConfig();
    if (!c.has_password) { doUnblock(''); return; }
    $('passInput').value = '';
    $('passModal').classList.add('show');
    $('passInput').focus();
  });
  $('passCancel').addEventListener('click', () => $('passModal').classList.remove('show'));
  $('passOk').addEventListener('click', () => {
    const pw = $('passInput').value;
    $('passModal').classList.remove('show');
    doUnblock(pw);
  });
  $('passInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('passOk').click(); });

  /* ---------- Sites ---------- */
  function renderList(el, sites, removable, emptyText) {
    if (!sites.length) { el.innerHTML = '<div class="empty">' + emptyText + '</div>'; return; }
    el.innerHTML = sites.map((s) =>
      '<div class="list-item"><span>' + esc(s) + '</span>' +
      (removable ? '<button class="icon-btn" data-remove="' + esc(s) + '" data-kind="' + removable + '" title="حذف">' + TRASH + '</button>' : '') +
      '</div>').join('');
  }

  async function loadSites() {
    const allowed = await api.getAllowedSites();
    const blocked = await api.getBlockedSites();
    renderList($('allowedList'), allowed, 'allowed', 'لا توجد مواقع مسموحة');
    renderList($('blockedList'), blocked, 'blocked', 'لا توجد مواقع مقفولة');
    $('kpiAllowed').textContent = allowed.length;
    $('kpiBlocked').textContent = blocked.length;
    renderPolicyBar(allowed.length, blocked.length);
  }

  /* ---------- مؤشرات الرئيسية (SVG بدون مكتبات) ---------- */
  const RING_LEN = 2 * Math.PI * 50;
  let policyCounts = { allowed: 0, blocked: 0 };

  function setRing(barId, pct) {
    const bar = $(barId);
    if (!bar) return;
    bar.style.strokeDasharray = RING_LEN.toFixed(1);
    bar.style.strokeDashoffset = (RING_LEN * (1 - Math.max(0, Math.min(1, pct)))).toFixed(1);
  }

  function renderDashRings(total, online, blocked) {
    if (!$('ringOnlineBar')) return;
    const onPct = total ? online / total : 0;
    const blPct = total ? blocked / total : 0;
    setRing('ringOnlineBar', onPct);
    setRing('ringBlockedBar', blPct);
    $('ringOnlinePct').textContent = Math.round(onPct * 100) + '%';
    $('ringBlockedPct').textContent = Math.round(blPct * 100) + '%';
    $('ringOnlineCount').textContent = online;
    $('ringOnlineTotal').textContent = total;
    $('ringBlockedCount').textContent = blocked;
    $('ringOpenCount').textContent = Math.max(0, total - blocked);
  }

  function renderPolicyBar(allowed, blocked) {
    if (allowed != null) policyCounts = { allowed, blocked };
    if (!$('policyAllowedBar')) return;
    const a = policyCounts.allowed;
    const b = policyCounts.blocked;
    const sum = a + b;
    $('policyAllowedBar').style.width = (sum ? (a / sum) * 100 : 50) + '%';
    $('policyBlockedBar').style.width = (sum ? (b / sum) * 100 : 50) + '%';
    $('policyAllowed').textContent = a;
    $('policyBlocked').textContent = b;
    $('policyModeLabel').textContent = 'الوضع النشط: ' + (selectedMode === 'whitelist' ? 'Whitelist (قائمة بيضاء)' : 'Blacklist (قائمة سوداء)');
  }
  renderDashRings(0, 0, 0);

  document.addEventListener('click', async (e) => {
    const rm = e.target.closest('[data-remove]');
    if (rm) {
      try {
        if (rm.dataset.kind === 'allowed') await api.removeSite(rm.dataset.remove);
        else await api.removeBlockedSite(rm.dataset.remove);
        await loadSites();
        toast('تم الحذف');
      } catch (err) { toast('حدث خطأ: ' + err.message, 'error'); }
    }
    const cp = e.target.closest('[data-copy]');
    if (cp) {
      navigator.clipboard.writeText($(cp.dataset.copy).textContent);
      toast('تم النسخ');
    }

    const adminEdit = e.target.closest('[data-admin-edit]');
    if (adminEdit) {
      if (!canManageAdminUsers()) {
        toast('فقط السوبر أدمن يمكنه تعديل حسابات المديرين', 'error');
        return;
      }
      const user = adminEdit.dataset.adminEdit;
      $('adminUserName').value = user;
      $('adminUserPass').value = '';
      $('adminUserPass').placeholder = 'اتركها فارغة إذا لم ترد تغييرها';
      const targetRole = adminEdit.dataset.adminRole || 'admin';
      $('adminUserRole').value = targetRole;
      let editDvrs = [];
      let editBios = [];
      try { editDvrs = JSON.parse(adminEdit.dataset.adminDvrs || '[]'); } catch (_) {}
      try { editBios = JSON.parse(adminEdit.dataset.adminBios || '[]'); } catch (_) {}
      await syncAdminScopeBoxUi(targetRole, editDvrs, editBios);
      $('adminUserName').focus();
      toast('تم تحميل بيانات المدير وفروعه المخصصة');
      return;
    }

    const adminDel = e.target.closest('[data-admin-remove]');
    if (adminDel) {
      if (!canManageAdminUsers()) {
        toast('فقط السوبر أدمن يمكنه حذف المديرين', 'error');
        return;
      }
      const username = adminDel.dataset.adminRemove;
      if (!confirm('حذف المدير "' + username + '"؟')) return;
      try {
        const r = await api.removeAdminUser(username, currentAdminUser, currentAdminRole);
        if (r.success) {
          toast('تم حذف المدير');
          await loadAdminUsers();
        } else {
          toast(r.error || 'فشل الحذف', 'error');
        }
      } catch (err) { toast('حدث خطأ: ' + err.message, 'error'); }
    }
  });

  function cleanDomain(v) {
    return v.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  }

  const SITE_PRESETS = {
    allow_ms365: { kind: 'allowed', list: ['office.com', 'microsoftonline.com', 'live.com', 'outlook.com', 'sharepoint.com', 'teams.microsoft.com', 'microsoft.com'] },
    allow_google: { kind: 'allowed', list: ['google.com', 'mail.google.com', 'drive.google.com', 'docs.google.com', 'gstatic.com', 'googleapis.com', 'accounts.google.com'] },
    allow_whatsapp: { kind: 'allowed', list: ['web.whatsapp.com', 'whatsapp.com', 'whatsapp.net'] },
    block_social: { kind: 'blocked', list: ['facebook.com', 'instagram.com', 'tiktok.com', 'twitter.com', 'x.com', 'snapchat.com', 'reddit.com'] },
    block_video: { kind: 'blocked', list: ['youtube.com', 'youtu.be', 'netflix.com', 'shahid.mbc.net', 'twitch.tv', 'dailymotion.com'] },
    block_fileshare: { kind: 'blocked', list: ['wetransfer.com', 'mega.nz', 'mediafire.com', '4shared.com', 'sendspace.com', 'gofile.io'] },
    block_ai: { kind: 'blocked', list: ['chatgpt.com', 'openai.com', 'claude.ai', 'gemini.google.com', 'deepseek.com', 'perplexity.ai'] },
  };

  async function saveDownloadText(content, fileName, mimeType) {
    if (api.saveTextFile) {
      const r = await api.saveTextFile(content, fileName);
      if (r && r.success) {
        toast('✓ تم حفظ التقرير في مجلد التنزيلات (Downloads)');
        return true;
      }
      toast((r && r.error) || 'تعذر حفظ التقرير', 'error');
      return false;
    }
    const prefix = fileName.toLowerCase().endsWith('.csv') ? '\uFEFF' : '';
    const blob = new Blob([prefix + content], { type: mimeType || 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    toast('✓ جارٍ تنزيل التقرير');
    return true;
  }

  function csvCell(val) {
    const s = String(val == null ? '' : val).replace(/"/g, '""');
    return '"' + s + '"';
  }

  async function addTo(inputId, fn, kind) {
    const rawVal = $(inputId).value.trim();
    if (!rawVal) { toast('اكتب اسم الموقع', 'error'); return; }
    const parts = rawVal.split(/[\s,;]+/).map(cleanDomain).filter(Boolean);
    if (!parts.length) { toast('اسم موقع غير صالح', 'error'); return; }
    try {
      if (parts.length > 1 && api.addSitesBulk) {
        const r = await api.addSitesBulk(parts, kind || 'allowed');
        if (r && r.success === false) {
          toast(r.error || 'فشلت الإضافة', 'error');
          return;
        }
        $(inputId).value = '';
        await loadSites();
        toast('تمت إضافة ' + (r.added || parts.length) + ' موقع ومزامنتها');
        return;
      }
      const r = await fn(parts[0]);
      if (r && r.success === false) {
        toast(r.error || 'فشلت الإضافة', 'error');
        return;
      }
      $(inputId).value = '';
      await loadSites();
      toast('تمت الإضافة');
    } catch (err) { toast('حدث خطأ: ' + err.message, 'error'); }
  }

  $('addSiteBtn').addEventListener('click', () => addTo('newSiteInput', (v) => api.addSite(v), 'allowed'));
  $('addBlockedBtn').addEventListener('click', () => addTo('newBlockedInput', (v) => api.addBlockedSite(v), 'blocked'));
  if ($('syncSitesNowBtn')) {
    $('syncSitesNowBtn').addEventListener('click', async () => {
      try {
        const r = await api.syncPolicy();
        if (r && r.success !== false) toast('✓ تمت مزامنة قوائم المواقع مع كل الأجهزة');
        else toast((r && r.error) || 'تعذرت المزامنة', 'error');
      } catch (e) { toast(e.message || 'تعذرت المزامنة', 'error'); }
    });
  }
  document.addEventListener('click', async (e) => {
    const presetBtn = e.target.closest('[data-site-preset]');
    if (!presetBtn) return;
    const preset = SITE_PRESETS[presetBtn.dataset.sitePreset];
    if (!preset) return;
    try {
      if (api.addSitesBulk) {
        const r = await api.addSitesBulk(preset.list, preset.kind);
        if (r && r.success !== false) {
          await loadSites();
          toast('✓ تمت إضافة القائمة الجاهزة (' + (r.added || 0) + ' نطاق جديد) ومزامنتها');
        } else toast((r && r.error) || 'فشلت الإضافة', 'error');
      } else {
        for (const dom of preset.list) {
          if (preset.kind === 'blocked') await api.addBlockedSite(dom);
          else await api.addSite(dom);
        }
        await loadSites();
        toast('✓ تمت إضافة القائمة الجاهزة');
      }
    } catch (err) { toast(err.message || 'فشلت الإضافة', 'error'); }
  });
  $('newSiteInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('addSiteBtn').click(); });
  $('newBlockedInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('addBlockedBtn').click(); });

  /* ---------- Settings ---------- */
  function renderMode() {
    $('modeWhitelist').classList.toggle('selected', selectedMode === 'whitelist');
    $('modeBlacklist').classList.toggle('selected', selectedMode === 'blacklist');
    $('dashMode').textContent = selectedMode === 'whitelist' ? 'Whitelist - اقفل الكل واسمح بالمحدد' : 'Blacklist - افتح الكل واقفل المحدد';
    if ($('dashModeCard')) $('dashModeCard').textContent = $('dashMode').textContent;
    renderPolicyBar();
  }

  async function loadConfig() {
    const c = await api.getConfig();
    selectedMode = c.mode || 'whitelist';
    $('autostartToggle').checked = !!c.auto_start;
    if ($('usbBlockToggle')) $('usbBlockToggle').checked = !!c.usb_block;
    if ($('dlpSuperOnlyToggle')) {
      $('dlpSuperOnlyToggle').checked = !!c.dlp_super_only;
      $('dlpSuperOnlyToggle').disabled = !hasSuperAdminAccess();
    }
    const archNav = document.querySelector('.nav-item[data-view="archive"]');
    if (archNav) {
      archNav.style.display = (c.dlp_super_only && !hasSuperAdminAccess()) ? 'none' : '';
    }
    if ($('exfilThresholdInput')) $('exfilThresholdInput').value = c.exfil_threshold_mb || 50;
    if ($('exfilWindowInput')) $('exfilWindowInput').value = c.exfil_window_secs || 600;
    if ($('exfilSuspiciousInput')) $('exfilSuspiciousInput').value = Array.isArray(c.exfil_suspicious) ? c.exfil_suspicious.join('\n') : '';
    if ($('erpDomainsInput')) {
      const erpList = Array.isArray(c.erp_domains) && c.erp_domains.length ? c.erp_domains : ['elkhawaga.uk'];
      $('erpDomainsInput').value = erpList.join('\n');
    }
    if ($('erpMasterTokenInput') && typeof c.erp_master_token === 'string' && c.erp_master_token) {
      $('erpMasterTokenInput').value = c.erp_master_token;
    }
    renderMode();
    loadBackupsList();
    loadErpBackupsStatus();
  }

  function renderServerDriveButtons(containerId, targetInputId, subfolderName, drives) {
    const bar = $(containerId);
    if (!bar) return;
    if (!Array.isArray(drives) || !drives.length) {
      bar.innerHTML = '<span style="font-size:12px;color:var(--muted);">اكتب مسار الهارد الجديد بالأسفل (مثال: D:\\' + subfolderName + ')</span>';
      return;
    }
    bar.innerHTML = drives.map((d) => {
      const freeGb = ((Number(d.free_bytes || 0)) / (1024 * 1024 * 1024)).toFixed(1);
      const totGb = ((Number(d.total_bytes || 0)) / (1024 * 1024 * 1024)).toFixed(0);
      const suggested = String(d.letter || 'D:') + '\\' + subfolderName;
      return '<button type="button" class="btn btn-ghost btn-sm" data-pick-drive-input="' + esc(targetInputId) + '" data-pick-drive-path="' + esc(suggested) + '">' +
        '💿 القرص <b class="mono" dir="ltr">' + esc(d.letter) + '</b> (متاح ' + freeGb + ' GB من ' + totGb + ' GB)</button>';
    }).join('');
  }

  async function loadBackupsList() {
    if (!api.getBackupsList || !$('backupsListBox')) return;
    const isLocalHost = Boolean(window.__TAURI__ && window.__TAURI__.core && location.hostname === 'localhost')
      && false;
    if ($('openBackupsDirBtn')) {
      $('openBackupsDirBtn').style.display = (api.openBackupsFolder && $('adminUpdateStatusBadge') && $('adminUpdateStatusBadge').textContent.includes('الرئيسي')) ? '' : 'none';
    }
    if ($('browseBackupDirBtn')) {
      $('browseBackupDirBtn').style.display = (api.browseBackupFolder && $('adminUpdateStatusBadge') && $('adminUpdateStatusBadge').textContent.includes('الرئيسي')) ? '' : 'none';
    }
    if ($('toggleBackupPathBtn')) {
      $('toggleBackupPathBtn').style.display = hasSuperAdminAccess() ? '' : 'none';
    }
    try {
      const r = await api.getBackupsList();
      if (r && r.backups_dir) {
        if ($('backupsDirPathText')) $('backupsDirPathText').textContent = r.backups_dir;
        if ($('backupDirInput') && document.activeElement !== $('backupDirInput')) {
          $('backupDirInput').value = r.backups_dir;
        }
      }
      if (r && r.disk_total_bytes) {
        const bBadge = $('backupDiskSpaceBadge');
        if (bBadge) {
          const fGb = (Number(r.disk_free_bytes || 0) / (1024 * 1024 * 1024)).toFixed(1);
          const tGb = (Number(r.disk_total_bytes || 0) / (1024 * 1024 * 1024)).toFixed(0);
          bBadge.style.display = 'inline-flex';
          bBadge.textContent = '💾 متاح بالقرص: ' + fGb + ' GB من ' + tGb + ' GB';
          bBadge.className = Number(r.disk_free_bytes || 0) < 5 * 1073741824 ? 'badge red'
            : Number(r.disk_free_bytes || 0) < 15 * 1073741824 ? 'badge gold' : 'badge green';
        }
      }
      if (r && Array.isArray(r.drives)) {
        renderServerDriveButtons('backupServerDrivesBar', 'backupDirInput', 'IT-ELKHAWGA-Backups', r.drives);
      }
      const list = (r && Array.isArray(r.backups)) ? r.backups : [];
      if (!list.length) {
        $('backupsListBox').innerHTML = '<div class="empty">جاري تجهيز أول نسخة احتياطية تلقائية... يمكنك أيضاً الضغط على «إنشاء نسخة احتياطية الآن»</div>';
        return;
      }
      const isSuper = hasSuperAdminAccess();
      $('backupsListBox').innerHTML = list.slice(0, 10).map((b) => {
        const dtStr = b.created_at ? new Date(b.created_at).toLocaleString('ar-EG') : b.id;
        const reasonLabel = b.reason === 'auto_daily' ? 'تلقائية يومية'
          : b.reason === 'pre_restore' ? 'قبل الاستعادة'
            : 'يدوية فورية';
        const badgeCls = b.reason === 'auto_daily' ? 'green' : 'violet';
        const sizeStr = formatArchiveBytes(b.total_bytes || 0);
        const restoreBtn = isSuper
          ? '<button class="btn btn-ghost btn-sm" type="button" data-restore-backup="' + esc(b.id) + '">♻ استعادة هذه النسخة</button>'
          : '';
        return '<div class="list-item" style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">' +
          '<div>' +
          '<b class="mono" dir="ltr">' + esc(b.id) + '</b> ' +
          '<span class="badge ' + badgeCls + '" style="margin-inline-start:6px;">' + reasonLabel + '</span>' +
          '<div style="font-size:11.5px;color:var(--muted);margin-top:2px;">التاريخ: ' + esc(dtStr) + ' · الملفات: ' + Number(b.files_count || 0) + ' · الحجم: <span class="mono">' + esc(sizeStr) + '</span></div>' +
          '</div>' +
          '<div>' + restoreBtn + '</div>' +
          '</div>';
      }).join('');
    } catch (_) { }
  }

  if ($('toggleBackupPathBtn')) {
    $('toggleBackupPathBtn').addEventListener('click', () => {
      const box = $('backupStorageCard');
      if (!box) return;
      box.style.display = box.style.display === 'none' ? 'block' : 'none';
      if (box.style.display === 'block') loadBackupsList();
    });
  }
  if ($('browseBackupDirBtn')) {
    $('browseBackupDirBtn').addEventListener('click', async () => {
      if (!api.browseBackupFolder) return;
      try {
        const r = await api.browseBackupFolder();
        if (r && r.success && r.path && $('backupDirInput')) $('backupDirInput').value = r.path;
      } catch (e) { toast(e.message || 'تعذر فتح مستعرض المجلدات', 'error'); }
    });
  }
  async function applyBackupDirChange(pathStr) {
    if (!api.setBackupDir) return;
    const moveExisting = Boolean($('moveExistingBackupsChk') && $('moveExistingBackupsChk').checked);
    const btn = $('saveBackupDirBtn');
    const orig = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = '⏳ جارٍ التطبيق...'; }
    try {
      const r = await api.setBackupDir(pathStr, moveExisting);
      if (r && r.success) {
        const movedMsg = r.moved_files ? (' (تم نقل ' + r.moved_files + ' ملف تلقائياً)') : '';
        toast('✓ تم تحديث مسار حفظ النسخ الاحتياطية على السيرفر' + movedMsg);
        if ($('backupStorageCard')) $('backupStorageCard').style.display = 'none';
        await loadBackupsList();
      } else {
        toast((r && r.error) || 'تعذر تغيير مسار النسخ الاحتياطية', 'error');
      }
    } catch (e) {
      toast(e.message || 'تعذر تغيير مسار النسخ الاحتياطية', 'error');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = orig; }
    }
  }
  if ($('saveBackupDirBtn')) {
    $('saveBackupDirBtn').addEventListener('click', () => {
      const target = (($('backupDirInput') && $('backupDirInput').value) || '').trim();
      if (!target) { toast('اختر القرص الجديد أو اكتب المسار أولاً', 'error'); return; }
      applyBackupDirChange(target);
    });
  }
  if ($('resetBackupDirBtn')) {
    $('resetBackupDirBtn').addEventListener('click', () => {
      if (!confirm('إعادة مسار النسخ الاحتياطية ليتبع مجلد الأرشيف تلقائياً؟')) return;
      applyBackupDirChange('');
    });
  }
  document.addEventListener('click', (e) => {
    const dp = e.target.closest('[data-pick-drive-input]');
    if (!dp) return;
    const inp = $(dp.dataset.pickDriveInput || '');
    if (inp) {
      inp.value = dp.dataset.pickDrivePath || '';
      inp.focus();
      toast('تم اختيار المسار: ' + inp.value + ' — اضغط «حفظ وتطبيق المسار» للتنفيذ');
    }
  });

  if ($('createBackupBtn')) {
    $('createBackupBtn').addEventListener('click', async () => {
      if (!api.createSystemBackup) return;
      const btn = $('createBackupBtn');
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = '⏳ جارٍ الحفظ...';
      try {
        const r = await api.createSystemBackup();
        if (r && r.success) {
          toast('✓ تم إنشاء النسخة الاحتياطية بنجاح (' + (r.id || '') + ')');
          await loadBackupsList();
        } else {
          toast((r && r.error) || 'فشل إنشاء النسخة الاحتياطية', 'error');
        }
      } catch (e) {
        toast(e.message || 'فشل إنشاء النسخة الاحتياطية', 'error');
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
  }
  if ($('refreshBackupsBtn')) $('refreshBackupsBtn').addEventListener('click', loadBackupsList);
  if ($('openBackupsDirBtn')) {
    $('openBackupsDirBtn').addEventListener('click', async () => {
      if (!api.openBackupsFolder) return;
      const r = await api.openBackupsFolder();
      if (!r || r.success === false) toast((r && r.error) || 'تعذر فتح المجلد', 'error');
    });
  }

  /* ---------- Automated Hourly ERP Website Backups (elkhawaga.uk) ---------- */
  let erpBackupPollTimer = null;
  let lastErpBackupRunning = false;

  async function loadErpBackupsStatus() {
    if (!api.getErpBackupsStatus || !$('erpBackupsListBox')) return;
    const isSuper = hasSuperAdminAccess();
    if ($('openErpBackupsDirBtn')) {
      $('openErpBackupsDirBtn').style.display = (api.openErpBackupsFolder && $('adminUpdateStatusBadge') && $('adminUpdateStatusBadge').textContent.includes('الرئيسي')) ? '' : 'none';
    }
    if ($('browseErpBackupDirBtn')) {
      $('browseErpBackupDirBtn').style.display = (api.browseErpBackupFolder && $('adminUpdateStatusBadge') && $('adminUpdateStatusBadge').textContent.includes('الرئيسي')) ? '' : 'none';
    }
    if ($('toggleErpBackupPathBtn')) $('toggleErpBackupPathBtn').style.display = isSuper ? '' : 'none';
    if ($('runErpBackupNowBtn')) $('runErpBackupNowBtn').style.display = isSuper ? '' : 'none';
    if ($('saveErpBackupConfigBtn')) $('saveErpBackupConfigBtn').style.display = isSuper ? '' : 'none';
    if ($('erpBackupEnabledToggle')) $('erpBackupEnabledToggle').disabled = !isSuper;

    try {
      const r = await api.getErpBackupsStatus();
      if (!r) return;
      if (r.erp_backups_dir) {
        if ($('erpBackupsDirPathText')) $('erpBackupsDirPathText').textContent = r.erp_backups_dir;
        if ($('erpBackupDirInput') && document.activeElement !== $('erpBackupDirInput')) {
          $('erpBackupDirInput').value = r.erp_backups_dir;
        }
      }
      if (r.disk_total_bytes && $('erpBackupDiskSpaceBadge')) {
        const bBadge = $('erpBackupDiskSpaceBadge');
        const fGb = (Number(r.disk_free_bytes || 0) / (1024 * 1024 * 1024)).toFixed(1);
        const tGb = (Number(r.disk_total_bytes || 0) / (1024 * 1024 * 1024)).toFixed(0);
        bBadge.style.display = 'inline-flex';
        bBadge.textContent = '💾 متاح بالقرص: ' + fGb + ' GB من ' + tGb + ' GB';
        bBadge.className = Number(r.disk_free_bytes || 0) < 5 * 1073741824 ? 'badge red'
          : Number(r.disk_free_bytes || 0) < 15 * 1073741824 ? 'badge gold' : 'badge green';
      }
      if (Array.isArray(r.drives)) {
        renderServerDriveButtons('erpBackupServerDrivesBar', 'erpBackupDirInput', 'Elkhawaga-ERP-Backups', r.drives);
      }

      const cfg = r.config || {};
      if ($('erpBackupEnabledToggle') && document.activeElement !== $('erpBackupEnabledToggle')) {
        $('erpBackupEnabledToggle').checked = Boolean(cfg.enabled);
      }
      if ($('erpBackupIntervalSelect') && document.activeElement !== $('erpBackupIntervalSelect')) {
        $('erpBackupIntervalSelect').value = String(cfg.interval_mins || 60);
      }
      if ($('erpBackupUrlInput') && document.activeElement !== $('erpBackupUrlInput') && cfg.url) {
        $('erpBackupUrlInput').value = cfg.url;
      }
      if ($('erpBackupUserInput') && document.activeElement !== $('erpBackupUserInput') && typeof cfg.username === 'string' && !$('erpBackupUserInput').dataset.dirty) {
        $('erpBackupUserInput').value = cfg.username;
      }
      if ($('erpBackupPassSavedBadge')) {
        $('erpBackupPassSavedBadge').style.display = cfg.has_password ? 'inline-flex' : 'none';
      }

      const st = r.status || {};
      const schedBadge = $('erpBackupScheduleBadge');
      if (schedBadge) {
        if (st.running) {
          schedBadge.className = 'badge violet';
          schedBadge.textContent = '⏳ جاري السحب والفحص الآن...';
        } else if (cfg.enabled) {
          const hrs = Math.round((Number(cfg.interval_mins || 60) / 60) * 10) / 10;
          schedBadge.className = 'badge green';
          schedBadge.textContent = hrs === 1 ? '✓ يعمل تلقائياً كل ساعة' : ('✓ يعمل تلقائياً كل ' + hrs + ' ساعات');
        } else {
          schedBadge.className = 'badge gold';
          schedBadge.textContent = 'متوقف (يدوي فقط)';
        }
      }

      const banner = $('erpBackupLiveBanner');
      if (banner) {
        if (st.running) {
          banner.style.display = 'block';
          banner.style.background = 'rgba(37,99,235,0.10)';
          banner.style.border = '1px solid rgba(37,99,235,0.30)';
          banner.style.color = '#1d4ed8';
          banner.textContent = '⏳ ' + (st.stage || 'جاري الاتصال بموقع elkhawaga.uk وسحب النسخة الاحتياطية...');
        } else if (st.last_error) {
          banner.style.display = 'block';
          banner.style.background = 'rgba(220,38,38,0.10)';
          banner.style.border = '1px solid rgba(220,38,38,0.32)';
          banner.style.color = '#dc2626';
          banner.textContent = '⚠ آخر محاولة سحب: ' + st.last_error;
        } else if (st.stage) {
          banner.style.display = 'block';
          banner.style.background = 'rgba(16,185,129,0.10)';
          banner.style.border = '1px solid rgba(16,185,129,0.30)';
          banner.style.color = '#059669';
          banner.textContent = st.stage;
        } else {
          banner.style.display = 'none';
        }
      }

      if (st.running) {
        lastErpBackupRunning = true;
        if (!erpBackupPollTimer) {
          erpBackupPollTimer = setInterval(loadErpBackupsStatus, 2500);
        }
      } else {
        if (lastErpBackupRunning) {
          lastErpBackupRunning = false;
          if (!st.last_error) toast('✓ اكتمل سحب وفحص النسخة الاحتياطية لموقع الشركة بنجاح!');
          else toast(st.last_error, 'error');
        }
        if (erpBackupPollTimer) {
          clearInterval(erpBackupPollTimer);
          erpBackupPollTimer = null;
        }
      }

      const list = Array.isArray(r.backups) ? r.backups : [];
      if (!list.length) {
        $('erpBackupsListBox').innerHTML = '<div class="empty">لم يتم سحب أي نسخة من الموقع بعد — أدخل اسم المستخدم وكلمة مرور أدمن الموقع بالأعلى ثم اضغط «⚡ سحب وفحص نسخة من الموقع الآن»</div>';
        return;
      }
      const authTok = (api.getAuthToken && api.getAuthToken()) || '';
      $('erpBackupsListBox').innerHTML = list.slice(0, 15).map((b) => {
        const dtStr = b.created_at ? new Date(b.created_at).toLocaleString('ar-EG') : b.file_name;
        const sizeStr = formatArchiveBytes(b.size_bytes || 0);
        const durSec = b.duration_ms ? ((Number(b.duration_ms) / 1000).toFixed(1) + ' ث') : '—';
        const shaShort = b.sha256 ? (String(b.sha256).slice(0, 12) + '…') : '';
        const isAuto = String(b.reason || '').startsWith('auto');
        const reasonText = isAuto ? 'تلقائية مجدولة' : 'سحب فوري';
        const dlUrl = serverHttpBase + '/api/erp-backups/download/' + encodeURIComponent(b.file_name || '') + (authTok ? ('?token=' + encodeURIComponent(authTok)) : '');
        const dlBtn = isSuper
          ? '<a class="btn btn-success btn-sm" href="' + esc(dlUrl) + '" target="_blank" rel="noreferrer" download="' + esc(b.file_name || 'backup.zip') + '" style="text-decoration:none;">⬇ تحميل النسخة</a>'
          : '';
        return '<div class="list-item" style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">' +
          '<div>' +
          '<b class="mono" dir="ltr">' + esc(b.file_name) + '</b> ' +
          '<span class="badge green" style="margin-inline-start:6px;">' + esc(b.format || '✓ مفحوص') + '</span> ' +
          '<span class="badge ' + (isAuto ? 'violet' : 'gold') + '" style="margin-inline-start:4px;">' + reasonText + '</span>' +
          '<div style="font-size:11.5px;color:var(--muted);margin-top:3px;">التاريخ: ' + esc(dtStr) + ' · الحجم: <b class="mono">' + esc(sizeStr) + '</b> · زمن السحب: ' + esc(durSec) + (shaShort ? (' · SHA-256: <span class="mono" dir="ltr">' + esc(shaShort) + '</span>') : '') + '</div>' +
          '</div>' +
          '<div>' + dlBtn + '</div>' +
          '</div>';
      }).join('');
    } catch (_) { }
  }

  if ($('erpBackupUserInput')) {
    $('erpBackupUserInput').addEventListener('input', () => {
      $('erpBackupUserInput').dataset.dirty = '1';
    });
  }
  if ($('saveErpBackupConfigBtn')) {
    $('saveErpBackupConfigBtn').addEventListener('click', async () => {
      if (!api.saveErpBackupConfig) return;
      const enabled = Boolean($('erpBackupEnabledToggle') && $('erpBackupEnabledToggle').checked);
      const mins = parseInt(($('erpBackupIntervalSelect') && $('erpBackupIntervalSelect').value) || '60', 10) || 60;
      const url = (($('erpBackupUrlInput') && $('erpBackupUrlInput').value) || 'https://elkhawaga.uk').trim();
      const user = (($('erpBackupUserInput') && $('erpBackupUserInput').value) || '').trim();
      const pass = ($('erpBackupPassInput') && $('erpBackupPassInput').value) || '';
      if (!user) {
        toast('يرجى إدخال اسم مستخدم أدمن الموقع أولاً', 'error');
        return;
      }
      try {
        const r = await api.saveErpBackupConfig(enabled, mins, url, user, pass || null, null, null);
        if (r && r.success !== false) {
          if ($('erpBackupPassInput')) $('erpBackupPassInput').value = '';
          if ($('erpBackupUserInput')) delete $('erpBackupUserInput').dataset.dirty;
          toast(enabled ? '✓ تم حفظ الإعدادات وتفعيل السحب التلقائي الدوري للموقع!' : '✓ تم حفظ بيانات الربط بموقع الشركة بنجاح');
          await loadErpBackupsStatus();
        } else {
          toast((r && r.error) || 'تعذر حفظ إعدادات النسخ الاحتياطي للموقع', 'error');
        }
      } catch (e) {
        toast(e.message || 'تعذر حفظ الإعدادات', 'error');
      }
    });
  }

  if ($('runErpBackupNowBtn')) {
    $('runErpBackupNowBtn').addEventListener('click', async () => {
      if (!api.runErpBackupNow) return;
      // Auto-save username/password first if user typed them and clicked Run Now directly!
      const user = (($('erpBackupUserInput') && $('erpBackupUserInput').value) || '').trim();
      const pass = ($('erpBackupPassInput') && $('erpBackupPassInput').value) || '';
      if (user && (pass || ($('erpBackupUserInput') && $('erpBackupUserInput').dataset.dirty))) {
        const enabled = Boolean($('erpBackupEnabledToggle') && $('erpBackupEnabledToggle').checked);
        const mins = parseInt(($('erpBackupIntervalSelect') && $('erpBackupIntervalSelect').value) || '60', 10) || 60;
        const url = (($('erpBackupUrlInput') && $('erpBackupUrlInput').value) || 'https://elkhawaga.uk').trim();
        await api.saveErpBackupConfig(enabled, mins, url, user, pass || null, null, null).catch(() => { });
        if ($('erpBackupPassInput')) $('erpBackupPassInput').value = '';
        if ($('erpBackupUserInput')) delete $('erpBackupUserInput').dataset.dirty;
      }
      try {
        const r = await api.runErpBackupNow();
        if (r && r.success !== false) {
          toast('⏳ بدأ الاتصال بموقع elkhawaga.uk لإنشاء وسحب النسخة الاحتياطية...');
          await loadErpBackupsStatus();
        } else {
          toast((r && r.error) || 'تعذر بدء سحب النسخة الاحتياطية', 'error');
        }
      } catch (e) {
        toast(e.message || 'تعذر بدء سحب النسخة الاحتياطية', 'error');
      }
    });
  }

  if ($('refreshErpBackupsBtn')) $('refreshErpBackupsBtn').addEventListener('click', loadErpBackupsStatus);
  if ($('openErpBackupsDirBtn')) {
    $('openErpBackupsDirBtn').addEventListener('click', async () => {
      if (!api.openErpBackupsFolder) return;
      const r = await api.openErpBackupsFolder();
      if (!r || r.success === false) toast((r && r.error) || 'تعذر فتح المجلد', 'error');
    });
  }
  if ($('toggleErpBackupPathBtn')) {
    $('toggleErpBackupPathBtn').addEventListener('click', () => {
      const box = $('erpBackupStorageCard');
      if (!box) return;
      box.style.display = box.style.display === 'none' ? 'block' : 'none';
      if (box.style.display === 'block') loadErpBackupsStatus();
    });
  }
  if ($('browseErpBackupDirBtn')) {
    $('browseErpBackupDirBtn').addEventListener('click', async () => {
      if (!api.browseErpBackupFolder) return;
      try {
        const r = await api.browseErpBackupFolder();
        if (r && r.success && r.path && $('erpBackupDirInput')) $('erpBackupDirInput').value = r.path;
      } catch (e) { toast(e.message || 'تعذر فتح مستعرض المجلدات', 'error'); }
    });
  }
  async function applyErpBackupDirChange(pathStr) {
    if (!api.setErpBackupDir) return;
    const moveExisting = Boolean($('moveExistingErpBackupsChk') && $('moveExistingErpBackupsChk').checked);
    const btn = $('saveErpBackupDirBtn');
    const orig = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = '⏳ جارٍ التطبيق...'; }
    try {
      const r = await api.setErpBackupDir(pathStr, moveExisting);
      if (r && r.success) {
        const movedMsg = r.moved_files ? (' (تم نقل ' + r.moved_files + ' ملف تلقائياً)') : '';
        toast('✓ تم تحديث مسار حفظ نسخ موقع الشركة على السيرفر' + movedMsg);
        if ($('erpBackupStorageCard')) $('erpBackupStorageCard').style.display = 'none';
        await loadErpBackupsStatus();
      } else {
        toast((r && r.error) || 'تعذر تغيير مسار نسخ الموقع', 'error');
      }
    } catch (e) {
      toast(e.message || 'تعذر تغيير مسار نسخ الموقع', 'error');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = orig; }
    }
  }
  if ($('saveErpBackupDirBtn')) {
    $('saveErpBackupDirBtn').addEventListener('click', () => {
      const target = (($('erpBackupDirInput') && $('erpBackupDirInput').value) || '').trim();
      if (!target) { toast('اختر القرص الجديد أو اكتب المسار أولاً', 'error'); return; }
      applyErpBackupDirChange(target);
    });
  }
  if ($('resetErpBackupDirBtn')) {
    $('resetErpBackupDirBtn').addEventListener('click', () => {
      if (!confirm('إعادة مسار حفظ نسخ الموقع إلى المسار التلقائي؟')) return;
      applyErpBackupDirChange('');
    });
  }
  document.addEventListener('click', async (e) => {
    const rb = e.target.closest('[data-restore-backup]');
    if (!rb || !api.restoreSystemBackup) return;
    const bid = rb.dataset.restoreBackup || '';
    if (!bid) return;
    if (!confirm('استعادة النسخة الاحتياطية (' + bid + ')؟\n\nسيقوم النظام أولاً بأخذ نسخة أمان احتياطية للحالة الحالية، ثم يستعيد إعدادات وقوائم المواقع والمجموعات والأجهزة من النسخة المختارة.')) return;
    try {
      const r = await api.restoreSystemBackup(bid);
      if (r && r.success) {
        toast('✓ تمت استعادة النسخة الاحتياطية بنجاح ومزامنة الإعدادات');
        await loadSites();
        await loadConfig();
        await loadDevices();
        await loadRelayDevices();
      } else {
        toast((r && r.error) || 'تعذرت الاستعادة', 'error');
      }
    } catch (err) {
      toast(err.message || 'تعذرت الاستعادة', 'error');
    }
  });

  $('modeWhitelist').addEventListener('click', () => { selectedMode = 'whitelist'; renderMode(); });
  $('modeBlacklist').addEventListener('click', () => { selectedMode = 'blacklist'; renderMode(); });

  $('saveModeBtn').addEventListener('click', async () => {
    const r = await api.setListMode(selectedMode);
    if (r.success) toast('تم حفظ الوضع. اضغط "قفل الإنترنت" ليسري'); else toast(r.error || 'فشل الحفظ', 'error');
  });

  $('autostartToggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    const r = await api.toggleAutostart(want);
    if (r.success) toast(want ? 'تم تفعيل التشغيل التلقائي' : 'تم إيقاف التشغيل التلقائي');
    else { toast(r.error || 'فشلت العملية', 'error'); e.target.checked = !want; }
  });

  $('savePassBtn').addEventListener('click', async () => {
    const cur = $('curPass').value, nw = $('newPass').value, cf = $('confPass').value;
    if (nw.length < 4) { toast('كلمة السر 4 أحرف على الأقل', 'error'); return; }
    if (nw !== cf) { toast('كلمتا السر غير متطابقتين', 'error'); return; }
    const r = await api.setPassword(cur, nw);
    if (r.success) { $('curPass').value = $('newPass').value = $('confPass').value = ''; toast('تم حفظ كلمة السر'); }
    else toast(r.error || 'فشل الحفظ', 'error');
  });

  if ($('fillSuspiciousBtn')) {
    $('fillSuspiciousBtn').addEventListener('click', () => {
      const defaults = ['wetransfer.com', 'mega.nz', 'mediafire.com', 'gofile.io', 'sendspace.com', '4shared.com', 'dropbox.com'];
      const cur = ($('exfilSuspiciousInput').value || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      defaults.forEach((d) => { if (!cur.includes(d)) cur.push(d); });
      $('exfilSuspiciousInput').value = cur.join('\n');
      toast('تم إدراج أشهر مواقع رفع الملفات — اضغط حفظ لتطبيقها');
    });
  }
  if ($('copyErpMasterTokenBtn')) {
    $('copyErpMasterTokenBtn').addEventListener('click', async () => {
      const v = ($('erpMasterTokenInput') && $('erpMasterTokenInput').value || '').trim();
      if (!v) return;
      try {
        await navigator.clipboard.writeText(v);
        toast('✓ تم نسخ كود ربط السيستم: ' + v);
      } catch (_) {
        toast('تعذر النسخ التلقائي — انسخ الكود يدوياً', 'error');
      }
    });
  }
  if ($('saveDlpConfigBtn')) {
    $('saveDlpConfigBtn').addEventListener('click', async () => {
      if (!api.setDlpConfig) return;
      const usbBlock = Boolean($('usbBlockToggle') && $('usbBlockToggle').checked);
      const dlpSuperOnly = Boolean($('dlpSuperOnlyToggle') && $('dlpSuperOnlyToggle').checked);
      const thresh = parseInt(($('exfilThresholdInput') && $('exfilThresholdInput').value) || '50', 10) || 50;
      const winSecs = parseInt(($('exfilWindowInput') && $('exfilWindowInput').value) || '600', 10) || 600;
      const susp = (($('exfilSuspiciousInput') && $('exfilSuspiciousInput').value) || '')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const erpDomains = (($('erpDomainsInput') && $('erpDomainsInput').value) || 'elkhawaga.uk')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const erpMasterToken = (($('erpMasterTokenInput') && $('erpMasterTokenInput').value) || '').trim();
      try {
        const r = await api.setDlpConfig(usbBlock, thresh, winSecs, susp, dlpSuperOnly, erpDomains, erpMasterToken);
        if (r && r.success !== false) {
          toast('✓ تم حفظ سياسات الحماية وربط سيستم الشركة ومزامنتها لكل الأجهزة');
          await loadConfig();
        } else toast((r && r.error) || 'فشل الحفظ', 'error');
      } catch (e) { toast(e.message || 'فشل الحفظ', 'error'); }
    });
  }

  let adminUpdateBusy = false;
  async function refreshAdminUpdateUi(manualToast) {
    if (!api.checkAdminUpdate) return;
    try {
      const info = await api.checkAdminUpdate();
      const topBtn = $('adminUpdateTopBtn');
      const badge = $('adminUpdateStatusBadge');
      const details = $('adminUpdateDetailsText');
      const runBtn = $('runAdminUpdateBtn');
      if (!api.applyAdminUpdate) {
        if (topBtn) topBtn.style.display = 'none';
        if (badge) { badge.className = 'badge green'; badge.textContent = 'وضع المتصفح (محدّث تلقائياً)'; }
        if (runBtn) runBtn.textContent = '↻ تحديث واجهة المتصفح';
        return;
      }
      if (info && info.is_host_server) {
        if (topBtn) topBtn.style.display = 'none';
        if (badge) { badge.className = 'badge green'; badge.textContent = '✓ السيرفر الرئيسي (أحدث نسخة)'; }
        if (details && info.remote_mtime_ms) {
          details.innerHTML = 'أنت تعمل على السيرفر الرئيسي مباشرة. آخر حزمة تحديث للأدمن جاهزة للمهندسين بتاريخ: <b>' + esc(new Date(info.remote_mtime_ms).toLocaleString('ar-EG')) + '</b>.';
        }
        if (manualToast) toast('✓ هذا هو السيرفر الرئيسي ويعمل بأحدث إصدار');
        return;
      }
      if (info && info.available) {
        const dtStr = info.remote_mtime_ms ? new Date(info.remote_mtime_ms).toLocaleString('ar-EG') : '';
        if (info.update_available) {
          if (topBtn) topBtn.style.display = '';
          if (badge) { badge.className = 'badge gold'; badge.textContent = '⬆ يتوفر تحديث جديد على السيرفر'; }
          if (details) details.innerHTML = 'يتوفر إصدار أحدث من برنامج الأدمن على السيرفر بتاريخ <b>' + esc(dtStr) + '</b> — اضغط «تحديث برنامج الأدمن أونلاين الآن» للتنزيل والتثبيت التلقائي.';
          if (manualToast) toast('⬆ يتوفر تحديث جديد لبرنامج الأدمن على السيرفر!');
        } else {
          if (topBtn) topBtn.style.display = 'none';
          if (badge) { badge.className = 'badge green'; badge.textContent = '✓ محدّث لآخر إصدار'; }
          if (details && dtStr) details.innerHTML = 'برنامج الأدمن لديك محدّث لآخر نسخة على السيرفر (<b>' + esc(dtStr) + '</b>). يمكنك أيضاً إعادة التحديث يدوياً في أي وقت.';
          if (manualToast) toast('✓ برنامج الأدمن محدّث بالفعل لآخر إصدار');
        }
      } else if (manualToast) {
        toast('تعذر الوصول لمعلومات التحديث على السيرفر حالياً', 'error');
      }
    } catch (_) { }
  }

  async function triggerAdminSelfUpdate() {
    if (!api.applyAdminUpdate) {
      location.reload();
      return;
    }
    if (adminUpdateBusy) return;
    if (!confirm('تحديث برنامج IT ELKHAWGA Admin أونلاين من السيرفر الآن؟\n\nسيتم تنزيل أحدث نسخة وتثبيتها ثم إعادة فتح البرنامج تلقائياً خلال ثوانٍ (اضغط "نعم / Yes" عند ظهور نافذة صلاحية التثبيت في Windows).')) return;
    adminUpdateBusy = true;
    toast('⬇ جارٍ تنزيل أحدث نسخة من برنامج الأدمن من السيرفر...');
    try {
      const r = await api.applyAdminUpdate();
      if (r && r.success) {
        toast('✓ اكتمل التنزيل — جارٍ تثبيت التحديث وإعادة تشغيل البرنامج...');
      } else {
        toast((r && r.error) || 'تعذر تحديث برنامج الأدمن', 'error');
        adminUpdateBusy = false;
      }
    } catch (e) {
      toast(e.message || 'تعذر تحديث برنامج الأدمن', 'error');
      adminUpdateBusy = false;
    }
  }

  if ($('checkAdminUpdateBtn')) $('checkAdminUpdateBtn').addEventListener('click', () => refreshAdminUpdateUi(true));
  if ($('runAdminUpdateBtn')) $('runAdminUpdateBtn').addEventListener('click', triggerAdminSelfUpdate);
  if ($('adminUpdateTopBtn')) $('adminUpdateTopBtn').addEventListener('click', triggerAdminSelfUpdate);

  /* ---------- Admin users & Branch Scope Assignment ---------- */
  let cachedScopeDvrs = [];
  let cachedScopeBios = [];

  function resolveAdminScopeRelayOrigin() {
    try {
      const loc = window.location;
      if (loc.port === '8790' || (loc.protocol === 'https:' && loc.hostname !== 'tauri.localhost')) {
        return loc.origin;
      }
      const host = (loc.hostname && loc.hostname !== 'tauri.localhost') ? loc.hostname : '127.0.0.1';
      return 'http://' + host + ':8790';
    } catch (_) {
      return 'http://127.0.0.1:8790';
    }
  }

  async function ensureScopeBranchesCatalog() {
    try {
      if (!cachedScopeDvrs.length && api && api.cctvListDvrs) {
        const res = await api.cctvListDvrs().catch(() => null);
        const arr = (res && Array.isArray(res.dvrs)) ? res.dvrs : (Array.isArray(res) ? res : []);
        cachedScopeDvrs = arr.filter((d) => d && d.id);
      }
    } catch (_) {}
    try {
      if (!cachedScopeBios.length && typeof callBiometricsApi === 'function') {
        const bRes = await callBiometricsApi('overview', { limit: 1 }).catch(() => null);
        if (bRes && Array.isArray(bRes.devices)) {
          cachedScopeBios = bRes.devices.filter((b) => b && b.id);
        }
      }
    } catch (_) {}
  }

  async function syncAdminScopeBoxUi(roleVal, selectedDvrs = [], selectedBios = []) {
    const box = $('adminBranchScopeBox');
    if (!box) return;
    const isScoped = isScopedBranchRole(roleVal);
    box.style.display = isScoped ? 'block' : 'none';
    if (!isScoped) return;

    await ensureScopeBranchesCatalog();
    const dvrListEl = $('adminScopeDvrCheckList');
    const bioListEl = $('adminScopeBioCheckList');
    const allBiosChk = $('adminScopeAllBiosChk');
    const isAllDvrs = Array.isArray(selectedDvrs) && selectedDvrs.includes('*');
    const dvrSet = new Set(Array.isArray(selectedDvrs) ? selectedDvrs.map(String) : []);

    if (dvrListEl) {
      if (!cachedScopeDvrs.length) {
        dvrListEl.innerHTML = '<div class="hint">لا توجد أجهزة DVR مضافة حالياً في قسم الكاميرات.</div>';
      } else {
        dvrListEl.innerHTML = cachedScopeDvrs.map((d) => {
          const checked = isAllDvrs || dvrSet.has(String(d.id)) ? 'checked' : '';
          const chCnt = Number(d.channels_count || d.channels || 4);
          return (
            '<label class="sp-scope-chkcard" style="display:flex;align-items:center;gap:8px;padding:8px 10px;border-radius:10px;background:rgba(255,255,255,0.05);border:1px solid var(--border);cursor:pointer;font-size:12px;font-weight:700;">' +
              '<input type="checkbox" data-scope-dvr="' + esc(d.id) + '" ' + checked + '>' +
              '<span style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">🏢 ' + esc(d.name || d.id) + '</span>' +
              '<span class="badge blue" style="font-size:10px;padding:1px 6px;">' + chCnt + ' ك</span>' +
            '</label>'
          );
        }).join('');
      }
    }

    const isAllBios = !Array.isArray(selectedBios) || selectedBios.includes('*');
    const bioSet = new Set(Array.isArray(selectedBios) ? selectedBios.map(String) : []);
    if (allBiosChk) {
      allBiosChk.checked = Boolean(Array.isArray(selectedBios) && selectedBios.includes('*'));
    }
    if (bioListEl) {
      if (!cachedScopeBios.length) {
        bioListEl.innerHTML = '<div class="hint" style="font-size:11px;">سيتم ربط حضور الفرع تلقائياً عند إضافة ماكينة بصمة للفرع (أو فعّل خيار كل ماكينات البصمة أعلاه).</div>';
      } else {
        bioListEl.innerHTML = cachedScopeBios.map((b) => {
          const checked = (isAllBios && selectedBios.includes('*')) || bioSet.has(String(b.id)) ? 'checked' : '';
          return (
            '<label style="display:flex;align-items:center;gap:7px;padding:6px 9px;border-radius:9px;background:rgba(255,255,255,0.04);border:1px solid var(--border);cursor:pointer;font-size:11.5px;font-weight:700;">' +
              '<input type="checkbox" data-scope-bio="' + esc(b.id) + '" ' + checked + '>' +
              '<span style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">👆 ' + esc(b.name || b.branch || b.id) + '</span>' +
            '</label>'
          );
        }).join('');
      }
    }
  }

  function collectSelectedScopeArrays() {
    const dvrChks = Array.from(document.querySelectorAll('#adminScopeDvrCheckList input[data-scope-dvr]'));
    const checkedDvrs = dvrChks.filter((c) => c.checked).map((c) => c.getAttribute('data-scope-dvr'));
    const allowedDvrIds = (dvrChks.length > 0 && checkedDvrs.length === dvrChks.length)
      ? ['*']
      : checkedDvrs;

    const allBios = $('adminScopeAllBiosChk') && $('adminScopeAllBiosChk').checked;
    let allowedBioIds = [];
    if (allBios) {
      allowedBioIds = ['*'];
    } else {
      const bioChks = Array.from(document.querySelectorAll('#adminScopeBioCheckList input[data-scope-bio]'));
      allowedBioIds = bioChks.filter((c) => c.checked).map((c) => c.getAttribute('data-scope-bio'));
    }
    return { allowedDvrIds, allowedBioIds };
  }

  if ($('adminUserRole')) {
    $('adminUserRole').addEventListener('change', (ev) => {
      const r = ev.target.value;
      const defaultAll = r === 'sales_manager' ? ['*'] : [];
      syncAdminScopeBoxUi(r, defaultAll, r === 'sales_manager' ? ['*'] : []);
    });
  }
  if ($('adminScopeSelectAllDvrsBtn')) {
    $('adminScopeSelectAllDvrsBtn').addEventListener('click', () => {
      document.querySelectorAll('#adminScopeDvrCheckList input[data-scope-dvr]').forEach((c) => { c.checked = true; });
    });
  }
  if ($('adminScopeClearDvrsBtn')) {
    $('adminScopeClearDvrsBtn').addEventListener('click', () => {
      document.querySelectorAll('#adminScopeDvrCheckList input[data-scope-dvr]').forEach((c) => { c.checked = false; });
    });
  }
  if ($('adminScopeAllBiosChk')) {
    $('adminScopeAllBiosChk').addEventListener('change', (ev) => {
      const chk = Boolean(ev.target.checked);
      document.querySelectorAll('#adminScopeBioCheckList input[data-scope-bio]').forEach((c) => { c.checked = chk; });
    });
  }

  async function loadAdminUsers() {
    if (!api.getAdminUsers || isScopedBranchRole()) return;
    await ensureScopeBranchesCatalog();
    const dvrNameMap = new Map(cachedScopeDvrs.map((d) => [String(d.id), d.name || d.id]));
    let scopesMap = {};
    try {
      const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
      const scResp = await fetch(resolveAdminScopeRelayOrigin() + '/api/admin-scopes', {
        headers: tok ? { Authorization: 'Bearer ' + tok } : {},
      });
      if (scResp.ok) {
        const scJson = await scResp.json();
        scopesMap = (scJson && scJson.scopes) || {};
      }
    } catch (_) {}

    const rawUsers = (await api.getAdminUsers()) || [];
    const users = rawUsers.map((u) => {
      const sc = scopesMap[String(u.username || '').toLowerCase()];
      if (sc && isScopedBranchRole(sc.role)) {
        return {
          ...u,
          role: sc.role,
          allowed_dvr_ids: sc.allowed_dvr_ids || u.allowed_dvr_ids || [],
          allowed_bio_ids: sc.allowed_bio_ids || u.allowed_bio_ids || [],
        };
      }
      return {
        ...u,
        allowed_dvr_ids: u.allowed_dvr_ids || [],
        allowed_bio_ids: u.allowed_bio_ids || [],
      };
    });

    const tbody = $('adminsTableBody');
    if (!tbody) return;
    const total = users.length || 0;
    const superCount = users.filter((u) => String(u.role || 'admin') === 'super').length;
    const adminCount = users.filter((u) => String(u.role || 'admin') !== 'super').length;
    $('adminTotalStat').textContent = total;
    $('adminSuperStat').textContent = superCount;
    $('adminNormalStat').textContent = adminCount;
    const canManage = canManageAdminUsers();
    if (!total) {
      tbody.innerHTML = '<tr><td colspan="4"><div class="empty">لا يوجد مديرين مسجلين بعد.</div></td></tr>';
      return;
    }
    tbody.innerHTML = users.map((u) => {
      const role = String(u.role || 'admin').toLowerCase();
      const dvrIds = Array.isArray(u.allowed_dvr_ids) ? u.allowed_dvr_ids : [];
      const bioIds = Array.isArray(u.allowed_bio_ids) ? u.allowed_bio_ids : [];
      const roleBadge = role === 'super' ? '<span class="badge violet">👑 سوبر أدمن</span>'
        : role === 'support' ? '<span class="badge gold">🛠️ دعم فني</span>'
        : role === 'viewer' ? '<span class="badge gray">👁️ مشاهدة عامة</span>'
        : role === 'branch_manager' ? '<span class="badge blue">🏢 مدير فرع</span>'
        : role === 'area_manager' ? '<span class="badge gold">🗺️ مدير منطقة</span>'
        : role === 'sales_manager' ? '<span class="badge green">📊 مدير مبيعات</span>'
        : '<span class="badge green">🛡️ مدير نظام</span>';

      let scopeHtml = '<span class="badge green">كامل الصلاحيات حسب الدور</span>';
      if (isScopedBranchRole(role)) {
        if (dvrIds.includes('*')) {
          scopeHtml = '<span class="badge blue">📹 كل فروع الكاميرات</span> <span class="badge green">👆 حضور البصمة</span>';
        } else if (dvrIds.length > 0) {
          scopeHtml = dvrIds.map((id) => '<span class="badge blue" style="margin:2px;">📹 ' + esc(dvrNameMap.get(String(id)) || id) + '</span>').join('') +
            ' <span class="badge gray" style="margin:2px;">👆 البصمة</span>';
        } else {
          scopeHtml = '<span class="badge red">لم يتم تحديد فروع بعد</span>';
        }
      }

      const actions = canManage
        ? '<button class="btn btn-ghost btn-sm" data-admin-edit="' + esc(u.username || '') + '" data-admin-role="' + esc(role) + '" data-admin-dvrs="' + esc(JSON.stringify(dvrIds)) + '" data-admin-bios="' + esc(JSON.stringify(bioIds)) + '">تعديل</button> ' +
        '<button class="btn btn-danger btn-sm" data-admin-remove="' + esc(u.username || '') + '">حذف</button>'
        : '<span class="badge gray">للقراءة فقط</span>';
      return '<tr>' +
        '<td><b>' + esc(u.username || '') + '</b></td>' +
        '<td>' + roleBadge + '</td>' +
        '<td>' + scopeHtml + '</td>' +
        '<td>' + actions + '</td>' +
        '</tr>';
    }).join('');
    if (!canManage) {
      tbody.insertAdjacentHTML('beforeend', '<tr><td colspan="4"><div class="hint" style="margin:0;">فقط السوبر أدمن يمكنه إنشاء أو تعديل أو حذف حسابات المديرين.</div></td></tr>');
    }
  }

  function clearAdminForm() {
    $('adminUserName').value = '';
    $('adminUserPass').value = '';
    $('adminUserRole').value = 'admin';
    $('adminUserPass').placeholder = 'اتركها فارغة إذا لم ترد تغييرها';
    if ($('adminBranchScopeBox')) $('adminBranchScopeBox').style.display = 'none';
    $('adminUserName').focus();
  }

  $('saveAdminBtn').addEventListener('click', async () => {
    if (!canManageAdminUsers()) {
      toast('فقط السوبر أدمن يمكنه إنشاء أو تعديل المديرين', 'error');
      return;
    }
    const username = $('adminUserName').value.trim();
    const password = $('adminUserPass').value.trim();
    const role = $('adminUserRole').value;
    if (!username) { toast('اكتب اسم المستخدم أولاً', 'error'); return; }
    const isScoped = isScopedBranchRole(role);
    const { allowedDvrIds, allowedBioIds } = isScoped ? collectSelectedScopeArrays() : { allowedDvrIds: [], allowedBioIds: [] };
    if (isScoped && allowedDvrIds.length === 0) {
      toast('يرجى اختيار فرع كاميرات واحد على الأقل لهذا المدير', 'error');
      return;
    }
    try {
      const r = await api.upsertAdminUser(username, password, role, currentAdminUser, currentAdminRole, allowedDvrIds, allowedBioIds);
      if (r.success) {
        // Sync scope to Relay :8790 as well when accessed directly via :8787
        try {
          const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
          await fetch(resolveAdminScopeRelayOrigin() + '/api/admin-scopes', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              ...(tok ? { Authorization: 'Bearer ' + tok } : {}),
            },
            body: JSON.stringify({ username, role, allowed_dvr_ids: allowedDvrIds, allowed_bio_ids: allowedBioIds }),
          });
        } catch (_) {}
        toast('✓ تم حفظ بيانات المدير وتخصيص الفروع بنجاح');
        clearAdminForm();
        await loadAdminUsers();
      } else {
        toast(r.error || 'فشل حفظ المدير', 'error');
      }
    } catch (err) { toast('حدث خطأ: ' + err.message, 'error'); }
  });

  $('clearAdminFormBtn').addEventListener('click', clearAdminForm);
  $('refreshAdminsBtn').addEventListener('click', loadAdminUsers);

  $('adminLoginBtn').addEventListener('click', async () => {
    const username = $('adminLoginName').value.trim();
    const password = $('adminLoginPass').value;
    if (!username) { toast('اكتب اسم المستخدم', 'error'); return; }
    try {
      const r = await api.adminLogin(username, password);
      if (r.success) {
        syncSessionIdentity(r.username || username, String(r.role || 'admin'), r.token || '');
        $('adminLoginResult').innerHTML = '<span class="badge green">تم الدخول</span> المستخدم: <b>' + esc(currentAdminUser) + '</b> · الدور: <b>' + esc(currentAdminRole) + '</b>';
        toast('تم التبديل إلى حساب ' + currentAdminUser);
        await loadAdminUsers();
        await loadStatus();
      } else {
        $('adminLoginResult').innerHTML = '<span class="badge red">فشل</span> ' + esc(r.error || 'اسم المستخدم أو كلمة المرور غير صحيحة');
        toast(r.error || 'فشل الدخول', 'error');
      }
    } catch (err) {
      $('adminLoginResult').textContent = 'حدث خطأ في تسجيل الدخول';
      toast('حدث خطأ: ' + err.message, 'error');
    }
  });

  /* ---------- Logs ---------- */
  async function loadLogs() {
    $('logsBox').textContent = '...';
    const raw = await api.getLogs();
    const logs = typeof raw === 'string' ? raw : (Array.isArray(raw) ? raw.join('\n') : '');
    $('logsBox').textContent = logs && logs.trim() ? logs : 'لا توجد عمليات مسجلة بعد.';
  }
  $('refreshLogsBtn').addEventListener('click', loadLogs);

  /* ---------- Devices ---------- */
  function ago(ts) {
    const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (s < 5) return 'الآن';
    if (s < 60) return 'منذ ' + s + ' ثانية';
    if (s < 3600) return 'منذ ' + Math.round(s / 60) + ' دقيقة';
    return 'منذ ' + Math.round(s / 3600) + ' ساعة';
  }

  const isTauriRuntime = Boolean(window.__TAURI__) || location.hostname === 'tauri.localhost' || (location.protocol !== 'http:' && location.protocol !== 'https:');
  const isAppleTouch = /iPad|iPhone|iPod/i.test(navigator.userAgent || '')
    || (navigator.platform === 'MacIntel' && Number(navigator.maxTouchPoints || 0) > 1);
  const isStandalonePwa = Boolean(
    (window.navigator && window.navigator.standalone === true) ||
    (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches)
  );
  if (isAppleTouch && !isStandalonePwa && !isTauriRuntime && $('iosInstallBanner')) {
    try {
      if (localStorage.getItem('itk_hide_ios_banner') !== '1') {
        $('iosInstallBanner').style.display = 'flex';
      }
    } catch (_) {
      $('iosInstallBanner').style.display = 'flex';
    }
    if ($('dismissIosBannerBtn')) {
      $('dismissIosBannerBtn').addEventListener('click', () => {
        $('iosInstallBanner').style.display = 'none';
        try { localStorage.setItem('itk_hide_ios_banner', '1'); } catch (_) { }
      });
    }
  }
  let serverHttpBase = isTauriRuntime ? 'http://127.0.0.1:8787' : '';

  async function loadServerInfo() {
    if (!api.getServerInfo) return;
    const info = await api.getServerInfo();
    if (info && info.port && isTauriRuntime) {
      serverHttpBase = 'http://127.0.0.1:' + info.port;
    }
    $('serverUrl').textContent = 'http://' + info.ip + ':' + info.port;
    $('serverToken').textContent = info.token;
  }

  /* ---------- Groups & Speed Helpers ---------- */
  let groupsCache = [];

  const SPEED_PRESETS = [
    [0, 'بدون حد'],
    [512, '512 Kbps'],
    [1024, '1 Mbps'],
    [2048, '2 Mbps'],
    [4096, '4 Mbps'],
    [8192, '8 Mbps'],
    [16384, '16 Mbps'],
    [32768, '32 Mbps'],
    [51200, '50 Mbps']
  ];

  function sitesCell(sites, denied) {
    const list = Array.isArray(sites) ? sites.filter(Boolean) : [];
    const blocked = Array.isArray(denied) ? denied.filter(Boolean) : [];
    let html = '';
    if (!list.length && !blocked.length) {
      return '<span style="color:#94a3b8;font-size:12px;">—</span>';
    }
    if (list.length) {
      const shown = list.slice(0, 2).join(' · ');
      const more = list.length > 2 ? ' +' + (list.length - 2) : '';
      html += '<span class="badge" style="background:rgba(15,76,129,0.08);color:var(--primary);font-family:ui-monospace,monospace;font-size:11px;font-weight:700;padding:3px 8px;border-radius:6px;max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + esc(list.join('\n')) + '">' + esc(shown + more) + '</span>';
    }
    if (blocked.length) {
      const shownB = blocked.slice(0, 2).join(' · ');
      const moreB = blocked.length > 2 ? ' +' + (blocked.length - 2) : '';
      html += '<span class="badge red" style="font-family:ui-monospace,monospace;font-size:11px;font-weight:700;padding:3px 8px;border-radius:6px;margin-inline-start:6px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + esc('نطاقات ممنوعة تحتاج السماح:\n' + blocked.join('\n')) + '">' + esc('ممنوع: ' + shownB + moreB) + '</span>';
    }
    return html;
  }

  function speedOptions(current) {
    const cur = Number(current || 0);
    return SPEED_PRESETS.map(function (p) {
      return '<option value="' + p[0] + '"' + (p[0] === cur ? ' selected' : '') + '>' + p[1] + '</option>';
    }).join('');
  }

  async function ensureGroupsCache() {
    if (groupsCache.length) return;
    try { const gr = await api.getRelayGroups(); groupsCache = (gr && gr.groups) || []; } catch (e) { }
  }

  function deviceRow(d, prefix) {
    const online = d.online;
    const usbBlocked = Boolean(d.usb_blocked);
    const state = !online ? '<span class="badge gray">غير متصل</span>'
      : d.blocked ? '<span class="badge red">مقفول</span>' : '<span class="badge green">مفتوح</span>';
    const usbStateBadge = usbBlocked
      ? '<span class="badge amber" title="منافذ تخزين USB والفلاشات مقفولة على هذا الجهاز">🔌 USB مقفول</span>'
      : '';
    let evBadge = '';
    let svcResultBanner = '';
    if (d.last_event === 'unblock_password' && d.last_event_at) {
      evBadge = '<span class="badge gold">فتح بكلمة سر · ' + ago(d.last_event_at) + '</span>';
    } else if (d.last_event === 'block_password' && d.last_event_at) {
      evBadge = '<span class="badge violet">قفل يدوي · ' + ago(d.last_event_at) + '</span>';
    } else if (typeof d.last_event === 'string' && d.last_event.startsWith('svc:')) {
      const svcMsg = d.last_event.slice(4);
      evBadge = '<span class="badge green" title="' + esc(svcMsg) + '">⚡ تم تنفيذ خدمة · ' + (d.last_event_at ? ago(d.last_event_at) : 'الآن') + '</span>';
      svcResultBanner =
        '<div style="width:100%;margin-top:8px;padding:7px 11px;border-radius:8px;background:rgba(16,185,129,0.09);border:1px solid rgba(16,185,129,0.28);font-size:12px;font-weight:700;color:#059669;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">' +
        '<span>' + esc(svcMsg) + '</span>' +
        '<span class="mono" style="font-size:11px;color:#64748b;">' + (d.last_event_at ? ago(d.last_event_at) : '') + '</span>' +
        '</div>';
    }

    // Hardware Health & Disk Space Alert Badge (Zero-CPU telemetry sampled every 5 mins)
    const diskFreeGb = Number(d.disk_free_gb || 0);
    const diskTotalGb = Number(d.disk_total_gb || 0);
    const ramTotalGb = Number(d.ram_total_gb || 0);
    const ramUsedPct = Number(d.ram_used_pct || 0);
    const uptimeHours = Number(d.uptime_hours || 0);
    const isLowDisk = diskTotalGb > 0 && diskFreeGb < 12;
    const isWarnDisk = diskTotalGb > 0 && !isLowDisk && diskFreeGb < 25;
    let hwHealthBadges = '';
    if (diskTotalGb > 0) {
      const dClr = isLowDisk
        ? 'background:rgba(239,68,68,0.16);color:#dc2626;border:1px solid rgba(239,68,68,0.4);'
        : (isWarnDisk
          ? 'background:rgba(245,158,11,0.15);color:#d97706;'
          : 'background:rgba(16,185,129,0.12);color:#059669;');
      const dIcon = isLowDisk ? '🚨 C: ممتلئ ' : (isWarnDisk ? '⚠️ C: حر ' : '💾 C: حر ');
      const dExtra = (!isLowDisk && !isWarnDisk) ? ' dev-pill-extra' : '';
      hwHealthBadges +=
        '<span class="device-meta-pill mono' + dExtra + '" dir="ltr" style="' + dClr + 'font-weight:800;" title="المساحة الفارغة على القرص C: ' + diskFreeGb + ' GB من إجمالي ' + diskTotalGb + ' GB">' +
        dIcon + diskFreeGb + '/' + diskTotalGb + ' GB</span>';
    }
    if (ramTotalGb > 0) {
      const rHigh = ramUsedPct >= 88;
      const rClr = rHigh
        ? 'background:rgba(239,68,68,0.14);color:#dc2626;'
        : 'background:rgba(14,165,233,0.11);color:#0284c7;';
      hwHealthBadges +=
        '<span class="device-meta-pill mono' + (rHigh ? '' : ' dev-pill-extra') + '" dir="ltr" style="' + rClr + 'font-weight:700;" title="استهلاك الذاكرة العشوائية RAM: ' + ramUsedPct + '% من إجمالي ' + ramTotalGb + ' GB' + (uptimeHours > 0 ? (' · مدة تشغيل الويندوز: ' + uptimeHours + ' ساعة') : '') + '">' +
        '🧠 RAM ' + ramUsedPct + '% (' + ramTotalGb + 'G)' + (uptimeHours >= 1 ? (' · ⏱ ' + Math.round(uptimeHours) + 'h') : '') + '</span>';
    }

    // Branch Internet Stability & ISP Monitor Badge (Zero-CPU server-side tracking)
    const netDrops = Number(d.net_drops_today || 0);
    const netDownSecs = Number(d.net_downtime_secs_today || 0);
    const netFirstSeen = Number(d.net_first_seen_at || 0);
    const netIpChanges = Number(d.net_ip_changes_today || 0);
    const netLastDropSecs = Number(d.net_last_drop_secs || 0);
    const isUnstableNet = netDrops >= 2 || netDownSecs >= 600;
    if (online || netFirstSeen > 0 || netDrops > 0) {
      const elapsedDaySecs = netFirstSeen > 0 ? Math.max(300, Math.round((Date.now() - netFirstSeen) / 1000)) : 3600;
      const stabPct = netDrops === 0
        ? 100
        : Math.max(10, Math.min(99, Math.round(((elapsedDaySecs - Math.min(elapsedDaySecs * 0.9, netDownSecs)) / elapsedDaySecs) * 100)));
      const downMins = Math.max(1, Math.round(netDownSecs / 60));
      let netStyle = '';
      let netLabel = '';
      if (netDrops === 0) {
        netStyle = 'background:rgba(16,185,129,0.13);color:#10b981;font-weight:800;';
        netLabel = '🟢 مستقر 100%';
      } else if (netDrops <= 2 && netDownSecs < 900) {
        netStyle = 'background:rgba(245,158,11,0.16);color:#f59e0b;font-weight:800;';
        netLabel = '🟠 متقطع (' + stabPct + '%)';
      } else {
        netStyle = 'background:rgba(239,68,68,0.16);color:#f87171;border:1px solid rgba(239,68,68,0.38);font-weight:800;';
        netLabel = '🔴 غير مستقر (' + netDrops + ' فصل)';
      }
      const netTip = 'مراقب ثبات الإنترنت في الفرع اليوم:\n' +
        '• نسبة الاستقرار: ' + stabPct + '%\n' +
        '• عدد مرات انقطاع الخط اليوم: ' + netDrops + '\n' +
        '• إجمالي مدة الانقطاع اليوم: ' + (netDownSecs ? (downMins + ' دقيقة (' + netDownSecs + ' ثانية)') : '0 دقيقة') + '\n' +
        (netLastDropSecs ? ('• مدة آخر انقطاع: ' + Math.max(1, Math.round(netLastDropSecs / 60)) + ' دقيقة\n') : '') +
        '• الـ IP الحالي للفرع: ' + (d.ip || '—') +
        (netIpChanges > 0 ? (' (تغير الـ IP اليوم ' + netIpChanges + ' مرة — السابق: ' + (d.net_prev_ip || '—') + ')') : '');
      hwHealthBadges +=
        '<span class="device-meta-pill" style="' + netStyle + 'cursor:pointer;" data-open-inventory="' + esc(d.device_id) + '" data-transport="' + prefix + '" title="' + esc(netTip) + '">' +
        esc(netLabel) + '</span>';
    }
    const hasInvSpecs = Boolean(d.hw_inventory && d.hw_inventory.cpu_model);
    if (hasInvSpecs) {
      const inv = d.hw_inventory;
      const shortCpu = String(inv.cpu_model || '').replace(/\(R\)|\(TM\)|CPU|Processor|@.*$/gi, '').replace(/\s+/g, ' ').trim().slice(0, 26);
      hwHealthBadges +=
        '<span class="device-meta-pill" style="background:rgba(99,102,241,0.12);color:#4f46e5;font-weight:700;cursor:pointer;" data-open-inventory="' + esc(d.device_id) + '" data-transport="' + prefix + '" title="اضغط لعرض بطاقة المواصفات الكاملة للجهاز (المعالج، البوردة، الهارد، الويندوز، MAC Address)">' +
        '📋 ' + esc(shortCpu || 'المواصفات') + '</span>';
    }
    const shown = d.label || d.hostname || d.device_id;
    const sub = d.label && d.hostname ? esc(d.hostname) : '';
    const rd = d.rustdesk_id ? esc(d.rustdesk_id) : '';
    const opts = ['<option value="">— افتراضي —</option>'].concat(
      groupsCache.map(function (g) {
        return '<option value="' + esc(g.id) + '"' + (d.group_id === g.id ? ' selected' : '') + '>' + esc(g.name) + '</option>';
      })
    ).join('');
    const groupSel = '<select class="input" style="padding:6px 10px;font-size:12.5px;min-width:130px;" data-dev-group="' + esc(d.device_id) + '" data-transport="' + prefix + '">' + opts + '</select>';
    const usbBtn = usbBlocked
      ? '<button class="btn btn-success btn-sm" data-dev-cmd="usb_unblock" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '" title="فتح منافذ الفلاشات ووحدات التخزين USB لهذا الجهاز فقط">🔓 USB</button>'
      : '<button class="btn btn-ghost btn-sm" data-dev-cmd="usb_block" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '" title="قفل منافذ الفلاشات ووحدات التخزين USB لهذا الجهاز فقط">🔌 USB</button>';

    const capAccess = online
      ? '<div class="dev-capsule">' +
        '<button class="btn btn-danger btn-sm" data-dev-cmd="block" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '">🔒 قفل</button>' +
        '<button class="btn btn-success btn-sm" data-dev-cmd="unblock" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '">🔓 فتح</button>' +
        usbBtn +
        '</div>'
      : '';

    const capVision =
      '<div class="dev-capsule">' +
      (d.rustdesk_id
        ? '<button class="btn btn-ghost btn-sm" data-support-device="' + esc(d.rustdesk_id) + '" data-rd-pass="' + esc(d.rustdesk_password || '') + '" data-dev-ip="' + esc(d.ip || '') + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '" title="دعم فني كامل مع التحكم بالماوس والكيبورد">🛠 دعم</button>'
        : '<a class="btn btn-ghost btn-sm" href="https://rustdesk.com" target="_blank" rel="noopener" style="text-decoration:none;">⬇ RustDesk</a>') +
      '<button class="btn btn-ghost btn-sm" data-watch-device="' + esc(d.device_id) + '" data-rd-id="' + esc(d.rustdesk_id || '') + '" data-rd-pass="' + esc(d.rustdesk_password || '') + '" data-dev-ip="' + esc(d.ip || '') + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '" title="مشاهدة حية للشاشة">👁 مشاهدة</button>' +
      '<button class="btn btn-ghost btn-sm" data-screen-device="' + esc(d.device_id) + '" data-rd-id="' + esc(d.rustdesk_id || '') + '" data-rd-pass="' + esc(d.rustdesk_password || '') + '" data-dev-ip="' + esc(d.ip || '') + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '" title="التقاط صورة فورية للشاشة">🖥 شاشة</button>' +
      '<button class="btn btn-ghost btn-sm" data-camera-device="' + esc(d.device_id) + '" data-rd-id="' + esc(d.rustdesk_id || '') + '" data-rd-pass="' + esc(d.rustdesk_password || '') + '" data-dev-ip="' + esc(d.ip || '') + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '" title="مشاهدة بث الكاميرا">📷 كاميرا</button>' +
      '</div>';

    const drawerKey = prefix + ':' + d.device_id;
    const isDrawerOpen = openDeviceDrawers.has(drawerKey);

    const capAdmin =
      '<div class="dev-capsule">' +
      (online
        ? '<details class="power-menu"><summary class="btn btn-ghost btn-sm">⚡ خدمات ▾</summary><div class="power-list" style="min-width:240px;">' +
          '<button type="button" data-dev-cmd="optimize_pc" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">🧹 تنظيف وتسريع الجهاز (Temp + DNS)</button>' +
          '<button type="button" data-dev-cmd="fix_printers" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">🖨️ إصلاح الطابعات وطابور الطباعة</button>' +
          '<button type="button" data-dev-cmd="scan_startup" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">🚀 كشف برامج بدء التشغيل الثقيلة</button>' +
          '<button type="button" data-dev-prompt-cmd="remove_startup" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">✂️ تعطيل برنامج من بدء التشغيل...</button>' +
          '<button type="button" data-dev-prompt-cmd="msg" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">📢 رسالة تنبيه فورية على الشاشة...</button>' +
          '<button type="button" data-dev-cmd="refresh_health" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">💻 فحص حالة الهارد C: والـ RAM الآن</button>' +
          '<button type="button" data-dev-cmd="collect_inventory" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">📋 سحب بطاقة المواصفات الكاملة للجهاز</button>' +
          '<button type="button" data-dev-cmd="update_client" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">⬆ تحديث نسخة الكلاينت عن بُعد</button>' +
          '</div></details>' +
          '<details class="power-menu"><summary class="btn btn-ghost btn-sm">⏻ طاقة ▾</summary><div class="power-list">' +
          '<button type="button" data-dev-cmd="restart" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">⟳ إعادة تشغيل</button>' +
          '<button type="button" class="danger" data-dev-cmd="shutdown" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">⏻ إيقاف التشغيل</button>' +
          '<button type="button" data-dev-cmd="cancel_power" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">✕ إلغاء الإيقاف/الريستارت</button>' +
          '</div></details>'
        : '') +
      '<button class="btn btn-ghost btn-sm" data-open-inventory="' + esc(d.device_id) + '" data-transport="' + prefix + '" title="بطاقة المواصفات الكاملة للجهاز">📋 مواصفات</button>' +
      '<button type="button" class="btn btn-ghost btn-sm' + (isDrawerOpen ? ' drawer-toggle-active' : '') + '" data-toggle-dev-drawer="' + esc(drawerKey) + '" title="إظهار/إخفاء إعدادات المجموعة والسرعة والمواقع والاسم">⚙ خيارات ▾</button>' +
      '<button class="btn btn-ghost btn-sm btn-delete" data-delete-device="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '" title="حذف الجهاز">🗑</button>' +
      '</div>';

    const controls = capAccess + capVision + capAdmin;

    const verStr = String(d.app_version || '1.0.0').replace(/^v/i, '');
    const targetVer = String(d.latest_client_version || latestClientVersion || '1.2.3').replace(/^v/i, '');
    if (compareSemver(targetVer, latestClientVersion) > 0) latestClientVersion = targetVer;
    const isLatestVer = compareSemver(verStr, targetVer) >= 0;
    const grpObj = (groupsCache || []).find((g) => g.id === d.group_id);
    const grpPill = grpObj ? '<span class="device-meta-pill" style="border-color:rgba(217,160,91,0.35);color:#EAC089;font-weight:700;">' + esc(grpObj.name) + '</span>' : '';
    const searchText = [shown, d.hostname, d.ip, d.rustdesk_id, d.device_id, 'v' + verStr, grpObj ? grpObj.name : ''].filter(Boolean).join(' ').toLowerCase();
    return '<div class="device-card' + (online ? (d.blocked ? ' is-blocked' : ' is-open') : ' is-offline') + (isDrawerOpen ? ' drawer-open' : '') + '" data-device-id="' + esc(d.device_id) + '"' +
      ' data-online="' + (online ? '1' : '0') + '" data-blocked="' + (d.blocked ? '1' : '0') + '"' +
      ' data-usb-blocked="' + (usbBlocked ? '1' : '0') + '"' +
      ' data-low-disk="' + (isLowDisk ? '1' : '0') + '"' +
      ' data-unstable-net="' + (isUnstableNet ? '1' : '0') + '"' +
      ' data-outdated="' + (isLatestVer ? '0' : '1') + '"' +
      ' data-group="' + esc(d.group_id || '') + '" data-q="' + esc(searchText) + '">' +
      '<div class="device-card-header">' +
      '<div class="device-info-main">' +
      '<div class="device-avatar ' + (online ? 'online' : 'offline') + '">' +
      '<svg class="icon" viewBox="0 0 24 24"><rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/></svg>' +
      '</div>' +
      '<div class="device-titles">' +
      '<div class="device-name-row">' +
      '<span class="device-name">' + esc(shown) + '</span>' +
      '<span class="device-status-badge">' + state + '</span>' +
      usbStateBadge +
      evBadge +
      '</div>' +
      '<div class="device-meta-row">' +
      grpPill +
      '<span class="device-meta-pill ip">' + esc(d.ip || '—') + '</span>' +
      '<span class="device-meta-pill dev-pill-extra" style="background:' + (prefix === 'lan' ? 'rgba(14,165,233,0.12);color:#38bdf8;' : 'rgba(139,92,246,0.12);color:#a78bfa;') + 'font-weight:700;">' + (prefix === 'lan' ? 'LAN' : 'Relay') + '</span>' +
      '<span class="device-meta-pill mono' + (isLatestVer ? ' dev-pill-extra' : '') + '" dir="ltr" style="background:' + (isLatestVer ? 'rgba(16,185,129,0.15);color:#059669;' : 'rgba(245,158,11,0.16);color:#d97706;') + 'font-weight:800;" title="' + (isLatestVer ? 'محدّث على آخر إصدار (v' + esc(targetVer) + ')' : 'إصدار قديم (v' + esc(verStr) + ') — اضغط ⬆ تحديث للترقية إلى v' + esc(targetVer)) + '">' + (isLatestVer ? '✓ v' : '⚠ v') + esc(verStr) + '</span>' +
      (sub ? '<span class="device-hostname-text">' + sub + '</span>' : '') +
      '<span class="device-meta-pill time">' + (d.last_seen ? ago(d.last_seen) : '-') + '</span>' +
      hwHealthBadges +
      (rd ? '<span class="device-meta-pill rd">RustDesk: ' + rd + '</span>' : '') +
      '</div>' +
      '</div>' +
      '</div>' +
      '<div class="device-actions-toolbar">' +
      controls +
      '</div>' +
      '</div>' +
      '<div class="device-card-body">' +
      '<div class="device-config-item">' +
      '<span class="device-config-label">المجموعة:</span>' +
      groupSel +
      '</div>' +
      '<div class="device-config-item">' +
      '<span class="device-config-label">السرعة:</span>' +
      '<div class="device-throttle-wrap">' +
      '<select class="input" data-throttle-input="' + esc(d.device_id) + '" data-transport="' + prefix + '" style="min-width:115px;padding:6px 10px;font-size:12.5px;">' +
      speedOptions(d.throttle_kbps) +
      '</select>' +
      '<button class="btn btn-primary btn-sm" data-throttle-apply="' + esc(d.device_id) + '" data-transport="' + prefix + '">تعيين</button>' +
      '</div>' +
      '</div>' +
      '<div class="device-config-item device-sites-item">' +
      '<span class="device-config-label">المواقع:</span>' +
      '<div class="device-sites-content">' +
      sitesCell(d.sites, d.denied) +
      '</div>' +
      '</div>' +
      '<div class="device-config-item" style="gap:6px;margin-inline-start:auto;">' +
      '<button class="btn btn-ghost btn-sm" data-rename-device="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-current-name="' + esc(d.label || '') + '">✎ تعديل الاسم</button>' +
      (d.rustdesk_id ? '<button class="btn btn-ghost btn-sm" data-rdpass-device="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-current-rdpass="' + esc(d.rustdesk_password || '') + '">🔑 كلمة RustDesk</button>' : '') +
      (online ? '<button class="btn btn-ghost btn-sm" data-dev-cmd="update_client" data-id="' + esc(d.device_id) + '" data-transport="' + prefix + '" data-device-name="' + esc(shown) + '">⬆ تحديث الكلاينت</button>' : '') +
      '</div>' +
      svcResultBanner +
      '</div>' +
      '</div>';
  }

  let lanTableHover = false;
  document.addEventListener('mouseover', (e) => {
    if (e.target.closest && e.target.closest('#view-devices .devices-card-container')) lanTableHover = true;
  });
  document.addEventListener('mouseout', (e) => {
    if (e.target.closest && e.target.closest('#view-devices .devices-card-container')) lanTableHover = false;
  });

  function buildDevicesRenderKey(devices, prefix) {
    const grpKey = (groupsCache || []).map((g) => g.id + ':' + g.name).join(',');
    return prefix + '|' + grpKey + '|' + (devices || []).map((d) => [
      d.device_id || '',
      d.online ? '1' : '0',
      d.blocked ? '1' : '0',
      d.usb_blocked ? '1' : '0',
      d.app_version || '',
      d.label || '',
      d.hostname || '',
      d.ip || '',
      d.group_id || '',
      d.throttle_kbps || 0,
      d.rustdesk_id || '',
      d.rustdesk_password || '',
      d.last_event || '',
      d.last_event_at || 0,
      d.disk_free_gb || 0,
      d.ram_used_pct || 0,
      d.net_drops_today || 0,
      d.net_downtime_secs_today || 0,
      (d.hw_inventory && d.hw_inventory.cpu_model) || '',
      (d.sites || []).join(','),
      (d.denied || []).join(','),
    ].join('\x1f')).join('\n');
  }

  function refreshDeviceTimePills(containerId, devices) {
    const box = $(containerId);
    if (!box) return;
    const byId = {};
    (devices || []).forEach((d) => { if (d && d.device_id) byId[d.device_id] = d; });
    box.querySelectorAll('.device-card').forEach((card) => {
      const d = byId[card.dataset.deviceId];
      if (!d) return;
      const tEl = card.querySelector('.device-meta-pill.time');
      if (tEl) {
        const nextText = d.last_seen ? ago(d.last_seen) : '-';
        if (tEl.textContent !== nextText) tEl.textContent = nextText;
      }
    });
  }

  let lanDevicesBusy = false;
  let lastLanDevicesSnapshot = [];
  let lastLanRenderKey = '';
  async function loadDevices() {
    if (!api.getDevices || lanDevicesBusy) return;
    const ae = document.activeElement;
    if (ae && ae.tagName === 'SELECT' && ae.closest('#view-devices')) return;
    if (document.querySelector('#view-devices details.power-menu[open]')) return;
    if (lanTableHover) return;
    lanDevicesBusy = true;
    try {
      await ensureGroupsCache();
      let devices = [];
      try { devices = (await api.getDevices()) || []; } catch (e) { devices = []; }
      lastLanDevicesSnapshot = devices;
      const online = devices.filter((d) => d.online).length;
      if ($('navDeviceCount')) $('navDeviceCount').textContent = devices.length;
      if ($('kpiLan')) $('kpiLan').textContent = online;
      $('devicesEmpty').style.display = devices.length ? 'none' : 'block';
      const bodyEl = $('devicesBody');
      const nextKey = buildDevicesRenderKey(devices, 'lan');
      if (nextKey !== lastLanRenderKey || bodyEl.querySelectorAll('.device-card').length !== devices.length) {
        lastLanRenderKey = nextKey;
        bodyEl.innerHTML = devices.map((d) => deviceRow(d, 'lan')).join('');
        applyDeviceFilter('devicesBody');
      } else {
        refreshDeviceTimePills('devicesBody', devices);
      }
    } finally {
      lanDevicesBusy = false;
    }
  }

  /* ---------- بحث وفلترة الأجهزة + كروت الأقسام الزجاجية التفاعلية (LAN و Relay) ---------- */
  const openDeviceDrawers = new Set();
  const deviceFilters = {};
  const FILTER_PILLS = [
    ['all', 'الكل'], ['online', 'متصل'], ['offline', 'غير متصل'], ['blocked', 'مقفول'], ['open', 'مفتوح'], ['usb_locked', 'USB مقفول'], ['low_disk', 'قرص C ممتلئ'], ['unstable_net', 'خط متقطع'], ['outdated', 'يحتاج تحديث'],
  ];

  document.addEventListener('click', (e) => {
    const drBtn = e.target.closest && e.target.closest('[data-toggle-dev-drawer]');
    if (drBtn) {
      e.preventDefault();
      const k = drBtn.getAttribute('data-toggle-dev-drawer');
      const card = drBtn.closest('.device-card');
      if (card && k) {
        const willOpen = !card.classList.contains('drawer-open');
        card.classList.toggle('drawer-open', willOpen);
        drBtn.classList.toggle('drawer-toggle-active', willOpen);
        if (willOpen) openDeviceDrawers.add(k);
        else openDeviceDrawers.delete(k);
      }
      return;
    }
    const bentoBtn = e.target.closest && e.target.closest('[data-bento-group]');
    if (bentoBtn) {
      const cid = bentoBtn.getAttribute('data-bento-cid');
      const gid = bentoBtn.getAttribute('data-bento-group');
      if (cid && deviceFilters[cid]) {
        deviceFilters[cid].group = gid;
        applyDeviceFilter(cid);
      }
    }
  });

  function mountDeviceToolbar(containerId) {
    const box = $(containerId);
    if (!box || $(containerId + 'Toolbar')) return;
    deviceFilters[containerId] = { q: '', status: 'all', group: '' };

    const bento = document.createElement('div');
    bento.className = 'dept-bento-grid';
    bento.id = containerId + 'DeptBento';
    box.parentNode.insertBefore(bento, box);

    const bar = document.createElement('div');
    bar.className = 'dev-toolbar';
    bar.id = containerId + 'Toolbar';
    bar.innerHTML =
      '<div class="dev-search">' +
      '<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>' +
      '<input type="search" placeholder="بحث بالاسم أو IP أو رقم RustDesk..." data-dev-search>' +
      '</div>' +
      '<div class="dev-pills">' +
      FILTER_PILLS.map((p) => '<button type="button" class="dev-pill' + (p[0] === 'all' ? ' active' : '') + '" data-dev-filter="' + p[0] + '">' + p[1] + ' <b>0</b></button>').join('') +
      '</div>' +
      '<select class="input dev-group-filter" data-dev-group-filter><option value="">كل المجموعات</option></select>';
    box.parentNode.insertBefore(bar, box);

    const nomatch = document.createElement('div');
    nomatch.className = 'empty dev-nomatch';
    nomatch.id = containerId + 'NoMatch';
    nomatch.style.display = 'none';
    nomatch.textContent = 'لا توجد أجهزة مطابقة للبحث أو الفلتر الحالي';
    box.parentNode.insertBefore(nomatch, box.nextSibling);

    let t = null;
    bar.querySelector('[data-dev-search]').addEventListener('input', (e) => {
      clearTimeout(t);
      t = setTimeout(() => { deviceFilters[containerId].q = e.target.value.trim().toLowerCase(); applyDeviceFilter(containerId); }, 150);
    });
    bar.querySelectorAll('[data-dev-filter]').forEach((b) => b.addEventListener('click', () => {
      bar.querySelectorAll('[data-dev-filter]').forEach((x) => x.classList.toggle('active', x === b));
      deviceFilters[containerId].status = b.dataset.devFilter;
      applyDeviceFilter(containerId);
    }));
    bar.querySelector('[data-dev-group-filter]').addEventListener('change', (e) => {
      deviceFilters[containerId].group = e.target.value;
      applyDeviceFilter(containerId);
    });
  }

  function applyDeviceFilter(containerId) {
    const box = $(containerId);
    const f = deviceFilters[containerId];
    if (!box || !f) return;
    const cards = Array.from(box.querySelectorAll('.device-card'));
    const counts = { all: 0, online: 0, offline: 0, blocked: 0, open: 0, usb_locked: 0, low_disk: 0, unstable_net: 0, outdated: 0 };
    let visible = 0;
    cards.forEach((c) => {
      const on = c.dataset.online === '1';
      const bl = c.dataset.blocked === '1';
      const ubl = c.dataset.usbBlocked === '1';
      const lowD = c.dataset.lowDisk === '1';
      const unNet = c.dataset.unstableNet === '1';
      const out = c.dataset.outdated === '1';
      const inGroup = !f.group || c.dataset.group === f.group;
      const inSearch = !f.q || (c.dataset.q || '').includes(f.q);
      if (inGroup && inSearch) {
        counts.all++;
        counts[on ? 'online' : 'offline']++;
        if (on) counts[bl ? 'blocked' : 'open']++;
        if (ubl) counts.usb_locked++;
        if (lowD) counts.low_disk++;
        if (unNet) counts.unstable_net++;
        if (out) counts.outdated++;
      }
      const statusOk = f.status === 'all' || (f.status === 'online' && on) || (f.status === 'offline' && !on) ||
        (f.status === 'blocked' && on && bl) || (f.status === 'open' && on && !bl) || (f.status === 'usb_locked' && ubl) || (f.status === 'low_disk' && lowD) || (f.status === 'unstable_net' && unNet) || (f.status === 'outdated' && out);
      const show = inGroup && inSearch && statusOk;
      c.style.display = show ? '' : 'none';
      if (show) visible++;
    });
    const bar = $(containerId + 'Toolbar');
    if (bar) {
      bar.querySelectorAll('[data-dev-filter]').forEach((b) => { b.querySelector('b').textContent = counts[b.dataset.devFilter]; });
      const sel = bar.querySelector('[data-dev-group-filter]');
      if (sel && document.activeElement !== sel) {
        const cur = f.group;
        sel.innerHTML = '<option value="">كل المجموعات</option>' + groupsCache.map((g) =>
          '<option value="' + esc(g.id) + '"' + (g.id === cur ? ' selected' : '') + '>' + esc(g.name) + '</option>').join('');
        sel.style.display = groupsCache.length ? '' : 'none';
      }
    }

    // تحديث كروت الأقسام / الفروع الزجاجية بالأعلى (Department Bento Bar)
    const bentoEl = $(containerId + 'DeptBento');
    if (bentoEl) {
      const grpStats = new Map();
      let allTot = 0, allOn = 0, allBl = 0;
      cards.forEach((c) => {
        const gid = c.dataset.group || '';
        const on = c.dataset.online === '1';
        const bl = c.dataset.blocked === '1';
        allTot++;
        if (on) { allOn++; if (bl) allBl++; }
        if (gid) {
          const st = grpStats.get(gid) || { tot: 0, on: 0, bl: 0 };
          st.tot++;
          if (on) { st.on++; if (bl) st.bl++; }
          grpStats.set(gid, st);
        }
      });
      const icons = ['🏢', '💼', '🖥️', '📊', '🛡️', '🏬', '⚡', '🌐'];
      let bentoHtml =
        '<button type="button" class="dept-bento-card' + (f.group === '' ? ' active' : '') + '" data-bento-cid="' + containerId + '" data-bento-group="">' +
        '<div class="dept-bento-info">' +
        '<div class="dept-bento-title"><i></i><span>كل الأقسام والفروع</span></div>' +
        '<div class="dept-bento-sub"><span>' + allTot + ' جهاز</span> · <span class="c-on">' + allOn + ' متصل</span>' + (allBl ? ' · <span class="c-bl">' + allBl + ' مقفل</span>' : '') + '</div>' +
        '</div>' +
        '<div class="dept-bento-icon">🏛️</div>' +
        '</button>';
      (groupsCache || []).forEach((g, idx) => {
        const st = grpStats.get(g.id) || { tot: 0, on: 0, bl: 0 };
        bentoHtml +=
          '<button type="button" class="dept-bento-card' + (f.group === g.id ? ' active' : '') + '" data-bento-cid="' + containerId + '" data-bento-group="' + esc(g.id) + '">' +
          '<div class="dept-bento-info">' +
          '<div class="dept-bento-title"><i></i><span>' + esc(g.name) + '</span></div>' +
          '<div class="dept-bento-sub"><span>' + st.tot + ' جهاز</span> · <span class="c-on">' + st.on + ' متصل</span>' + (st.bl ? ' · <span class="c-bl">' + st.bl + ' مقفل</span>' : '') + '</div>' +
          '</div>' +
          '<div class="dept-bento-icon">' + icons[idx % icons.length] + '</div>' +
          '</button>';
      });
      bentoEl.innerHTML = bentoHtml;
    }

    const nm = $(containerId + 'NoMatch');
    if (nm) nm.style.display = cards.length && !visible ? 'block' : 'none';
  }

  mountDeviceToolbar('devicesBody');
  mountDeviceToolbar('relayDevicesBody');

  document.addEventListener('click', async (e) => {
    const b = e.target.closest('[data-dev-cmd]');
    if (!b) return;
    const cmd = b.dataset.devCmd;
    const name = b.dataset.deviceName || 'الجهاز';
    const POWER_MSG = {
      restart: 'إعادة تشغيل "' + name + '"؟\nسيظهر للموظف تحذير، ويُعاد التشغيل بعد 60 ثانية (يمكنك الإلغاء خلالها).',
      shutdown: 'إيقاف تشغيل "' + name + '"؟\nسيظهر للموظف تحذير، ويُطفأ الجهاز بعد 60 ثانية (يمكنك الإلغاء خلالها).\nتنبيه: لن تستطيع تشغيله مرة أخرى عن بُعد.',
      update_client: 'إرسال تحديث الكلاينت الصامت إلى "' + name + '"؟\nسيتم تحميل أحدث إصدار وتثبيته في الخلفية تلقائياً بدون ظهور أي نافذة للموظف.',
    };
    if (POWER_MSG[cmd] && !confirm(POWER_MSG[cmd])) return;
    const menu = b.closest('details.power-menu');
    if (menu) menu.open = false;
    try {
      const isRelay = b.dataset.transport === 'relay';
      const r = isRelay
        ? await api.sendRelayCommand(b.dataset.id, cmd, currentAdminUser, currentAdminRole)
        : await api.sendDeviceCommand(b.dataset.id, cmd, currentAdminUser, currentAdminRole);
      if (r && r.success === false) { toast(r.error || 'فشل إرسال الأمر', 'error'); return; }
      const DONE = {
        usb_block: '🔌 تم إرسال أمر قفل منافذ تخزين USB للجهاز',
        usb_unblock: '🔓 تم إرسال أمر فتح منافذ تخزين USB للجهاز',
        optimize_pc: '🧹 تم إرسال أمر تنظيف وتسريع الجهاز — ستظهر النتيجة على بطاقة الجهاز خلال ثوانٍ',
        fix_printers: '🖨️ تم إرسال أمر إصلاح الطابعات وطابور الطباعة — ستظهر قائمة الطابعات على بطاقة الجهاز خلال ثوانٍ',
        scan_startup: '🚀 تم إرسال أمر فحص برامج بدء التشغيل — ستظهر القائمة على بطاقة الجهاز خلال ثوانٍ',
        refresh_health: '💻 تم إرسال طلب فحص الهارد C: والـ RAM',
        collect_inventory: '📋 تم إرسال طلب سحب بطاقة المواصفات الكاملة — ستظهر على كارت الجهاز وفي بطاقة المواصفات خلال ثوانٍ',
        restart: 'تم إرسال أمر إعادة التشغيل — يُنفَّذ بعد 60 ثانية',
        shutdown: 'تم إرسال أمر إيقاف التشغيل — يُنفَّذ بعد 60 ثانية',
        cancel_power: 'تم إرسال أمر الإلغاء',
        update_client: 'تم إرسال أمر التحديث الصامت — يُثبَّت ويعود للاتصال خلال دقيقة',
      };
      toast(DONE[cmd] || ('تم إرسال الأمر' + (isRelay ? ' للـ Relay' : '، يصل خلال ثوانٍ')));
      setTimeout(isRelay ? loadRelayDevices : loadDevices, 400);
      if ($('view-groups') && $('view-groups').classList.contains('active')) {
        setTimeout(loadGroups, 500);
      }
    } catch (err) { toast(err.message || 'فشل إرسال الأمر', 'error'); }
  });

  // معالج الأوامر التفاعلية (إرسال رسالة منبثقة للموظف / تعطيل برنامج بدء تشغيل محدد)
  document.addEventListener('click', async (e) => {
    const pb = e.target.closest('[data-dev-prompt-cmd]');
    if (!pb) return;
    const kind = pb.dataset.devPromptCmd;
    const devId = pb.dataset.id;
    const name = pb.dataset.deviceName || 'الجهاز';
    const isRelay = pb.dataset.transport === 'relay';
    const menu = pb.closest('details.power-menu');
    if (menu) menu.open = false;

    let fullCmd = '';
    let doneMsg = '';
    if (kind === 'msg') {
      const txt = prompt('📢 اكتب رسالة التنبيه الفورية التي ستظهر أمام الموظف على شاشة "' + name + '":', 'تنبيه من قسم IT: يرجى حفظ العمل المفتوح.');
      if (!txt || !txt.trim()) return;
      fullCmd = 'msg:' + txt.trim();
      doneMsg = '📢 تم إرسال الرسالة المنبثقة إلى شاشة "' + name + '"';
    } else if (kind === 'remove_startup') {
      const appName = prompt('✂️ اكتب اسم برنامج بدء التشغيل المراد تعطيله وحذفه من "' + name + '"\n(اضغط أولاً على «🚀 كشف برامج بدء التشغيل» لمعرفة الأسماء المكتشفة على الجهاز):');
      if (!appName || !appName.trim()) return;
      fullCmd = 'remove_startup:' + appName.trim();
      doneMsg = '✂️ تم إرسال أمر تعطيل برنامج بدء التشغيل «' + appName.trim() + '»';
    } else {
      return;
    }

    try {
      const r = isRelay
        ? await api.sendRelayCommand(devId, fullCmd, currentAdminUser, currentAdminRole)
        : await api.sendDeviceCommand(devId, fullCmd, currentAdminUser, currentAdminRole);
      if (r && r.success === false) {
        toast(r.error || 'فشل إرسال الأمر', 'error');
        return;
      }
      toast(doneMsg);
      setTimeout(isRelay ? loadRelayDevices : loadDevices, 1200);
    } catch (err) {
      toast(err.message || 'فشل إرسال الأمر', 'error');
    }
  });

  if ($('optimizeAllLanBtn')) {
    $('optimizeAllLanBtn').addEventListener('click', async () => {
      if (!confirm('تنظيف وتسريع جميع الأجهزة المتصلة على الشبكة المحلية (مسح Temp وPrefetch وكاش DNS)؟')) return;
      const r = await api.sendDeviceCommand('*', 'optimize_pc', currentAdminUser, currentAdminRole);
      if (r && r.success === false) toast(r.error || 'فشل إرسال الأمر', 'error');
      else toast('🧹 تم إرسال أمر التنظيف والتسريع لكل الأجهزة المتصلة');
    });
  }
  if ($('broadcastAllLanBtn')) {
    $('broadcastAllLanBtn').addEventListener('click', async () => {
      const txt = prompt('📢 اكتب رسالة التنبيه الإدارية الجماعية التي ستظهر على شاشات جميع الأجهزة المتصلة:', 'تنبيه من إدارة تكنولوجيا المعلومات (IT): يرجى حفظ الفواتير والعمل المفتوح.');
      if (!txt || !txt.trim()) return;
      const r = await api.sendDeviceCommand('*', 'msg:' + txt.trim(), currentAdminUser, currentAdminRole);
      if (r && r.success === false) toast(r.error || 'فشل إرسال الرسالة', 'error');
      else toast('📢 تم إرسال الرسالة الإدارية الجماعية لجميع الأجهزة');
    });
  }
  if ($('relayOptimizeAllBtn')) {
    $('relayOptimizeAllBtn').addEventListener('click', async () => {
      if (!confirm('تنظيف وتسريع جميع أجهزة الفروع المربوطة بالـ Relay (مسح Temp وPrefetch وكاش DNS)؟')) return;
      const r = await api.sendRelayCommand('*', 'optimize_pc', currentAdminUser, currentAdminRole);
      if (r && r.success === false) toast(r.error || 'فشل إرسال الأمر', 'error');
      else { toast('🧹 تم إرسال أمر التنظيف والتسريع لكل أجهزة الفروع'); setTimeout(loadRelayDevices, 1200); }
    });
  }
  if ($('relayBroadcastAllBtn')) {
    $('relayBroadcastAllBtn').addEventListener('click', async () => {
      const txt = prompt('📢 اكتب رسالة التنبيه الإدارية الجماعية التي ستظهر على شاشات جميع أجهزة الفروع (Relay):', 'تنبيه من إدارة تكنولوجيا المعلومات (IT): يرجى حفظ الفواتير والعمل المفتوح.');
      if (!txt || !txt.trim()) return;
      const r = await api.sendRelayCommand('*', 'msg:' + txt.trim(), currentAdminUser, currentAdminRole);
      if (r && r.success === false) toast(r.error || 'فشل إرسال الرسالة', 'error');
      else { toast('📢 تم إرسال الرسالة الإدارية الجماعية لكل أجهزة الفروع'); setTimeout(loadRelayDevices, 1200); }
    });
  }

  /* ---------- بطاقة المواصفات الكاملة للجهاز (Hardware Inventory) + مراقب ثبات الإنترنت + تصدير Excel ---------- */
  let currentInvDeviceId = '';
  let currentInvTransport = 'relay';

  function findCachedDevice(devId, transportHint) {
    const relayHit = (lastRelayDevicesSnapshot || []).find((d) => d && d.device_id === devId);
    const lanHit = (lastLanDevicesSnapshot || []).find((d) => d && d.device_id === devId);
    if (transportHint === 'lan' && lanHit) return { dev: lanHit, transport: 'lan' };
    if (transportHint === 'relay' && relayHit) return { dev: relayHit, transport: 'relay' };
    if (relayHit) return { dev: relayHit, transport: 'relay' };
    if (lanHit) return { dev: lanHit, transport: 'lan' };
    return null;
  }

  function invCardItem(icon, label, value, mono) {
    return '<div style="padding:10px 12px;border-radius:10px;background:var(--surface-2, rgba(15,23,42,0.05));border:1px solid var(--border);display:flex;flex-direction:column;gap:4px;">' +
      '<span style="font-size:11.5px;color:var(--muted);font-weight:700;">' + icon + ' ' + esc(label) + '</span>' +
      '<strong class="' + (mono ? 'mono' : '') + '" dir="' + (mono ? 'ltr' : 'auto') + '" style="font-size:13px;word-break:break-word;text-align:' + (mono ? 'left' : 'right') + ';">' + esc(value || '—') + '</strong>' +
      '</div>';
  }

  function renderHardwareInventoryModal(devId, transportHint) {
    const found = findCachedDevice(devId, transportHint);
    if (!found || !found.dev) {
      toast('تعذر العثور على بيانات الجهاز', 'error');
      return;
    }
    const d = found.dev;
    currentInvDeviceId = d.device_id;
    currentInvTransport = found.transport;
    const name = d.label || d.hostname || d.device_id;
    const inv = (d.hw_inventory && typeof d.hw_inventory === 'object') ? d.hw_inventory : {};
    const gObj = (groupsCache || []).find((g) => g.id === d.group_id);
    const groupName = gObj ? gObj.name : 'افتراضي';

    if ($('hwInvTitle')) {
      $('hwInvTitle').textContent = '📋 بطاقة مواصفات الجهاز وثبات الإنترنت — ' + name;
    }
    if ($('hwInvUpdatedBadge')) {
      $('hwInvUpdatedBadge').textContent = inv.collected_at
        ? ('آخر تحديث للمواصفات: ' + ago(inv.collected_at))
        : (d.online ? 'متصل الآن' : 'غير متصل');
      $('hwInvUpdatedBadge').className = 'badge ' + (inv.cpu_model ? 'green' : 'amber');
    }

    const netDrops = Number(d.net_drops_today || 0);
    const netDownSecs = Number(d.net_downtime_secs_today || 0);
    const netFirstSeen = Number(d.net_first_seen_at || 0);
    const elapsedDaySecs = netFirstSeen > 0 ? Math.max(300, Math.round((Date.now() - netFirstSeen) / 1000)) : 3600;
    const stabPct = netDrops === 0
      ? 100
      : Math.max(10, Math.min(99, Math.round(((elapsedDaySecs - Math.min(elapsedDaySecs * 0.9, netDownSecs)) / elapsedDaySecs) * 100)));
    const downMins = netDownSecs > 0 ? Math.max(1, Math.round(netDownSecs / 60)) : 0;
    const netSummary = netDrops === 0
      ? '🟢 إنترنت مستقر (' + stabPct + '%) — 0 انقطاع اليوم'
      : ('🟠 انقطع ' + netDrops + ' مرات اليوم (إجمالي التوقف: ' + downMins + ' دقيقة · الاستقرار ' + stabPct + '%)');

    const diskStr = d.disk_total_gb > 0
      ? ('متاح ' + d.disk_free_gb + ' GB من ' + d.disk_total_gb + ' GB' + (inv.storage_summary ? (' — ' + inv.storage_summary) : ''))
      : (inv.storage_summary || 'اضغط تحديث لسحب تفاصيل الهارد');
    const ramStr = d.ram_total_gb > 0
      ? ((inv.ram_details || (d.ram_total_gb + ' GB')) + ' (المستهلك حالياً: ' + (d.ram_used_pct || 0) + '%)')
      : (inv.ram_details || '—');

    if ($('hwInvBody')) {
      $('hwInvBody').innerHTML = [
        invCardItem('🏢', 'اسم الفرع / الموظف (المجموعة)', name + ' (' + groupName + ')', false),
        invCardItem('💻', 'اسم الكمبيوتر ومستخدم الويندوز', (d.hostname || '—') + (inv.windows_user ? (' · ' + inv.windows_user) : ''), true),
        invCardItem('⚙️', 'المعالج (CPU)', inv.cpu_model ? (inv.cpu_model + (inv.cpu_cores ? (' (' + inv.cpu_cores + ' أنوية)') : '')) : 'لم يُسحب بعد — اضغط زر السحب بالأسفل', true),
        invCardItem('🧩', 'اللوحة الأم (Motherboard) والسيريال', (inv.motherboard || '—') + (inv.bios_serial ? (' · S/N: ' + inv.bios_serial) : ''), true),
        invCardItem('🧠', 'الذاكرة العشوائية (RAM)', ramStr, true),
        invCardItem('💾', 'وحدات التخزين (SSD / HDD & C:)', diskStr, true),
        invCardItem('🪟', 'نسخة الويندوز وتاريخ التثبيت', (inv.os_caption || d.os || 'Windows') + (inv.os_build ? (' · Build ' + inv.os_build) : '') + (inv.os_install_date ? (' · ثُبّت: ' + inv.os_install_date) : ''), true),
        invCardItem('🌐', 'الشبكة (Public IP / LAN IP / MAC)', 'Public: ' + (d.ip || '—') + (inv.local_ip ? (' | LAN: ' + inv.local_ip) : '') + (inv.mac_address ? (' | MAC: ' + inv.mac_address) : ''), true),
        invCardItem('📡', 'ثبات خط الإنترنت والراوتر اليوم', netSummary + (d.net_ip_changes_today ? (' · تغير الـ IP اليوم ' + d.net_ip_changes_today + ' مرة') : ''), false),
        invCardItem('🛠', 'رقم RustDesk وإصدار الكلاينت', 'RustDesk: ' + (d.rustdesk_id || '—') + ' · Client v' + (d.app_version || '—') + (d.uptime_hours ? (' · يعمل منذ ' + d.uptime_hours + ' ساعة') : ''), true),
      ].join('');
    }
    if ($('hwInventoryModal')) $('hwInventoryModal').classList.add('show');

    // إذا كان الجهاز متصلاً ولم تُسحب مواصفاته بعد، نرسل طلب السحب تلقائياً
    if (!inv.cpu_model && d.online) {
      const fn = currentInvTransport === 'relay' ? api.sendRelayCommand : api.sendDeviceCommand;
      fn(currentInvDeviceId, 'collect_inventory', currentAdminUser, currentAdminRole).catch(() => { });
    }
  }

  async function exportAllDevicesInventoryCsv() {
    await ensureGroupsCache();
    let lan = lastLanDevicesSnapshot || [];
    let relay = lastRelayDevicesSnapshot || [];
    try {
      if (api.getDevices && !lan.length) lan = (await api.getDevices()) || [];
    } catch (_) { }
    try {
      if (api.getRelayDevices && !relay.length) {
        const r = await api.getRelayDevices();
        relay = Array.isArray(r) ? r : ((r && r.devices) || []);
      }
    } catch (_) { }

    const mergedMap = new Map();
    lan.forEach((d) => { if (d && d.device_id) mergedMap.set(d.device_id, Object.assign({}, d, { _src: 'LAN' })); });
    relay.forEach((d) => {
      if (!d || !d.device_id) return;
      const prev = mergedMap.get(d.device_id);
      if (prev) {
        mergedMap.set(d.device_id, Object.assign({}, prev, d, {
          hw_inventory: (d.hw_inventory && d.hw_inventory.cpu_model) ? d.hw_inventory : prev.hw_inventory,
          _src: 'LAN + Relay',
        }));
      } else {
        mergedMap.set(d.device_id, Object.assign({}, d, { _src: 'Relay' }));
      }
    });

    const list = Array.from(mergedMap.values());
    if (!list.length) {
      toast('لا توجد أجهزة لتصدير جردها حالياً', 'error');
      return;
    }

    const headers = [
      'الفرع / اسم الجهاز',
      'المجموعة',
      'Computer Hostname',
      'مستخدم الويندوز',
      'الحالة الآن',
      'نوع الربط',
      'إصدار الكلاينت',
      'رقم RustDesk',
      'المعالج (CPU)',
      'عدد الأنوية',
      'اللوحة الأم (Motherboard)',
      'سيريال الجهاز (BIOS Serial)',
      'إجمالي الـ RAM (GB)',
      'تفاصيل الـ RAM',
      'استهلاك الـ RAM (%)',
      'مساحة C الحرة (GB)',
      'إجمالي قرص C (GB)',
      'تفاصيل الهاردات (SSD / HDD)',
      'نسخة الويندوز',
      'رقم إصدار الويندوز (Build)',
      'تاريخ تثبيت الويندوز',
      'MAC Address',
      'IP الداخلي (LAN IP)',
      'IP الفرع (Public IP)',
      'حالة ثبات الإنترنت اليوم',
      'عدد انقطاعات الإنترنت اليوم',
      'إجمالي مدة الانقطاع اليوم (دقيقة)',
      'تغير الـ Public IP اليوم',
      'مدة تشغيل الويندوز (ساعة)',
      'حالة الإنترنت',
      'حالة منافذ USB',
    ].map(csvCell).join(',');

    const rows = list.map((d) => {
      const inv = (d.hw_inventory && typeof d.hw_inventory === 'object') ? d.hw_inventory : {};
      const gObj = (groupsCache || []).find((g) => g.id === d.group_id);
      const netDrops = Number(d.net_drops_today || 0);
      const netDownMins = Math.round(Number(d.net_downtime_secs_today || 0) / 60);
      const netState = netDrops === 0 ? 'مستقر (100%)' : (netDrops <= 2 ? 'متقطع طفيف' : 'غير مستقر / متقطع');
      return [
        d.label || d.hostname || d.device_id || '',
        gObj ? gObj.name : 'افتراضي',
        d.hostname || '',
        inv.windows_user || '',
        d.online ? 'متصل' : 'غير متصل',
        d._src || '',
        d.app_version || '',
        d.rustdesk_id || '',
        inv.cpu_model || '',
        inv.cpu_cores || '',
        inv.motherboard || '',
        inv.bios_serial || '',
        d.ram_total_gb || inv.ram_total_gb || '',
        inv.ram_details || '',
        d.ram_used_pct ? (d.ram_used_pct + '%') : '',
        d.disk_free_gb || '',
        d.disk_total_gb || '',
        inv.storage_summary || '',
        inv.os_caption || '',
        inv.os_build || '',
        inv.os_install_date || '',
        inv.mac_address || '',
        inv.local_ip || '',
        d.ip || '',
        netState,
        netDrops,
        netDownMins,
        d.net_ip_changes_today || 0,
        d.uptime_hours || '',
        d.blocked ? 'مقفول' : 'مفتوح',
        d.usb_blocked ? 'USB مقفول' : 'USB مفتوح',
      ].map(csvCell).join(',');
    });

    const dayStr = new Date().toISOString().slice(0, 10);
    await saveDownloadText('\uFEFF' + [headers].concat(rows).join('\r\n'), 'IT-ELKHAWGA-Hardware-Inventory-' + dayStr + '.csv', 'text/csv;charset=utf-8');
  }

  document.addEventListener('click', (e) => {
    const invBtn = e.target.closest('[data-open-inventory]');
    if (!invBtn) return;
    renderHardwareInventoryModal(invBtn.dataset.openInventory, invBtn.dataset.transport || '');
  });

  if ($('hwInvCloseBtn')) {
    $('hwInvCloseBtn').addEventListener('click', () => $('hwInventoryModal').classList.remove('show'));
  }
  if ($('hwInventoryModal')) {
    $('hwInventoryModal').addEventListener('click', (e) => {
      if (e.target.id === 'hwInventoryModal') $('hwInventoryModal').classList.remove('show');
    });
  }
  if ($('hwInvRefreshNowBtn')) {
    $('hwInvRefreshNowBtn').addEventListener('click', async () => {
      if (!currentInvDeviceId) return;
      try {
        const isRelay = currentInvTransport === 'relay';
        const r = isRelay
          ? await api.sendRelayCommand(currentInvDeviceId, 'collect_inventory', currentAdminUser, currentAdminRole)
          : await api.sendDeviceCommand(currentInvDeviceId, 'collect_inventory', currentAdminUser, currentAdminRole);
        if (r && r.success === false) {
          toast(r.error || 'فشل إرسال الطلب', 'error');
          return;
        }
        toast('📋 جارٍ سحب المواصفات الكاملة من الجهاز... ستتحدث البطاقة خلال ثوانٍ');
        setTimeout(async () => {
          if (isRelay) await loadRelayDevices(); else await loadDevices();
          renderHardwareInventoryModal(currentInvDeviceId, currentInvTransport);
        }, 4500);
      } catch (err) {
        toast(err.message || 'فشل إرسال الطلب', 'error');
      }
    });
  }
  ['exportLanInventoryCsvBtn', 'exportRelayInventoryCsvBtn', 'hwInvExportAllCsvBtn'].forEach((btnId) => {
    if ($(btnId)) $(btnId).addEventListener('click', exportAllDevicesInventoryCsv);
  });

  // إغلاق قائمة الطاقة عند الضغط خارجها
  document.addEventListener('click', (e) => {
    document.querySelectorAll('details.power-menu[open]').forEach((m) => { if (!m.contains(e.target)) m.open = false; });
  });

  if ($('refreshLanBtn')) $('refreshLanBtn').addEventListener('click', loadDevices);

  $('blockAllBtn').addEventListener('click', async () => {
    const r = await api.sendDeviceCommand('*', 'block', currentAdminUser, currentAdminRole);
    if (r && r.success === false) toast(r.error || 'فشل إرسال الأمر', 'error');
    else toast('تم إرسال أمر القفل لكل الأجهزة');
  });
  $('unblockAllBtn').addEventListener('click', async () => {
    const r = await api.sendDeviceCommand('*', 'unblock', currentAdminUser, currentAdminRole);
    if (r && r.success === false) toast(r.error || 'فشل إرسال الأمر', 'error');
    else toast('تم إرسال أمر الفتح لكل الأجهزة');
  });
  if ($('updateAllLanBtn')) {
    $('updateAllLanBtn').addEventListener('click', async () => {
      if (!confirm('إرسال وتثبيت أحدث نسخة من الكلاينت عن بُعد بصمت لكل الأجهزة المتصلة على الشبكة المحلية؟')) return;
      const r = await api.sendDeviceCommand('*', 'update_client', currentAdminUser, currentAdminRole);
      if (r && r.success === false) toast(r.error || 'فشل إرسال الأمر', 'error');
      else toast('تم إرسال أمر التحديث الصامت لكل الأجهزة المتصلة');
    });
  }

  // نفس الإجراءات الجماعية لأجهزة الـ Relay (خارج الشبكة المحلية)
  [['relayBlockAllBtn', 'block', 'قفل كل أجهزة الـ Relay؟', 'تم إرسال أمر القفل لكل أجهزة الـ Relay'],
  ['relayUnblockAllBtn', 'unblock', 'فتح الإنترنت لكل أجهزة الـ Relay؟', 'تم إرسال أمر الفتح لكل أجهزة الـ Relay'],
  ['relayUpdateAllBtn', 'update_client', 'إرسال وتثبيت أحدث نسخة من الكلاينت بصمت لكل أجهزة الـ Relay؟', 'تم إرسال أمر التحديث الصامت لكل أجهزة الـ Relay']]
    .forEach(([id, cmd, ask, done]) => {
      if (!$(id)) return;
      $(id).addEventListener('click', async () => {
        if (!confirm(ask)) return;
        try {
          const r = await api.sendRelayCommand('*', cmd, currentAdminUser, currentAdminRole);
          if (r && r.success === false) toast(r.error || 'فشل إرسال الأمر', 'error');
          else { toast(done); setTimeout(loadRelayDevices, 800); }
        } catch (err) { toast(err.message || 'فشل إرسال الأمر', 'error'); }
      });
    });

  /* ---------- Relay ---------- */
  let cachedOssInfo = null;
  async function loadRustdeskOssStatus() {
    if (!api.getRustdeskOssStatus) return;
    try {
      const st = await api.getRustdeskOssStatus();
      cachedOssInfo = st;
      if ($('rdOssLanHost') && st && st.lan_host) $('rdOssLanHost').textContent = st.lan_host;
      if ($('rdOssPubKey')) $('rdOssPubKey').textContent = (st && st.public_key) || '—';
      const badge = $('rdOssStatusBadge');
      const usingOss = Boolean(st && st.active_server);
      const localBtn = $('applyLocalRdOssBtn');
      const hybridBtn = $('clearRdOssBtn');
      if (localBtn && hybridBtn) {
        if (usingOss) {
          localBtn.className = 'btn btn-success btn-sm';
          localBtn.textContent = '✓ السيرفر المحلي مفعّل (' + st.active_server + ')';
          hybridBtn.className = 'btn btn-ghost btn-sm';
          hybridBtn.textContent = '🌐 التبديل إلى الوضع الهجين (موصى به من خارج الشركة)';
        } else {
          localBtn.className = 'btn btn-ghost btn-sm';
          localBtn.textContent = '⚡ تفعيل السيرفر المحلي للشبكة الداخلية فقط';
          hybridBtn.className = 'btn btn-success btn-sm';
          hybridBtn.textContent = '✓ الوضع الهجين نشط (سحابي للخارج + LAN مباشر بالداخل)';
        }
      }
      if (badge) {
        if (st && st.running) {
          badge.className = usingOss ? 'badge gold' : 'badge green';
          badge.textContent = usingOss
            ? ('⚡ وضع السيرفر المحلي فقط (' + st.active_server + ')')
            : '✓ الوضع الهجين مفعّل (يعمل داخل وخارج الشركة)';
        } else {
          badge.className = 'badge gray';
          badge.textContent = 'الوضع الهجين السحابي نشط';
        }
      }
    } catch (_) { }
  }

  async function loadRelayConfig() {
    if (!api.getRelayConfig) return;
    try {
      const c = await api.getRelayConfig();
      $('relayUrlInput').value = c.relay_url || '';
      $('relayKeyInput').value = '';
      $('relayKeyInput').placeholder = c.has_admin_key ? 'مفتاح محفوظ (اتركه فارغاً للإبقاء عليه)' : 'مفتاح المدير للـ Relay';
      const su = $('relayStatusUrl');
      if (su) su.textContent = c.relay_url || '—';
      if ($('ipadAppUrlText') && c.relay_url) $('ipadAppUrlText').textContent = c.relay_url;
      $('rdServerInput').value = c.rustdesk_server || '';
      $('rdKeyInput').value = c.rustdesk_key || '';
      $('rdPassInput').value = '';
      $('rdPassInput').placeholder = c.has_rustdesk_password ? 'كلمة سر محفوظة (اتركه فارغًا للإبقاء)' : 'اتركه فارغًا لتعطيل';
      $('relayKeySaved').style.display = c.has_admin_key ? 'inline-flex' : 'none';
      if (c.relay_version && c.relay_version !== '3') {
        toast('نسخة الـ Relay قديمة (' + c.relay_version + ') — أعِد تشغيل أحدث relay/server.js', 'error');
      }
    } catch (e) { /* ignore */ }
    await loadRustdeskOssStatus();
  }

  if ($('applyLocalRdOssBtn')) {
    $('applyLocalRdOssBtn').addEventListener('click', async () => {
      if (!cachedOssInfo || !cachedOssInfo.public_key) await loadRustdeskOssStatus();
      const host = (cachedOssInfo && cachedOssInfo.lan_host) || ($('rdOssLanHost') && $('rdOssLanHost').textContent) || '';
      const pub = (cachedOssInfo && cachedOssInfo.public_key) || '';
      if (!host || !pub) {
        toast('لم يتم العثور على مفتاح خادم RustDesk OSS المحلي', 'error');
        return;
      }
      if (!confirm('تفعيل خادم RustDesk OSS المحلي (' + host + ') لجميع الأجهزة؟\n\nملاحظة: للأجهزة داخل الشركة أو المتصلة عبر Tailscale يعمل بسرعة فائقة فوراً. للمهندسين خارج الشركة بدون VPN يلزم فتح المنافذ 21115–21119 على الراوتر.')) return;
      $('rdServerInput').value = host;
      $('rdKeyInput').value = pub;
      const url = $('relayUrlInput').value.trim();
      const c = await api.getConfig();
      let pw = '';
      if (c.has_password) {
        pw = prompt('كلمة سر الحماية لتأكيد حفظ إعدادات السيرفر') || '';
        if (!pw) return;
      }
      const r = await api.setRelayConfig(url, null, pw || null, host, pub, null);
      if (r && r.success) {
        toast('⚡ تم تفعيل خادم RustDesk OSS المحلي ومزامنته مع كل الأجهزة');
        await loadRelayConfig();
      } else {
        toast((r && r.error) || 'فشل الحفظ', 'error');
      }
    });
  }

  if ($('clearRdOssBtn')) {
    $('clearRdOssBtn').addEventListener('click', async () => {
      $('rdServerInput').value = '';
      $('rdKeyInput').value = '';
      const url = $('relayUrlInput').value.trim();
      const c = await api.getConfig();
      let pw = '';
      if (c.has_password) {
        pw = prompt('كلمة سر الحماية لتأكيد تفعيل الوضع الهجين') || '';
        if (!pw) return;
      }
      const r = await api.setRelayConfig(url, null, pw || null, '', '', null);
      if (r && r.success) {
        toast('🌐 تم تفعيل الوضع الهجين (اتصال LAN مباشر بالداخل + سحابي للمهندسين بالخارج)');
        await loadRelayConfig();
      } else {
        toast((r && r.error) || 'فشل الحفظ', 'error');
      }
    });
  }

  $('saveRelayBtn').addEventListener('click', async () => {
    const url = $('relayUrlInput').value.trim();
    const key = $('relayKeyInput').value.trim();
    if (!url) { toast('اكتب عنوان الـ Relay', 'error'); return; }
    const c = await api.getConfig();
    let pw = '';
    if (c.has_password) {
      pw = prompt('كلمة سر المدير لتأكيد تغيير إعدادات الـ Relay') || '';
      if (!pw) return;
    }
    const rdServer = $('rdServerInput').value.trim();
    const rdKey = $('rdKeyInput').value.trim();
    const rdPass = $('rdPassInput').value.trim();
    const r = await api.setRelayConfig(url, key || null, pw || null, rdServer, rdKey, rdPass || null);
    if (r.success) { toast('تم حفظ إعدادات الـ Relay ومزامنتها'); await loadRelayConfig(); await loadRelayDevices(); }
    else toast(r.error || 'فشل الحفظ', 'error');
  });

  $('genPairBtn').addEventListener('click', async () => {
    const label = $('pairLabelInput').value.trim();
    try {
      const r = await api.createPairingToken(label || null);
      if (r && r.success === false) { toast(r.error || 'فشل إنشاء الرمز', 'error'); return; }
      $('pairToken').textContent = r.token || '';
      $('pairResultWrap').style.display = 'block';
      toast('تم إنشاء رمز الربط');
    } catch (e) { toast(e.message || 'فشل إنشاء الرمز', 'error'); }
  });

  let relayTableHover = false;
  const isCoarseTouch = Boolean(window.matchMedia && window.matchMedia('(hover: none), (pointer: coarse)').matches);
  document.addEventListener('mouseover', (e) => {
    if (isCoarseTouch) return;
    if (e.target.closest && e.target.closest('#view-relay .devices-card-container')) relayTableHover = true;
  });
  document.addEventListener('mouseout', (e) => {
    if (isCoarseTouch) return;
    if (e.target.closest && e.target.closest('#view-relay .devices-card-container')) relayTableHover = false;
  });

  let relayDevicesBusy = false;
  let lastRelayDevicesSnapshot = [];
  let lastRelayRenderKey = '';
  async function loadRelayDevices() {
    if (!api.getRelayDevices || relayDevicesBusy) return;
    const ae = document.activeElement;
    if (ae && ae.tagName === 'SELECT' && ae.closest('#view-relay')) return;
    if (document.querySelector('#view-relay details.power-menu[open]')) return;
    if (relayTableHover) return;
    relayDevicesBusy = true;
    try {
      if (!groupsCache.length) {
        try { const gr = await api.getRelayGroups(); groupsCache = (gr && gr.groups) || []; } catch (e) { }
      }
      let devices = [];
      try {
        const r = await api.getRelayDevices();
        devices = Array.isArray(r) ? r : ((r && r.devices) || []);
      } catch (e) { devices = []; }
      lastRelayDevicesSnapshot = devices;
      $('relayDevicesEmpty').style.display = devices.length ? 'none' : 'block';
      const rc = $('navRelayCount');
      if (rc) rc.textContent = devices.length;
      const rs = $('kpiRelay');
      if (rs) rs.textContent = devices.filter(function (x) { return x.online; }).length;
      const bodyEl = $('relayDevicesBody');
      const nextKey = buildDevicesRenderKey(devices, 'relay');
      if (nextKey !== lastRelayRenderKey || bodyEl.querySelectorAll('.device-card').length !== devices.length) {
        lastRelayRenderKey = nextKey;
        bodyEl.innerHTML = devices.map((d) => deviceRow(d, 'relay')).join('');
        applyDeviceFilter('relayDevicesBody');
      } else {
        refreshDeviceTimePills('relayDevicesBody', devices);
      }
    } finally {
      relayDevicesBusy = false;
    }
  }

  document.addEventListener('change', async (e) => {
    const sel = e.target.closest('[data-dev-group]');
    if (!sel) return;
    try {
      const r = await api.assignDeviceGroup(sel.dataset.devGroup, sel.value || null);
      if (r && r.success) {
        toast('تم تعيين المجموعة');
        loadGroups();
        if (sel.dataset.transport === 'lan') loadDevices(); else loadRelayDevices();
      } else toast((r && r.error) || 'فشل التعيين', 'error');
    } catch (err) { toast(err.message || 'فشل التعيين', 'error'); }
  });

  document.addEventListener('click', async (e) => {
    const b = e.target.closest('[data-relay-cmd]');
    if (!b) return;
    const r = await api.sendRelayCommand(b.dataset.id, b.dataset.relayCmd, currentAdminUser, currentAdminRole);
    if (r && r.success) toast('تم إرسال الأمر للـ Relay');
    else toast((r && r.error) || 'فشل إرسال الأمر', 'error');
  });

  const SEV_COLOR = { low: '#64748b', medium: '#a16207', high: '#b91c1c', critical: '#7f1d1d' };
  const SEV_BG = { low: 'rgba(100,116,139,.12)', medium: 'rgba(199,154,43,.14)', high: 'rgba(220,38,38,.12)', critical: 'rgba(127,29,29,.18)' };
  const TYPE_LABEL = { tamper: 'تلاعب', exfil: 'سرقة بيانات / رفع ملفات', usb: 'USB', auth_fail: 'فشل مصادقة', bypass: 'تجاوز' };
  const alertShotCache = {};
  const alertCamCache = {};

  function parseAlertMeta(raw) {
    if (!raw) return null;
    if (typeof raw === 'object') return raw;
    if (typeof raw === 'string' && raw.trim().startsWith('{')) {
      try { return JSON.parse(raw); } catch (e) { }
    }
    return null;
  }

  let lastLoadedAlerts = [];

  async function loadAlerts() {
    if (!api.getRelayAlerts) return;
    const type = $('alertFilter').value;
    const acked = $('alertAckFilter').value;
    let alerts = [];
    try {
      const r = await api.getRelayAlerts(type || null, acked);
      alerts = Array.isArray(r) ? r : ((r && r.alerts) || []);
      const n = (r && r.unacked) || 0;
      const badge = $('navAlertCount');
      if (badge) badge.textContent = n;
    } catch (e) { alerts = []; }
    const shotKeys = Object.keys(alertShotCache);
    if (shotKeys.length > 40) shotKeys.slice(0, shotKeys.length - 40).forEach((k) => { delete alertShotCache[k]; });
    const camKeys = Object.keys(alertCamCache);
    if (camKeys.length > 40) camKeys.slice(0, camKeys.length - 40).forEach((k) => { delete alertCamCache[k]; });
    lastLoadedAlerts = alerts;
    renderFilteredAlerts();
  }

  function renderFilteredAlerts() {
    const q = (($('alertSearchInput') && $('alertSearchInput').value) || '').trim().toLowerCase();
    const sevFilter = ($('alertSeverityFilter') && $('alertSeverityFilter').value) || '';
    const unackedTotal = lastLoadedAlerts.filter((a) => !a.acked).length;
    const exfilCount = lastLoadedAlerts.filter((a) => a.type === 'exfil').length;
    const tamperCount = lastLoadedAlerts.filter((a) => a.type === 'tamper' || a.type === 'auth_fail' || a.type === 'bypass').length;
    if ($('alertsStatUnacked')) $('alertsStatUnacked').textContent = unackedTotal + ' غير مقرّة';
    if ($('alertsStatExfil')) $('alertsStatExfil').textContent = exfilCount + ' رفع ملفات';
    if ($('alertsStatTamper')) $('alertsStatTamper').textContent = tamperCount + ' تلاعب / مصادقة';

    const alerts = lastLoadedAlerts.filter((a) => {
      if (sevFilter && (a.severity || 'medium') !== sevFilter) return false;
      if (q) {
        const m = parseAlertMeta(a.meta) || {};
        const hay = [
          a.device_name,
          a.device_id,
          a.message,
          a.type,
          m.file_name,
          m.recipient_name,
          m.recipient_phone,
          m.windows_user,
          m.page_url,
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!alerts.length) {
      $('alertsList').innerHTML = '<div class="empty">لا توجد تنبيهات مطابقة.</div>';
      return;
    }
    $('alertsList').innerHTML = alerts.map(function (a) {
      const sev = a.severity || 'medium';
      const color = SEV_COLOR[sev] || '#64748b';
      const bg = SEV_BG[sev] || 'rgba(100,116,139,.12)';
      const ackedFlag = a.acked;
      const devLabel = a.device_name || a.device_id || '';
      const meta = parseAlertMeta(a.meta);
      if (meta && meta.screenshot && a.id) {
        alertShotCache[a.id] = meta.screenshot;
      }
      if (meta && meta.camera_photo && a.id) {
        alertCamCache[a.id] = meta.camera_photo;
      }
      const cachedShot = a.id ? (alertShotCache[a.id] || '') : '';
      const cachedCam = a.id ? (alertCamCache[a.id] || '') : '';
      const hasShot = Boolean((meta && (meta.screenshot || meta.has_screenshot)) || cachedShot);
      const hasCam = Boolean((meta && (meta.camera_photo || meta.has_camera_photo)) || cachedCam);
      const camMime = (cachedCam && !String(cachedCam).startsWith('iVBOR')) ? 'image/jpeg' : 'image/png';
      const thumbsHtml = (cachedShot || cachedCam)
        ? '<div style="grid-column:1 / -1;display:flex;gap:10px;flex-wrap:wrap;margin-top:4px;">' +
        (cachedCam ? '<div style="display:flex;flex-direction:column;gap:4px;"><span style="font-size:11px;font-weight:700;color:#fca5a5;">📷 كاميرا الموظف</span><img data-alert-cam="' + esc(a.id) + '" data-device-name="' + esc(devLabel) + '" data-shot-time="' + esc(ago(a.created_at)) + '" src="data:' + camMime + ';base64,' + esc(cachedCam) + '" alt="cam" style="height:88px;width:auto;border-radius:8px;border:2px solid rgba(239,68,68,.55);cursor:pointer;object-fit:cover;"></div>' : '') +
        (cachedShot ? '<div style="display:flex;flex-direction:column;gap:4px;"><span style="font-size:11px;font-weight:700;color:#93c5fd;">📸 لقطة الشاشة</span><img data-alert-shot="' + esc(a.id) + '" data-device-name="' + esc(devLabel) + '" data-shot-time="' + esc(ago(a.created_at)) + '" src="data:' + (String(cachedShot).startsWith('iVBOR') ? 'image/png' : 'image/jpeg') + ';base64,' + esc(cachedShot) + '" alt="screen" style="height:88px;width:auto;border-radius:8px;border:1px solid rgba(148,163,184,.35);cursor:pointer;object-fit:cover;"></div>' : '') +
        '</div>'
        : '';
      const isUploadAlert = !!(meta && (meta.channel === 'whatsapp_web' || meta.channel === 'web_upload' || meta.file_name));
      let detailsHtml = '';
      if (isUploadAlert) {
        const typeStr = [meta.file_category, meta.file_ext ? ('(' + meta.file_ext.toUpperCase() + ')') : ''].filter(Boolean).join(' ') || '—';
        const recipName = meta.recipient_name || meta.page_url || 'انظر لقطة الشاشة';
        const recipPhone = meta.recipient_phone || 'غير ظاهر (مسجل باسم جهة اتصال)';
        detailsHtml = '<div style="margin-top:8px;padding:8px 12px;border-radius:10px;background:rgba(15,23,42,0.06);border:1px solid rgba(148,163,184,0.22);display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:6px 12px;font-size:12px;">' +
          '<div>📄 <b>اسم الملف:</b> <span class="mono">' + esc(meta.file_name || '—') + '</span></div>' +
          '<div>🏷 <b>النوع:</b> ' + esc(typeStr) + '</div>' +
          '<div>📦 <b>الحجم:</b> <span class="mono">' + esc(meta.file_size || '—') + '</span></div>' +
          '<div>👤 <b>المرسل إليه / الوجهة:</b> <span style="font-weight:700;">' + esc(recipName) + '</span></div>' +
          '<div>📞 <b>رقم المرسل له:</b> <span class="mono" dir="ltr" style="font-weight:700;color:' + (meta.recipient_phone ? '#2563eb' : '#94a3b8') + ';">' + esc(recipPhone) + '</span></div>' +
          (meta.page_url ? ('<div>🌐 <b>الموقع/النافذة:</b> <span class="mono">' + esc(meta.page_url) + '</span></div>') : '') +
          '<div>💻 <b>مستخدم الجهاز:</b> <span class="mono">' + esc(meta.windows_user || '—') + '</span></div>' +
          (meta.file_path ? ('<div style="grid-column:1 / -1;word-break:break-all;">📂 <b>المسار:</b> <span class="mono">' + esc(meta.file_path) + '</span></div>') : '') +
          thumbsHtml +
          '</div>';
      } else if (meta && (hasShot || hasCam || meta.windows_user || meta.page_url)) {
        detailsHtml = '<div style="margin-top:8px;padding:8px 12px;border-radius:10px;background:rgba(15,23,42,0.06);border:1px solid rgba(148,163,184,0.22);display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:6px 12px;font-size:12px;">' +
          (meta.windows_user ? ('<div>💻 <b>مستخدم الجهاز:</b> <span class="mono">' + esc(meta.windows_user) + '</span></div>') : '') +
          (meta.page_url ? ('<div>🌐 <b>النافذة/الموقع:</b> <span class="mono">' + esc(meta.page_url) + '</span></div>') : '') +
          thumbsHtml +
          '</div>';
      }
      const dlHref = (meta && meta.uploaded_file_id)
        ? (serverHttpBase + '/api/uploads/' + encodeURIComponent(meta.uploaded_file_id) + (authToken ? ('?token=' + encodeURIComponent(authToken)) : ''))
        : '';
      const hideDlpForNonSuper = Boolean($('dlpSuperOnlyToggle') && $('dlpSuperOnlyToggle').checked && !hasSuperAdminAccess());
      const dlBtn = (meta && meta.uploaded_file_id && !hideDlpForNonSuper)
        ? '<a class="btn btn-success btn-sm" data-download-upload="' + esc(meta.uploaded_file_id) + '" data-file-name="' + esc((meta && meta.file_name) || 'file') + '" href="' + esc(dlHref) + '" target="_blank" rel="noreferrer" download="' + esc((meta && meta.file_name) || 'file') + '" style="text-decoration:none;">⬇ تحميل النسخة طبق الأصل</a>'
        : '';
      const camBtn = hasCam
        ? '<button class="btn btn-danger btn-sm" data-alert-cam="' + esc(a.id) + '" data-device-name="' + esc(devLabel) + '" data-shot-time="' + esc(ago(a.created_at)) + '">📷 صورة الكاميرا</button>'
        : '';
      const shotBtn = hasShot
        ? '<button class="btn btn-primary btn-sm" data-alert-shot="' + esc(a.id) + '" data-device-name="' + esc(devLabel) + '" data-shot-time="' + esc(ago(a.created_at)) + '">' + (isUploadAlert ? '📸 لقطة الرفع' : '📸 لقطة الشاشة') + '</button>'
        : '';
      const liveBtn = a.device_id
        ? '<button class="btn btn-ghost btn-sm" data-screen-device="' + esc(a.device_id) + '" data-device-name="' + esc(devLabel) + '">🖥 الشاشة الحية</button>'
        : '';
      const ackBtn = ackedFlag ? '' : '<button class="btn btn-ghost btn-sm" data-ack-alert="' + esc(a.id) + '">إقرار</button>';
      return '<div class="card" style="margin-bottom:12px;border-inline-start:4px solid ' + color + ';background:' + bg + ';">' +
        '<div style="display:flex;justify-content:space-between;align-items:start;gap:12px;flex-wrap:wrap;">' +
        '<div style="flex:1 1 320px;min-width:0;">' +
        '<div style="font-weight:800;font-size:14px;color:' + color + ';">' + esc(TYPE_LABEL[a.type] || a.type) + ' · ' + esc(sev.toUpperCase()) + '</div>' +
        '<div style="font-size:12.5px;color:var(--text);margin-top:4px;">' + esc(a.message) + '</div>' +
        detailsHtml +
        '<div class="mono" style="font-size:11px;color:#94a3b8;margin-top:6px;">' + esc(devLabel) + ' · ' + ago(a.created_at) + (ackedFlag ? ' · مُقرَّة' : '') + '</div>' +
        '</div>' +
        '<div style="display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end;">' + dlBtn + camBtn + shotBtn + liveBtn + ackBtn + '</div>' +
        '</div>' +
        '</div>';
    }).join('');
  }

  document.addEventListener('click', async (e) => {
    const cam = e.target.closest('[data-alert-cam]');
    if (cam) {
      const aid = cam.dataset.alertCam;
      stopScreenTimer();
      currentScreenDevice = null;
      currentScreenTransport = null;
      currentScreenRdId = '';
      currentScreenRdPass = '';
      $('screenTitle').textContent = 'صورة كاميرا الموظف وقت التنبيه — ' + (cam.dataset.deviceName || '');
      updateLiveToggleUi();
      let b64 = alertCamCache[aid] || '';
      if (!b64 && api.getAlertMedia) {
        $('screenImg').style.display = 'none';
        $('screenEmpty').textContent = '⏳ جارٍ تحميل صورة الكاميرا من السيرفر...';
        $('screenEmpty').style.display = 'block';
        $('screenStatus').textContent = 'جارٍ التحميل...';
        $('screenModal').classList.add('show');
        try {
          const media = await api.getAlertMedia(aid);
          if (media && media.screenshot) alertShotCache[aid] = media.screenshot;
          if (media && media.camera_photo) alertCamCache[aid] = media.camera_photo;
          b64 = alertCamCache[aid] || '';
        } catch (_) { }
      }
      if (!b64) {
        $('screenModal').classList.remove('show');
        toast('لا توجد صورة كاميرا محفوظة لهذا التنبيه', 'error');
        return;
      }
      const mime = String(b64).startsWith('iVBOR') ? 'image/png' : 'image/jpeg';
      $('screenImg').src = 'data:' + mime + ';base64,' + b64;
      $('screenImg').dataset.hasFrame = '1';
      $('screenImg').style.display = 'block';
      $('screenEmpty').style.display = 'none';
      $('screenStatus').textContent = cam.dataset.shotTime ? ('وقت الالتقاط: ' + cam.dataset.shotTime) : 'صورة الكاميرا وقت التنبيه';
      $('screenModal').classList.add('show');
      return;
    }
    const shot = e.target.closest('[data-alert-shot]');
    if (shot) {
      const aid = shot.dataset.alertShot;
      stopScreenTimer();
      currentScreenDevice = null;
      currentScreenTransport = null;
      currentScreenRdId = '';
      currentScreenRdPass = '';
      $('screenTitle').textContent = 'لقطة الشاشة وقت التنبيه — ' + (shot.dataset.deviceName || '');
      updateLiveToggleUi();
      let b64 = alertShotCache[aid] || '';
      if (!b64 && api.getAlertMedia) {
        $('screenImg').style.display = 'none';
        $('screenEmpty').textContent = '⏳ جارٍ تحميل لقطة الشاشة من السيرفر...';
        $('screenEmpty').style.display = 'block';
        $('screenStatus').textContent = 'جارٍ التحميل...';
        $('screenModal').classList.add('show');
        try {
          const media = await api.getAlertMedia(aid);
          if (media && media.screenshot) alertShotCache[aid] = media.screenshot;
          if (media && media.camera_photo) alertCamCache[aid] = media.camera_photo;
          b64 = alertShotCache[aid] || '';
        } catch (_) { }
      }
      if (!b64) {
        $('screenModal').classList.remove('show');
        toast('لا توجد لقطة محفوظة لهذا التنبيه', 'error');
        return;
      }
      const mime = String(b64).startsWith('iVBOR') ? 'image/png' : 'image/jpeg';
      $('screenImg').src = 'data:' + mime + ';base64,' + b64;
      $('screenImg').dataset.hasFrame = '1';
      $('screenImg').style.display = 'block';
      $('screenEmpty').style.display = 'none';
      $('screenStatus').textContent = shot.dataset.shotTime ? ('وقت الالتقاط: ' + shot.dataset.shotTime) : 'لقطة محفوظة مع التنبيه';
      $('screenModal').classList.add('show');
      return;
    }
    const b = e.target.closest('[data-ack-alert]');
    if (!b) return;
    try {
      await api.ackAlert(b.dataset.ackAlert);
      toast('تم إقرار التنبيه');
      loadAlerts();
      loadAudit();
    } catch (err) { toast(err.message || 'فشل', 'error'); }
  });

  $('refreshAlertsBtn').addEventListener('click', loadAlerts);
  $('alertFilter').addEventListener('change', loadAlerts);
  $('alertAckFilter').addEventListener('change', loadAlerts);
  if ($('alertSeverityFilter')) $('alertSeverityFilter').addEventListener('change', renderFilteredAlerts);
  if ($('alertSearchInput')) $('alertSearchInput').addEventListener('input', renderFilteredAlerts);
  if ($('ackAllAlertsBtn')) {
    $('ackAllAlertsBtn').addEventListener('click', async () => {
      if (!api.ackAllAlerts) return;
      const curType = $('alertFilter').value || null;
      if (!confirm(curType ? 'إقرار جميع التنبيهات غير المقرّة من هذا النوع؟' : 'إقرار جميع التنبيهات غير المقرّة؟')) return;
      try {
        const r = await api.ackAllAlerts(curType);
        if (r && r.success !== false) {
          toast('✓ تم إقرار التنبيهات بنجاح');
          await loadAlerts();
          await loadAudit();
        } else toast((r && r.error) || 'فشل إقرار التنبيهات', 'error');
      } catch (e) { toast(e.message || 'فشل إقرار التنبيهات', 'error'); }
    });
  }
  if ($('exportAlertsCsvBtn')) {
    $('exportAlertsCsvBtn').addEventListener('click', async () => {
      if (!lastLoadedAlerts.length) {
        toast('لا توجد تنبيهات لتصديرها حالياً', 'error');
        return;
      }
      const header = ['التاريخ والوقت', 'الجهاز', 'النوع', 'الخطورة', 'التفاصيل', 'الملف', 'المرسل إليه', 'رقم الهاتف', 'مستخدم الويندوز', 'الحالة'].map(csvCell).join(',');
      const rows = lastLoadedAlerts.map((a) => {
        const m = parseAlertMeta(a.meta) || {};
        const dt = a.created_at ? new Date(a.created_at).toLocaleString('ar-EG') : '';
        return [
          dt,
          a.device_name || a.device_id || '',
          TYPE_LABEL[a.type] || a.type || '',
          (a.severity || '').toUpperCase(),
          a.message || '',
          m.file_name || '',
          m.recipient_name || '',
          m.recipient_phone || '',
          m.windows_user || '',
          a.acked ? 'مقرّة' : 'غير مقرّة',
        ].map(csvCell).join(',');
      });
      const d = new Date().toISOString().slice(0, 10);
      await saveDownloadText([header].concat(rows).join('\r\n'), 'IT-ELKHAWGA-Alerts-' + d + '.csv', 'text/csv;charset=utf-8');
    });
  }

  async function loadAudit() {
    if (!api.getAuditLog) return;
    let entries = [];
    try {
      const r = await api.getAuditLog();
      entries = Array.isArray(r) ? r : ((r && r.entries) || []);
    } catch (e) { entries = []; }
    if (!entries.length) { $('auditList').innerHTML = '<div class="empty">لا توجد سجلات.</div>'; return; }
    $('auditList').innerHTML = entries.map(function (e) {
      const res = e.result === 'ok' ? '<span class="badge green">OK</span>' : '<span class="badge red">' + esc(e.result || '') + '</span>';
      return '<div class="list-item">' +
        '<span><b>' + esc(e.action) + '</b>' + (e.target ? ' · ' + esc(e.target) : '') + '</span>' +
        '<span style="display:flex;gap:8px;align-items:center;">' + res +
        '<span class="mono" style="font-size:11px;color:#94a3b8;">' + esc(e.actor) + ' · ' + ago(e.created_at) + '</span></span></div>';
    }).join('');
  }
  $('refreshAuditBtn').addEventListener('click', loadAudit);

  let screenTimer = null;
  let streamRenewTimer = null;
  let currentScreenDevice = null;
  let currentScreenTransport = null;
  let currentScreenMode = 'once';
  let currentScreenRdId = '';
  let currentScreenRdPass = '';
  let liveWatchMode = false;
  let lastScreenAt = 0;
  let screenPolling = false;
  function openIpadRustdeskSheet(rdId, rdPass, deviceName) {
    const cleanId = String(rdId || '').replace(/\s+/g, '');
    if (!cleanId) {
      toast('لا يوجد RustDesk ID مسجل لهذا الجهاز بعد', 'error');
      return;
    }
    const pw = String(rdPass || '').trim() || 'KH2027kh';
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(pw).catch(() => { });
      }
    } catch (_) { }
    if ($('ipadRdTitle')) $('ipadRdTitle').textContent = '🚀 الاتصال عبر RustDesk — ' + (deviceName || cleanId);
    if ($('ipadRdIdText')) $('ipadRdIdText').textContent = cleanId;
    if ($('ipadRdPassText')) $('ipadRdPassText').textContent = pw;
    if ($('ipadRdLaunchLink')) {
      $('ipadRdLaunchLink').href = 'rustdesk://connection/new/' + encodeURIComponent(cleanId) + '?password=' + encodeURIComponent(pw);
    }
    if ($('ipadRustdeskModal')) $('ipadRustdeskModal').classList.add('show');
  }
  if ($('ipadRdCloseBtn')) {
    $('ipadRdCloseBtn').addEventListener('click', () => $('ipadRustdeskModal').classList.remove('show'));
  }
  if ($('ipadRustdeskModal')) {
    $('ipadRustdeskModal').addEventListener('click', (e) => {
      if (e.target.id === 'ipadRustdeskModal') $('ipadRustdeskModal').classList.remove('show');
    });
  }

  function updateLiveToggleUi() {
    const btn = $('screenLiveToggleBtn');
    if (btn) {
      btn.style.display = currentScreenDevice ? '' : 'none';
      if (liveWatchMode) {
        btn.textContent = '⏸ إيقاف البث المباشر';
        btn.classList.remove('btn-ghost');
        btn.classList.add('btn-danger');
      } else {
        btn.textContent = '👁 بث مباشر صامت';
        btn.classList.remove('btn-danger');
        btn.classList.add('btn-ghost');
      }
    }
    const rdAppBtn = $('screenOpenRdAppBtn');
    if (rdAppBtn) {
      rdAppBtn.style.display = (isAppleTouch && currentScreenRdId) ? '' : 'none';
    }
  }
  if ($('screenOpenRdAppBtn')) {
    $('screenOpenRdAppBtn').addEventListener('click', () => {
      if (currentScreenRdId) {
        openIpadRustdeskSheet(currentScreenRdId, currentScreenRdPass, ($('screenTitle').textContent || '').replace(/^.*?—\s*/, ''));
      }
    });
  }
  function stopScreenTimer() {
    if (screenTimer) { clearInterval(screenTimer); screenTimer = null; }
    if (streamRenewTimer) { clearInterval(streamRenewTimer); streamRenewTimer = null; }
    if (currentScreenDevice && (currentScreenMode === 'screen' || currentScreenMode === 'camera')) {
      api.requestScreenshot(currentScreenDevice, currentScreenTransport, 'stop').catch(() => { });
    }
    screenPolling = false;
    liveWatchMode = false;
    currentScreenMode = 'once';
    updateLiveToggleUi();
  }
  async function requestAndLoadScreen(deviceId, transport, mode) {
    const reqMode = mode || currentScreenMode || 'once';
    try { await api.requestScreenshot(deviceId, transport, reqMode); } catch (e) { }
    await pollScreen(deviceId, transport);
  }
  async function pollScreen(deviceId, transport) {
    if (screenPolling) return;
    screenPolling = true;
    try {
      const r = await api.getScreenshot(deviceId, transport);
      if (currentScreenDevice !== deviceId) return;
      if (r && r.error === 'no_camera' && currentScreenMode === 'camera') {
        if (streamRenewTimer) { clearInterval(streamRenewTimer); streamRenewTimer = null; }
        $('screenImg').style.display = 'none';
        $('screenEmpty').textContent = '📷 لا توجد كاميرا متصلة بجهاز هذا الموظف';
        $('screenEmpty').style.display = 'block';
        $('screenStatus').textContent = '📷 تعذر البث — لا توجد كاميرا متصلة بهذا الجهاز';
        return;
      }
      if (r && r.image) {
        if (r.at !== lastScreenAt) {
          lastScreenAt = r.at || Date.now();
          const mime = String(r.image).startsWith('iVBOR') ? 'image/png' : 'image/jpeg';
          $('screenImg').src = 'data:' + mime + ';base64,' + r.image;
        }
        $('screenImg').dataset.hasFrame = '1';
        $('screenImg').style.display = 'block';
        $('screenEmpty').style.display = 'none';
        const t = r.at ? new Date(r.at).toLocaleTimeString() : '';
        if (currentScreenMode === 'camera') {
          $('screenStatus').textContent = '📷 بث حي لكاميرا الموظف (مشاهدة فقط) — آخر إطار: ' + t;
        } else if (liveWatchMode) {
          $('screenStatus').textContent = '👁 بث حي سريع للشاشة (مشاهدة فقط بدون تحكم) — آخر إطار: ' + t;
        } else {
          $('screenStatus').textContent = 'آخر لقطة: ' + t + (r.requested ? ' (بانتظار تحديث)' : '');
        }
      } else if (liveWatchMode && $('screenImg').dataset.hasFrame === '1') {
        $('screenImg').style.display = 'block';
        $('screenEmpty').style.display = 'none';
        $('screenStatus').textContent = currentScreenMode === 'camera'
          ? '📷 بث حي لكاميرا الموظف — جارٍ استلام الإطارات...'
          : '👁 بث حي سريع للشاشة — جارٍ استلام الإطارات...';
      } else {
        $('screenImg').style.display = 'none';
        $('screenEmpty').textContent = currentScreenMode === 'camera'
          ? '📷 جارٍ تشغيل كاميرا الموظف واستلام الصورة...'
          : 'في انتظار لقطة الشاشة من الجهاز...';
        $('screenEmpty').style.display = 'block';
        $('screenStatus').textContent = r && r.requested
          ? (currentScreenMode === 'camera' ? '📷 جارٍ الاتصال بكاميرا الموظف...' : liveWatchMode ? '👁 جارٍ بدء البث المباشر السريع...' : 'بانتظار لقطة من الجهاز...')
          : 'لا توجد لقطة بعد';
      }
    } catch (e) {
      if (currentScreenDevice === deviceId) $('screenStatus').textContent = 'تعذر جلب اللقطة';
    } finally {
      screenPolling = false;
    }
  }
  function openScreen(deviceId, name, transport, mode, rdId, rdPass) {
    stopScreenTimer();
    const normMode = mode === 'camera' ? 'camera' : (mode === 'screen' || mode === true) ? 'screen' : 'once';
    currentScreenDevice = deviceId;
    currentScreenTransport = transport || null;
    currentScreenMode = normMode;
    currentScreenRdId = rdId || '';
    currentScreenRdPass = rdPass || '';
    liveWatchMode = normMode === 'screen' || normMode === 'camera';
    lastScreenAt = 0;
    updateLiveToggleUi();
    $('screenImg').dataset.hasFrame = '0';
    $('screenImg').style.display = 'none';
    $('screenEmpty').textContent = normMode === 'camera'
      ? '📷 جارٍ الاتصال بكاميرا الموظف...'
      : 'في انتظار لقطة الشاشة من الجهاز...';
    $('screenEmpty').style.display = 'block';
    $('screenTitle').textContent = normMode === 'camera'
      ? ('📷 كاميرا الموظف (مشاهدة فقط) — ' + name)
      : normMode === 'screen'
        ? ('👁 مشاهدة الشاشة بث حي (بدون تحكم) — ' + name)
        : ('شاشة ' + name);
    $('screenStatus').textContent = normMode === 'camera'
      ? '📷 جارٍ فتح البث الحي للكاميرا...'
      : normMode === 'screen'
        ? '👁 جارٍ فتح البث الحي السريع...'
        : 'جارٍ طلب لقطة شاشة...';
    $('screenModal').classList.add('show');
    requestAndLoadScreen(deviceId, currentScreenTransport, currentScreenMode);
    if (liveWatchMode) {
      streamRenewTimer = setInterval(() => {
        if (currentScreenDevice === deviceId && liveWatchMode) {
          api.requestScreenshot(deviceId, currentScreenTransport, currentScreenMode).catch(() => { });
        }
      }, 4000);
      screenTimer = setInterval(() => pollScreen(deviceId, currentScreenTransport), 250);
    } else {
      screenTimer = setInterval(() => pollScreen(deviceId, currentScreenTransport), 1000);
    }
  }
  function closeScreenModal() {
    $('screenModal').classList.remove('show');
    stopScreenTimer();
    currentScreenDevice = null;
    currentScreenTransport = null;
    currentScreenRdId = '';
    currentScreenRdPass = '';
  }
  $('screenCloseBtn').addEventListener('click', closeScreenModal);
  $('screenModal').addEventListener('click', (e) => { if (e.target.id === 'screenModal') closeScreenModal(); });
  $('screenRefreshBtn').addEventListener('click', () => { if (currentScreenDevice) requestAndLoadScreen(currentScreenDevice, currentScreenTransport, currentScreenMode); });
  if ($('screenDownloadBtn')) {
    $('screenDownloadBtn').style.display = '';
    $('screenDownloadBtn').addEventListener('click', async () => {
      const imgEl = $('screenImg');
      const src = (imgEl && imgEl.style.display !== 'none' && imgEl.src) ? imgEl.src : '';
      if (!src || !src.startsWith('data:image/')) {
        toast('لا توجد صورة معروضة حالياً للحفظ', 'error');
        return;
      }
      const isJpg = src.startsWith('data:image/jpeg');
      const ext = isJpg ? '.jpg' : '.png';
      const titleClean = ($('screenTitle').textContent || 'evidence').replace(/[<>:"/\\|?*]+/g, '_').trim();
      const fname = (titleClean || 'evidence') + ext;
      if (api.saveBase64Image) {
        try {
          const r = await api.saveBase64Image(src, fname);
          if (r && r.success) toast('✓ تم حفظ الصورة بنجاح في مجلد التنزيلات (Downloads)');
          else toast((r && r.error) || 'فشل حفظ الصورة', 'error');
        } catch (err) {
          toast(err.message || 'فشل حفظ الصورة', 'error');
        }
        return;
      }
      try {
        const b64 = src.split(';base64,')[1] || '';
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        const blob = new Blob([bytes], { type: isJpg ? 'image/jpeg' : 'image/png' });
        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = objUrl;
        a.download = fname;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(objUrl), 5000);
        toast('✓ جارٍ تنزيل الصورة');
      } catch (err) {
        toast('تعذر حفظ الصورة', 'error');
      }
    });
  }
  if ($('screenLiveToggleBtn')) {
    $('screenLiveToggleBtn').addEventListener('click', () => {
      if (!currentScreenDevice) return;
      if (liveWatchMode) {
        api.requestScreenshot(currentScreenDevice, currentScreenTransport, 'stop').catch(() => { });
        if (streamRenewTimer) { clearInterval(streamRenewTimer); streamRenewTimer = null; }
        if (screenTimer) { clearInterval(screenTimer); screenTimer = null; }
        liveWatchMode = false;
        currentScreenMode = 'once';
        updateLiveToggleUi();
      } else {
        openScreen(currentScreenDevice, $('screenTitle').textContent.replace(/^.*?—\s*/, ''), currentScreenTransport, 'screen', currentScreenRdId, currentScreenRdPass);
      }
    });
  }

  function startRelayTimer() {
    stopRelayTimer();
    relayTimer = setInterval(() => {
      if (!document.hidden) loadRelayDevices();
    }, 3000);
  }
  function stopRelayTimer() {
    if (relayTimer) { clearInterval(relayTimer); relayTimer = null; }
  }

  /* ---------- Dashboard KPI details ---------- */
  const KPI_TITLES = {
    users: 'المستخدمون (أجهزة Relay)',
    orders: 'الطلبات النشطة',
    engagement: 'معدل التفاعل',
    allowed: 'المواقع المسموحة',
    blocked: 'المواقع المقفولة',
    lan: 'أجهزة الشبكة المحلية',
    relay: 'أجهزة متصلة عبر Relay'
  };

  function describeCommandTypeAr(cmd) {
    const s = String(cmd || '').trim();
    if (s === 'update_client') return '⬆️ تحديث برنامج الكلاينت';
    if (s === 'block') return '🔒 قفل الإنترنت';
    if (s === 'unblock') return '🔓 فتح الإنترنت';
    if (s === 'usb_block') return '🚫 قفل منافذ الفلاشات USB';
    if (s === 'usb_unblock') return '🟢 فتح منافذ الفلاشات USB';
    if (s === 'usb_inherit') return '🔄 وراثة سياسة الفلاشات من المجموعة';
    if (s === 'optimize_pc') return '🧹 تنظيف وتسريع الجهاز';
    if (s === 'fix_printers') return '🖨️ إصلاح الطابعات والسبولر';
    if (s === 'scan_startup') return '🚀 فحص برامج بدء التشغيل';
    if (s === 'refresh_health') return '💓 فحص الحالة الصحية والقرص';
    if (s === 'collect_inventory') return '📋 سحب بطاقة مواصفات الجهاز (Inventory)';
    if (s === 'restart') return '🔄 إعادة تشغيل الجهاز';
    if (s === 'shutdown') return '⏻ إيقاف تشغيل الجهاز';
    if (s === 'cancel_power') return '✋ إلغاء إيقاف/إعادة التشغيل';
    if (s.startsWith('throttle:')) {
      const kb = Number(s.slice(9)) || 0;
      return kb > 0 ? ('🐢 تحديد السرعة (' + kb + ' kbps)') : '⚡ إلغاء تحديد السرعة';
    }
    if (s.startsWith('remove_startup:')) return '🗑 تعطيل برنامج بدء تشغيل (' + s.slice(15) + ')';
    if (s.startsWith('msg:')) return '📢 رسالة إدارية: ' + s.slice(4, 48);
    return s || 'أمر إداري';
  }

  async function cancelPendingOrders(targetDeviceId) {
    try {
      await api.sendRelayCommand(targetDeviceId, 'clear_pending', currentAdminUser, currentAdminRole);
      toast(targetDeviceId === '*' ? '✓ تم إلغاء جميع الأوامر المعلقة' : (targetDeviceId === 'offline' ? '✓ تم مسح الأوامر المعلقة للأجهزة المغلقة' : '✓ تم إلغاء الأمر المعلق للجهاز'));
      await loadKpis();
      await openKpi('orders');
    } catch (e) {
      toast('تعذر إلغاء الأمر: ' + (e.message || e), 'error');
    }
  }

  async function openKpi(key) {
    $('kpiModalTitle').textContent = KPI_TITLES[key] || 'التفاصيل';
    const body = $('kpiModalBody');
    body.innerHTML = '<div class="empty">جارٍ التحميل...</div>';
    $('kpiModal').classList.add('show');

    let html = '';
    try {
      if (key === 'users' || key === 'relay' || key === 'engagement') {
        const r = await api.getRelayDevices();
        const list = Array.isArray(r) ? r : ((r && r.devices) || []);
        const online = list.filter((d) => d.online);
        if (key === 'engagement') {
          const pct = list.length ? Math.round((online.length / list.length) * 100) : 0;
          html = '<div class="list-item"><span>المتصلون الآن</span><b>' + online.length + '</b></div>' +
            '<div class="list-item"><span>إجمالي الأجهزة</span><b>' + list.length + '</b></div>' +
            '<div class="list-item"><span>النسبة</span><b>' + pct + '%</b></div>';
        } else if (!list.length) {
          html = '<div class="empty">لا توجد أجهزة مربوطة</div>';
        } else {
          html = list.map((d) =>
            '<div class="list-item"><span>' + esc(d.label || d.hostname || d.device_id) + '</span>' +
            '<span class="badge ' + (d.online ? 'green' : 'gray') + '">' + (d.online ? 'متصل' : 'غير متصل') + '</span></div>'
          ).join('');
        }
      } else if (key === 'orders') {
        const r = await api.getDashboardStats();
        const statsObj = (r && (r.stats || r.kpis || r)) || {};
        let items = (statsObj.orders && Array.isArray(statsObj.orders.items) && statsObj.orders.items) ||
          (Array.isArray(statsObj.pending_items) && statsObj.pending_items) ||
          [];
        if (!items.length) {
          // Fallback: check devices with pending_command from getRelayDevices
          try {
            const devRes = await api.getRelayDevices();
            const devList = Array.isArray(devRes) ? devRes : ((devRes && devRes.devices) || []);
            items = devList
              .filter((d) => d.pending_command)
              .map((d) => ({
                id: 'cmd_' + d.device_id,
                device_id: d.device_id,
                device_name: d.label || d.hostname || d.device_id,
                type: d.pending_command,
                created_at: d.last_seen || Date.now(),
                online: Boolean(d.online),
              }));
          } catch (_) { }
        }
        const n = items.length || (statsObj.orders ? Number(statsObj.orders.value || 0) : 0);
        const offlinePendingCount = items.filter((it) => !it.online).length;

        html =
          '<div class="list-item" style="background:rgba(59,130,246,0.08);border:1px solid rgba(59,130,246,0.22);margin-bottom:10px;">' +
          '<span>إجمالي الطلبات والأوامر النشطة في الطابور</span>' +
          '<b style="font-size:15px;color:#60a5fa;">' + n + '</b>' +
          '</div>';

        if (items.length > 0) {
          html +=
            '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">' +
            (offlinePendingCount > 0
              ? '<button type="button" class="btn btn-ghost btn-sm" data-cancel-pending="offline" style="font-size:11.5px;color:#fbbf24;border-color:rgba(245,158,11,0.35);">🧹 مسح أوامر الأجهزة المغلقة (' + offlinePendingCount + ')</button>'
              : '') +
            '<button type="button" class="btn btn-danger btn-sm" data-cancel-pending="*" style="font-size:11.5px;">🗑 إلغاء جميع الأوامر المعلقة (' + items.length + ')</button>' +
            '</div>' +
            '<div style="display:flex;flex-direction:column;gap:6px;max-height:340px;overflow-y:auto;padding-left:2px;">' +
            items.map((it) => {
              const ageSec = it.created_at ? Math.max(0, Math.round((Date.now() - Number(it.created_at)) / 1000)) : 0;
              const ageTxt = ageSec < 60
                ? 'منذ لحظات'
                : (ageSec < 3600
                  ? ('منذ ' + Math.round(ageSec / 60) + ' دقيقة')
                  : (ageSec < 86400 ? ('منذ ' + Math.round(ageSec / 3600) + ' ساعة') : ('منذ ' + Math.round(ageSec / 86400) + ' يوم')));
              return (
                '<div class="list-item" style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:9px 11px;">' +
                '<div style="display:flex;flex-direction:column;gap:3px;min-width:0;">' +
                '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
                '<strong style="font-size:13px;">💻 ' + esc(it.device_name || it.device_id) + '</strong>' +
                '<span class="badge ' + (it.online ? 'green' : 'gray') + '" style="font-size:10.5px;">' +
                (it.online ? '🟢 متصل (قيد التنفيذ)' : '⚪ مغلق (يُنفّذ فور الفتح)') +
                '</span>' +
                '</div>' +
                '<div style="font-size:12px;color:#93c5fd;font-weight:600;">' +
                esc(describeCommandTypeAr(it.type)) +
                ' <span style="color:var(--muted);font-weight:400;font-size:11px;">· ' + esc(ageTxt) + '</span>' +
                '</div>' +
                '</div>' +
                '<button type="button" class="btn btn-ghost btn-sm" data-cancel-pending="' + esc(it.device_id) + '" title="إلغاء هذا الأمر" style="color:#fca5a5;border-color:rgba(239,68,68,0.3);padding:3px 9px;font-size:11.5px;flex-shrink:0;">✕ إلغاء</button>' +
                '</div>'
              );
            }).join('') +
            '</div>';
        } else {
          html += '<div class="empty" style="padding:18px;">✓ لا توجد أي أوامر معلّقة حالياً — جميع الأجهزة استلمت ونفّذت الأوامر</div>';
        }
        html += '<div class="hint" style="margin-top:10px;">الأوامر المعلّقة للأجهزة المغلقة تبقى في الطابور ليتم تنفيذها تلقائياً فور فتح الموظف للجهاز، أو يمكنك إلغاؤها من الأعلى.</div>';
      } else if (key === 'allowed' || key === 'blocked') {
        const sites = key === 'allowed' ? await api.getAllowedSites() : await api.getBlockedSites();
        html = sites.length
          ? sites.map((x) => '<div class="list-item"><span class="mono">' + esc(x) + '</span></div>').join('')
          : '<div class="empty">القائمة فارغة</div>';
      } else if (key === 'lan') {
        const devices = (await api.getDevices()) || [];
        html = devices.length
          ? devices.map((d) =>
            '<div class="list-item"><span>' + esc(d.hostname || d.device_id) + '</span>' +
            '<span class="badge ' + (d.online ? 'green' : 'gray') + '">' + (d.online ? 'متصل' : 'غير متصل') + '</span></div>'
          ).join('')
          : '<div class="empty">لا توجد أجهزة محلية</div>';
      }
    } catch (e) {
      html = '<div class="empty">تعذر جلب التفاصيل</div>';
    }
    body.innerHTML = html || '<div class="empty">لا توجد تفاصيل</div>';
  }

  document.addEventListener('click', (e) => {
    const cancelBtn = e.target.closest('[data-cancel-pending]');
    if (cancelBtn) {
      const targetDid = cancelBtn.getAttribute('data-cancel-pending');
      if (targetDid) cancelPendingOrders(targetDid);
      return;
    }
    const recheckCctvBtn = e.target.closest('[data-cctv-recheck-skipped]');
    if (recheckCctvBtn) {
      probeSkippedCctvChannelsNow(true);
      return;
    }
    const c = e.target.closest('[data-kpi]');
    if (c) { openKpi(c.dataset.kpi); }
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target && e.target.dataset && e.target.dataset.kpi) {
      openKpi(e.target.dataset.kpi);
    }
  });
  $('kpiModalClose').addEventListener('click', () => $('kpiModal').classList.remove('show'));
  $('kpiModal').addEventListener('click', (e) => {
    if (e.target.id === 'kpiModal') $('kpiModal').classList.remove('show');
  });

  /* ---------- Dashboard KPIs ---------- */
  function kpiNumber(n) {
    const v = Number(n || 0);
    return v.toLocaleString('en-US', { maximumFractionDigits: 1 });
  }
  function setBadge(id, growth) {
    const el = $(id);
    if (!el) return;
    const g = Number(growth || 0);
    el.textContent = (g >= 0 ? '+' : '') + g.toFixed(1) + '%';
    el.classList.remove('up', 'down');
    el.classList.add(g >= 0 ? 'up' : 'down');
  }
  async function loadKpis() {
    if (!api.getDashboardStats) return;
    let stats = null;
    try {
      const r = await api.getDashboardStats();
      stats = r && (r.stats || r.kpis || r);
    } catch (e) { stats = null; }
    if (!stats) return;
    if (stats.users && $('kpiUsers')) { $('kpiUsers').textContent = kpiNumber(stats.users.value); setBadge('kpiUsersBadge', stats.users.growth); }
    if (stats.profit && $('kpiProfit')) { $('kpiProfit').textContent = kpiNumber(stats.profit.value); setBadge('kpiProfitBadge', stats.profit.growth); }
    if (stats.orders && $('kpiOrders')) { $('kpiOrders').textContent = kpiNumber(stats.orders.value); setBadge('kpiOrdersBadge', stats.orders.growth); }
    if (stats.engagement && $('kpiEngagement')) { $('kpiEngagement').textContent = kpiNumber(stats.engagement.value) + '%'; setBadge('kpiEngagementBadge', stats.engagement.growth); }
  }

  /* ---------- Groups ---------- */
  const collapsedGroups = new Set();

  function linesToArr(v) {
    return v.split('\n').map((x) => x.trim()).filter(Boolean);
  }

  function mergeGroupDevices(lanList, relayList) {
    const byId = new Map();
    (Array.isArray(lanList) ? lanList : []).forEach((d) => {
      if (!d || !d.device_id) return;
      byId.set(d.device_id, Object.assign({}, d, { _transport: 'lan' }));
    });
    (Array.isArray(relayList) ? relayList : []).forEach((d) => {
      if (!d || !d.device_id) return;
      const existing = byId.get(d.device_id);
      if (existing) {
        if (!existing.group_id && d.group_id) existing.group_id = d.group_id;
        if (!existing.label && d.label) existing.label = d.label;
      } else {
        byId.set(d.device_id, Object.assign({}, d, { _transport: 'relay' }));
      }
    });
    return Array.from(byId.values());
  }

  function groupCard(g, groupDevices, otherDevices) {
    const allowed = (g.allowed || []).join('\n');
    const blocked = (g.blocked || []).join('\n');
    const ephem = Boolean(g.ephemeral_browser);
    const usbGrp = Boolean(g.usb_block);
    const list = Array.isArray(groupDevices) ? groupDevices : [];
    const others = Array.isArray(otherDevices) ? otherDevices : [];
    const isOpen = !collapsedGroups.has(g.id);
    const onlineCount = list.filter((d) => d.online).length;
    const blockedCount = list.filter((d) => d.online && d.blocked).length;
    const usbBlockedCount = list.filter((d) => d.usb_blocked).length;
    const addOpts = ['<option value="">' + (others.length ? '— اختر جهازاً لضمه لهذه المجموعة —' : '— لا توجد أجهزة أخرى خارج المجموعة —') + '</option>'].concat(
      others.map((d) => {
        const dName = d.label || d.hostname || d.device_id;
        const tLabel = d._transport === 'lan' ? 'LAN' : 'Relay';
        const gObj = groupsCache.find((x) => x.id === d.group_id);
        const curG = gObj ? (' · حالياً: ' + gObj.name) : '';
        return '<option value="' + esc(d.device_id) + '">' + esc(dName) + ' (' + tLabel + curG + ')</option>';
      })
    ).join('');
    const allowedCount = (g.allowed || []).length;
    const blockedCountSites = (g.blocked || []).length;
    const devicesHtml = list.length
      ? list.map((d) => deviceRow(d, d._transport || 'relay')).join('')
      : '<div class="empty" style="padding:18px 12px;font-size:13px;">لا توجد أجهزة مضافة في هذه المجموعة بعد. يمكنك ضم جهاز من القائمة أعلاه أو من صفحة الأجهزة.</div>';
    return '<div class="card group-card">' +
      '<div class="group-card-top" data-group-header-toggle="' + esc(g.id) + '" style="cursor:pointer;" title="اضغط لعرض أو إخفاء أجهزة المجموعة">' +
      '<input class="input g-name-input" data-g-name="' + esc(g.id) + '" value="' + esc(g.name) + '">' +
      '<select class="input g-mode-select" data-g-mode="' + esc(g.id) + '">' +
      '<option value="whitelist"' + (g.mode === 'whitelist' ? ' selected' : '') + '>Whitelist</option>' +
      '<option value="blacklist"' + (g.mode === 'blacklist' ? ' selected' : '') + '>Blacklist</option>' +
      '</select>' +
      '<span class="badge violet" data-toggle-group-devices="' + esc(g.id) + '" style="cursor:pointer;">🖥 ' + list.length + ' جهاز ' + (isOpen ? '▴' : '▾') + '</span>' +
      '<span class="badge ' + (ephem ? 'green' : 'gray') + '">' + (ephem ? '🧹 تصفح نظيف مفعّل' : 'تصفح عادي') + '</span>' +
      '<span class="badge ' + (usbGrp ? 'amber' : 'gray') + '">' + (usbGrp ? '🔌 USB مقفول للمجموعة' : 'USB مفتوح') + '</span>' +
      '<div class="group-card-actions">' +
      '<button class="btn btn-primary btn-sm" data-save-group="' + esc(g.id) + '">حفظ</button>' +
      '<button class="btn btn-ghost btn-sm" type="button" data-copy-default-sites="' + esc(g.id) + '" title="نسخ المواقع المسموحة والمقفولة من القائمة الافتراضية لهذه المجموعة">📋 نسخ من الافتراضي</button>' +
      '<button class="btn ' + (ephem ? 'btn-success' : 'btn-ghost') + ' btn-sm" data-toggle-ephemeral="' + esc(g.id) + '" data-ephem="' + (ephem ? '1' : '0') + '">' + (ephem ? '🧹 التصفح النظيف: مفعّل' : '🧹 تفعيل التصفح النظيف') + '</button>' +
      '<button class="btn ' + (usbGrp ? 'btn-danger' : 'btn-ghost') + ' btn-sm" data-toggle-usb-group="' + esc(g.id) + '" data-usb="' + (usbGrp ? '1' : '0') + '">' + (usbGrp ? '🔌 سياسة USB: مقفول' : '🔌 قفل USB بالسياسة') + '</button>' +
      '<button class="btn btn-danger btn-sm" data-grp-cmd="block" data-id="' + esc(g.id) + '">قفل الإنترنت</button>' +
      '<button class="btn btn-success btn-sm" data-grp-cmd="unblock" data-id="' + esc(g.id) + '">فتح الإنترنت</button>' +
      '<button class="btn btn-ghost btn-sm" style="border-color:rgba(245,158,11,0.45);color:#d97706;" data-grp-cmd="usb_block" data-id="' + esc(g.id) + '">🔌 قفل USB للكل</button>' +
      '<button class="btn btn-ghost btn-sm" data-grp-cmd="usb_unblock" data-id="' + esc(g.id) + '">🔓 فتح USB للكل</button>' +
      '<button class="btn btn-ghost btn-sm" style="border-color:rgba(16,185,129,0.35);color:#059669;" data-grp-cmd="optimize_pc" data-id="' + esc(g.id) + '" title="مسح ملفات Temp وPrefetch وكاش الشبكة لجميع أجهزة المجموعة">🧹 تسريع المجموعة</button>' +
      '<button class="btn btn-ghost btn-sm" style="border-color:rgba(139,92,246,0.35);color:#7c3aed;" data-grp-broadcast="' + esc(g.id) + '" data-grp-name="' + esc(g.name) + '" title="إرسال رسالة تنبيه منبثقة فورية على شاشات أجهزة هذه المجموعة">📢 رسالة للمجموعة</button>' +
      '<button class="btn btn-ghost btn-sm" data-grp-cmd="update_client" data-id="' + esc(g.id) + '" title="إرسال وتثبيت أحدث نسخة من الكلاينت بصمت لكل أجهزة المجموعة">⬆ تحديث الكلاينت</button>' +
      '<button class="btn btn-ghost btn-sm" data-del-group="' + esc(g.id) + '">حذف</button>' +
      '</div>' +
      '</div>' +
      '<label class="group-ephem-row">' +
      '<input type="checkbox" data-g-ephemeral="' + esc(g.id) + '"' + (ephem ? ' checked' : '') + ' style="width:15px;height:15px;accent-color:var(--primary);">' +
      '<span>🧹 <b>وضع التصفح النظيف (Chrome &amp; Edge):</b> فتح كأول مرة ومسح السجل والكاش وكلمات السر والجلسات تلقائياً عند كل إغلاق</span>' +
      '</label>' +
      '<label class="group-ephem-row" style="margin-top:4px;">' +
      '<input type="checkbox" data-g-usb-block="' + esc(g.id) + '"' + (usbGrp ? ' checked' : '') + ' style="width:15px;height:15px;accent-color:#d97706;">' +
      '<span>🔌 <b>قفل منافذ الفلاشات ووحدات التخزين (USB Storage):</b> منع الفلاشات والهاردات الخارجية ونقل ملفات الموبايل لأجهزة هذه المجموعة</span>' +
      '</label>' +
      '<div class="group-sites-grid">' +
      '<div class="field"><span class="label"><span>المواقع المسموحة (سطر لكل موقع)</span><span class="badge green" style="padding:2px 8px;font-size:11px;">' + allowedCount + '</span></span>' +
      '<textarea class="input mono" rows="3" dir="ltr" data-g-allowed="' + esc(g.id) + '">' + esc(allowed) + '</textarea></div>' +
      '<div class="field"><span class="label"><span>المواقع المقفولة (سطر لكل موقع)</span><span class="badge red" style="padding:2px 8px;font-size:11px;">' + blockedCountSites + '</span></span>' +
      '<textarea class="input mono" rows="3" dir="ltr" data-g-blocked="' + esc(g.id) + '">' + esc(blocked) + '</textarea></div>' +
      '</div>' +
      '<div class="group-devices-sec">' +
      '<div class="group-devices-bar">' +
      '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;cursor:pointer;" data-toggle-group-devices="' + esc(g.id) + '">' +
      '<b style="font-size:13px;">🖥 الأجهزة داخل مجموعة «' + esc(g.name) + '» (' + list.length + ')</b>' +
      '<span class="badge green" style="padding:3px 9px;font-size:11px;">' + onlineCount + ' متصل</span>' +
      '<span class="badge ' + (blockedCount ? 'red' : 'gray') + '" style="padding:3px 9px;font-size:11px;">' + blockedCount + ' مقفول إنترنت</span>' +
      '<span class="badge ' + (usbBlockedCount ? 'amber' : 'gray') + '" style="padding:3px 9px;font-size:11px;">' + usbBlockedCount + ' مقفول USB</span>' +
      '</div>' +
      '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
      '<select class="input" data-add-group-device-select="' + esc(g.id) + '">' + addOpts + '</select>' +
      '<button type="button" class="btn btn-primary btn-sm" data-add-group-device-btn="' + esc(g.id) + '"' + (others.length ? '' : ' disabled') + '>+ ضم للمجموعة</button>' +
      '</div>' +
      '</div>' +
      '<div class="devices-card-container" data-group-devices-panel="' + esc(g.id) + '" style="display:' + (isOpen ? '' : 'none') + ';">' +
      devicesHtml +
      '</div>' +
      '</div>' +
      '</div>';
  }

  async function loadGroups() {
    if (!api.getRelayGroups) return;
    let lan = [];
    let relay = [];
    try {
      const [gr, lr, rr] = await Promise.all([
        api.getRelayGroups(),
        api.getDevices ? api.getDevices().catch(() => []) : Promise.resolve([]),
        api.getRelayDevices ? api.getRelayDevices().catch(() => []) : Promise.resolve([]),
      ]);
      groupsCache = (gr && gr.groups) || [];
      lan = Array.isArray(lr) ? lr : [];
      relay = Array.isArray(rr) ? rr : ((rr && rr.devices) || []);
    } catch (e) { groupsCache = []; }
    const allDevices = mergeGroupDevices(lan, relay);
    const assignedCount = allDevices.filter((d) => d.group_id && groupsCache.some((g) => g.id === d.group_id)).length;
    if ($('groupsSummaryBadge')) {
      $('groupsSummaryBadge').textContent = groupsCache.length + ' مجموعة · ' + assignedCount + ' جهاز موزع · ' + Math.max(0, allDevices.length - assignedCount) + ' افتراضي';
    }
    const gq = (($('groupsSearchInput') && $('groupsSearchInput').value) || '').trim().toLowerCase();
    const visibleGroups = groupsCache.filter((g) => {
      if (!gq) return true;
      if (String(g.name || '').toLowerCase().includes(gq)) return true;
      return allDevices.some((d) => d.group_id === g.id && [d.label, d.hostname, d.ip].join(' ').toLowerCase().includes(gq));
    });
    $('groupsList').innerHTML = visibleGroups.length
      ? visibleGroups.map((g) => {
        const groupDevices = allDevices.filter((d) => d.group_id === g.id);
        const otherDevices = allDevices.filter((d) => d.group_id !== g.id);
        g.devices = groupDevices.length;
        return groupCard(g, groupDevices, otherDevices);
      }).join('')
      : '<div class="empty">' + (groupsCache.length ? 'لا توجد مجموعات مطابقة للبحث.' : 'لا توجد مجموعات بعد. أنشئ مجموعة وابدأ بتعيين الأجهزة إليها.') + '</div>';
  }
  if ($('groupsSearchInput')) $('groupsSearchInput').addEventListener('input', loadGroups);

  $('createGroupBtn').addEventListener('click', async () => {
    const name = $('newGroupName').value.trim();
    if (!name) { toast('اكتب اسم المجموعة', 'error'); return; }
    const ephem = Boolean($('newGroupEphemeral') && $('newGroupEphemeral').checked);
    const usbGrp = Boolean($('newGroupUsbBlock') && $('newGroupUsbBlock').checked);
    try {
      const r = await api.createRelayGroup(name, $('newGroupMode').value, ephem, usbGrp);
      if (r && r.success === false) { toast(r.error || 'فشل الإنشاء', 'error'); return; }
      $('newGroupName').value = '';
      if ($('newGroupEphemeral')) $('newGroupEphemeral').checked = false;
      if ($('newGroupUsbBlock')) $('newGroupUsbBlock').checked = false;
      await loadGroups();
      toast('تم إنشاء المجموعة');
    } catch (e) { toast(e.message || 'فشل الإنشاء', 'error'); }
  });

  document.addEventListener('click', async (e) => {
    const togGrpDev = e.target.closest('[data-toggle-group-devices]');
    const grpHdr = !togGrpDev && !e.target.closest('input, select, button, label, a')
      ? e.target.closest('[data-group-header-toggle]')
      : null;
    if (togGrpDev || grpHdr) {
      const id = togGrpDev ? togGrpDev.dataset.toggleGroupDevices : grpHdr.dataset.groupHeaderToggle;
      if (collapsedGroups.has(id)) collapsedGroups.delete(id);
      else collapsedGroups.add(id);
      const isOpen = !collapsedGroups.has(id);
      const panel = document.querySelector('[data-group-devices-panel="' + id + '"]');
      if (panel) panel.style.display = isOpen ? '' : 'none';
      const badge = document.querySelector('[data-toggle-group-devices="' + id + '"]');
      if (badge) badge.textContent = badge.textContent.replace(/[▴▾]/, isOpen ? '▴' : '▾');
      return;
    }
    const addGrpDev = e.target.closest('[data-add-group-device-btn]');
    if (addGrpDev) {
      const id = addGrpDev.dataset.addGroupDeviceBtn;
      const sel = document.querySelector('[data-add-group-device-select="' + id + '"]');
      const deviceId = sel ? sel.value : '';
      if (!deviceId) { toast('اختر جهازاً أولاً', 'error'); return; }
      try {
        const r = await api.assignDeviceGroup(deviceId, id);
        if (r && r.success !== false) {
          collapsedGroups.delete(id);
          toast('تم ضم الجهاز إلى المجموعة');
          await Promise.all([loadGroups(), loadDevices(), loadRelayDevices()]);
        } else {
          toast((r && r.error) || 'فشل ضم الجهاز', 'error');
        }
      } catch (err) { toast(err.message || 'فشل ضم الجهاز', 'error'); }
      return;
    }
    const copyDef = e.target.closest('[data-copy-default-sites]');
    if (copyDef) {
      const id = copyDef.dataset.copyDefaultSites;
      try {
        const [al, bl] = await Promise.all([api.getAllowedSites(), api.getBlockedSites()]);
        const alBox = document.querySelector('[data-g-allowed="' + id + '"]');
        const blBox = document.querySelector('[data-g-blocked="' + id + '"]');
        if (alBox) alBox.value = (al || []).join('\n');
        if (blBox) blBox.value = (bl || []).join('\n');
        toast('تم نسخ المواقع الافتراضية للمجموعة — اضغط "حفظ" لتطبيقها');
      } catch (err) { toast('تعذر نسخ القوائم', 'error'); }
      return;
    }
    const save = e.target.closest('[data-save-group]');
    if (save) {
      const id = save.dataset.saveGroup;
      const name = document.querySelector('[data-g-name="' + id + '"]').value.trim();
      const mode = document.querySelector('[data-g-mode="' + id + '"]').value;
      const allowed = linesToArr(document.querySelector('[data-g-allowed="' + id + '"]').value);
      const blocked = linesToArr(document.querySelector('[data-g-blocked="' + id + '"]').value);
      const ephemEl = document.querySelector('[data-g-ephemeral="' + id + '"]');
      const usbEl = document.querySelector('[data-g-usb-block="' + id + '"]');
      const ephem = Boolean(ephemEl && ephemEl.checked);
      const usbGrp = Boolean(usbEl && usbEl.checked);
      try {
        const r = await api.updateRelayGroup(id, name, mode, allowed, blocked, ephem, usbGrp);
        if (r && r.success === false) { toast(r.error || 'فشل الحفظ', 'error'); return; }
        loadGroups(); toast('تم حفظ المجموعة');
      } catch (err) { toast(err.message || 'فشل الحفظ', 'error'); }
      return;
    }
    const togEphem = e.target.closest('[data-toggle-ephemeral]');
    if (togEphem) {
      const id = togEphem.dataset.toggleEphemeral;
      const curEphem = togEphem.dataset.ephem === '1';
      const nextEphem = !curEphem;
      const ephemEl = document.querySelector('[data-g-ephemeral="' + id + '"]');
      const usbEl = document.querySelector('[data-g-usb-block="' + id + '"]');
      if (ephemEl) ephemEl.checked = nextEphem;
      const name = document.querySelector('[data-g-name="' + id + '"]').value.trim();
      const mode = document.querySelector('[data-g-mode="' + id + '"]').value;
      const allowed = linesToArr(document.querySelector('[data-g-allowed="' + id + '"]').value);
      const blocked = linesToArr(document.querySelector('[data-g-blocked="' + id + '"]').value);
      const usbGrp = Boolean(usbEl && usbEl.checked);
      try {
        const r = await api.updateRelayGroup(id, name, mode, allowed, blocked, nextEphem, usbGrp);
        if (r && r.success === false) { toast(r.error || 'فشل التحديث', 'error'); return; }
        loadGroups();
        toast(nextEphem ? 'تم تفعيل التصفح النظيف لهذه المجموعة فقط' : 'تم إيقاف التصفح النظيف عن هذه المجموعة');
      } catch (err) { toast(err.message || 'فشل التحديث', 'error'); }
      return;
    }
    const togUsbGrp = e.target.closest('[data-toggle-usb-group]');
    if (togUsbGrp) {
      const id = togUsbGrp.dataset.toggleUsbGroup;
      const curUsb = togUsbGrp.dataset.usb === '1';
      const nextUsb = !curUsb;
      const usbEl = document.querySelector('[data-g-usb-block="' + id + '"]');
      const ephemEl = document.querySelector('[data-g-ephemeral="' + id + '"]');
      if (usbEl) usbEl.checked = nextUsb;
      const name = document.querySelector('[data-g-name="' + id + '"]').value.trim();
      const mode = document.querySelector('[data-g-mode="' + id + '"]').value;
      const allowed = linesToArr(document.querySelector('[data-g-allowed="' + id + '"]').value);
      const blocked = linesToArr(document.querySelector('[data-g-blocked="' + id + '"]').value);
      const ephem = Boolean(ephemEl && ephemEl.checked);
      try {
        const r = await api.updateRelayGroup(id, name, mode, allowed, blocked, ephem, nextUsb);
        if (r && r.success === false) { toast(r.error || 'فشل التحديث', 'error'); return; }
        await api.sendGroupCommand(id, nextUsb ? 'usb_block' : 'usb_unblock', currentAdminUser, currentAdminRole).catch(() => { });
        loadGroups();
        loadDevices();
        loadRelayDevices();
        toast(nextUsb ? '🔌 تم قفل منافذ تخزين USB لأجهزة هذه المجموعة' : '🔓 تم فتح منافذ تخزين USB لأجهزة هذه المجموعة');
      } catch (err) { toast(err.message || 'فشل التحديث', 'error'); }
      return;
    }
    const del = e.target.closest('[data-del-group]');
    if (del) {
      if (!confirm('حذف المجموعة؟ الأجهزة داخلها ستعود للمجموعة الافتراضية.')) return;
      try { await api.deleteRelayGroup(del.dataset.delGroup); await loadGroups(); await loadRelayDevices(); toast('تم الحذف'); }
      catch (err) { toast(err.message || 'فشل الحذف', 'error'); }
      return;
    }
    const thr = e.target.closest('[data-throttle-apply]');
    if (thr) {
      const id = thr.dataset.throttleApply;
      const isLan = thr.dataset.transport === 'lan';
      const card = thr.closest('.device-card');
      const input = (card && card.querySelector('[data-throttle-input="' + id + '"]')) || document.querySelector('[data-throttle-input="' + id + '"]');
      const raw = input ? input.value : '0';
      const kbps = parseInt(raw, 10);
      if (isNaN(kbps) || kbps < 0) { toast('قيمة غير صالحة', 'error'); return; }
      try {
        const r = isLan
          ? await api.sendDeviceCommand(id, 'throttle:' + kbps, currentAdminUser, currentAdminRole)
          : await api.sendRelayCommand(id, 'throttle:' + kbps, currentAdminUser, currentAdminRole);
        if (r && r.success !== false) {
          toast(kbps > 0 ? ('تم إرسال حد ' + kbps + 'Kbps') : 'تم إلغاء الحد');
          if (thr.blur) thr.blur();
          setTimeout(isLan ? loadDevices : loadRelayDevices, 800);
          if ($('view-groups') && $('view-groups').classList.contains('active')) setTimeout(loadGroups, 800);
        } else {
          toast((r && r.error) || 'فشل إرسال الأمر', 'error');
        }
      } catch (err) { toast(err.message || 'فشل', 'error'); }
      return;
    }
    const rdp = e.target.closest('[data-rdpass-device]');
    if (rdp) {
      const pw = prompt('كلمة السر (Unattended) لهذا الجهاز (اتركه فارغًا للإبقاء على الافتراضي):', rdp.dataset.currentRdpass || '');
      if (pw === null) return;
      try {
        const r = await api.setDeviceRustdeskPassword(rdp.dataset.rdpassDevice, pw);
        if (r && r.success !== false) toast('تم تعيين كلمة السر');
        else toast((r && r.error) || 'فشل التعيين', 'error');
      } catch (err) { toast(err.message || 'فشل', 'error'); }
      setTimeout(rdp.dataset.transport === 'lan' ? loadDevices : loadRelayDevices, 800);
      if ($('view-groups') && $('view-groups').classList.contains('active')) setTimeout(loadGroups, 800);
      return;
    }
    const sup = e.target.closest('[data-support-device]');
    if (sup) {
      if (isAppleTouch) {
        openIpadRustdeskSheet(sup.dataset.supportDevice, sup.dataset.rdPass || null, sup.dataset.deviceName || '');
        return;
      }
      try {
        const r = await api.openSupportSession(sup.dataset.supportDevice, sup.dataset.rdPass || null, 'support', sup.dataset.devIp || null);
        if (r && r.success !== false) toast('🛠 تم فتح جلسة الدعم الكامل عبر RustDesk (تحكم بالماوس والكيبورد)');
        else if (!(r && r.cancelled)) toast((r && r.error) || 'فشل فتح الجلسة', 'error');
      } catch (err) { toast(err.message || 'فشل فتح الجلسة', 'error'); }
      return;
    }
    const camBtn = e.target.closest('[data-camera-device]');
    if (camBtn) {
      if (isAppleTouch) {
        openScreen(
          camBtn.dataset.cameraDevice,
          camBtn.dataset.deviceName || '',
          camBtn.dataset.transport || '',
          'camera',
          camBtn.dataset.rdId || '',
          camBtn.dataset.rdPass || ''
        );
        return;
      }
      const rdId = (camBtn.dataset.rdId || '').trim();
      const devIp = (camBtn.dataset.devIp || '').trim();
      if (!rdId && !devIp) {
        toast('لا يوجد RustDesk ID مسجل لهذا الجهاز بعد — تأكد من تثبيت وتشغيل RustDesk على جهاز الموظف', 'error');
        return;
      }
      try {
        const r = await api.openSupportSession(rdId, camBtn.dataset.rdPass || null, 'camera', devIp || null);
        if (r && r.success !== false) toast('📷 تم فتح كاميرا الموظف مباشرة عبر RustDesk (بدون تحكم في الجهاز)');
        else if (!(r && r.cancelled)) toast((r && r.error) || 'فشل فتح الكاميرا عبر RustDesk', 'error');
      } catch (err) { toast(err.message || 'فشل فتح الكاميرا عبر RustDesk', 'error'); }
      return;
    }
    const scr = e.target.closest('[data-screen-device]');
    if (scr) {
      openScreen(
        scr.dataset.screenDevice,
        scr.dataset.deviceName || '',
        scr.dataset.transport || '',
        'once',
        scr.dataset.rdId || '',
        scr.dataset.rdPass || ''
      );
      return;
    }
    const watch = e.target.closest('[data-watch-device]');
    if (watch) {
      if (isAppleTouch) {
        openScreen(
          watch.dataset.watchDevice,
          watch.dataset.deviceName || '',
          watch.dataset.transport || '',
          'screen',
          watch.dataset.rdId || '',
          watch.dataset.rdPass || ''
        );
        return;
      }
      const rdId = (watch.dataset.rdId || '').trim();
      const devIp = (watch.dataset.devIp || '').trim();
      if (!rdId && !devIp) {
        toast('لا يوجد RustDesk ID مسجل لهذا الجهاز بعد — تأكد من تثبيت وتشغيل RustDesk على جهاز الموظف', 'error');
        return;
      }
      try {
        const r = await api.openSupportSession(rdId, watch.dataset.rdPass || null, 'watch', devIp || null);
        if (r && r.success !== false) toast('👁 تم فتح وضع المشاهدة فقط عبر RustDesk (بدون تحكم بالماوس أو الكيبورد)');
        else if (!(r && r.cancelled)) toast((r && r.error) || 'فشل فتح وضع المشاهدة عبر RustDesk', 'error');
      } catch (err) { toast(err.message || 'فشل فتح وضع المشاهدة عبر RustDesk', 'error'); }
      return;
    }
    const delDev = e.target.closest('[data-delete-device]');
    if (delDev) {
      const isLan = delDev.dataset.transport === 'lan';
      if (!confirm('حذف الجهاز "' + (delDev.dataset.deviceName || '') + '" من القائمة؟' + (isLan ? ' سيختفي حتى يتصل من جديد.' : ' لن يستطيع الاتصال بعد ذلك بدون رمز ربط جديد.'))) return;
      try {
        const r = await api.deleteRelayDevice(delDev.dataset.deleteDevice);
        if (r && r.success !== false) { toast('تم حذف الجهاز'); if (isLan) loadDevices(); else loadRelayDevices(); loadGroups(); }
        else toast((r && r.error) || 'فشل الحذف', 'error');
      } catch (err) { toast(err.message || 'فشل الحذف', 'error'); }
      return;
    }
    const rn = e.target.closest('[data-rename-device]');
    if (rn) {
      const name = prompt('اسم الجهاز (الموظف):', rn.dataset.currentName || '');
      if (name === null) return;
      try {
        const r = await api.renameRelayDevice(rn.dataset.renameDevice, name.trim());
        if (r && r.success !== false) {
          toast('تم تعديل الاسم');
          setTimeout(rn.dataset.transport === 'lan' ? loadDevices : loadRelayDevices, 800);
          if ($('view-groups') && $('view-groups').classList.contains('active')) setTimeout(loadGroups, 800);
        }
        else toast((r && r.error) || 'فشل تعديل الاسم', 'error');
      } catch (err) { toast(err.message || 'فشل تعديل الاسم', 'error'); }
      return;
    }
    const grpBc = e.target.closest('[data-grp-broadcast]');
    if (grpBc) {
      const gid = grpBc.dataset.grpBroadcast;
      const gname = grpBc.dataset.grpName || 'المجموعة';
      const txt = prompt('📢 اكتب رسالة التنبيه الفورية التي ستظهر على شاشات أجهزة مجموعة «' + gname + '»:', 'تنبيه من قسم IT — يرجى حفظ العمل المفتوح.');
      if (!txt || !txt.trim()) return;
      try {
        const r = await api.sendGroupCommand(gid, 'msg:' + txt.trim(), currentAdminUser, currentAdminRole);
        if (r && r.success) {
          toast('📢 تم إرسال رسالة التنبيه الفورية لأجهزة مجموعة «' + gname + '»');
          setTimeout(() => {
            loadDevices();
            loadRelayDevices();
            if ($('view-groups') && $('view-groups').classList.contains('active')) loadGroups();
          }, 800);
        } else toast((r && r.error) || 'فشل إرسال الرسالة', 'error');
      } catch (err) { toast(err.message || 'فشل إرسال الرسالة', 'error'); }
      return;
    }
    const gc = e.target.closest('[data-grp-cmd]');
    if (gc) {
      if (gc.dataset.grpCmd === 'update_client' && !confirm('إرسال وتثبيت أحدث نسخة من الكلاينت عن بُعد بصمت لكل أجهزة هذه المجموعة؟')) return;
      if (gc.dataset.grpCmd === 'optimize_pc' && !confirm('🧹 تنظيف وتسريع جميع الأجهزة المتصلة في هذه المجموعة الآن؟')) return;
      try {
        const r = await api.sendGroupCommand(gc.dataset.id, gc.dataset.grpCmd, currentAdminUser, currentAdminRole);
        if (r && r.success) {
          toast(gc.dataset.grpCmd === 'optimize_pc' ? '🧹 تم إرسال أمر التنظيف والتسريع لأجهزة المجموعة' : 'تم إرسال أمر المجموعة');
          setTimeout(() => {
            loadDevices();
            loadRelayDevices();
            if ($('view-groups') && $('view-groups').classList.contains('active')) loadGroups();
          }, 800);
        } else toast((r && r.error) || 'فشل', 'error');
      } catch (err) { toast(err.message || 'فشل', 'error'); }
      return;
    }
  });

  document.querySelectorAll('#syncPolicyBtn, #syncPolicyBtn2').forEach((b) => {
    b.addEventListener('click', async () => {
      try {
        const r = await api.syncPolicy();
        if (r && r.success) toast('تمت مزامنة القوائم مع الـ Relay');
        else toast((r && r.error) || 'فشلت المزامنة', 'error');
      } catch (e) { toast(e.message || 'فشلت المزامنة', 'error'); }
    });
  });

  document.querySelectorAll('#refreshRelayBtn, #refreshRelayBtn2').forEach((b) => {
    b.addEventListener('click', loadRelayDevices);
  });

  function selectView(viewName) {
    const item = document.querySelector('.nav-item[data-view="' + viewName + '"]');
    if (item) item.click();
  }
  window.addEventListener('hashchange', () => {
    const h = location.hash.replace('#', '');
    if (h) selectView(h);
  });
  if (location.hash) {
    const h = location.hash.replace('#', '');
    setTimeout(() => selectView(h), 150);
  }

  /* ---------- محاولات فتح مواقع محظورة ----------
   * كل جهاز (LAN أو Relay) يرسل مع كل poll قائمة `denied` بالمواقع التي رفضها البروكسي.
   * هنا نجمعها من كل الأجهزة، ونحفظ وقت أول رصد لكل (جهاز + موقع) في localStorage. */
  const BA_STORE_KEY = 'itk_blocked_attempts_v2';
  const BA_READ_KEY = 'itk_blocked_attempts_read_v1';
  const BA_MAX = 300;
  let baTimer = null;
  let baItems = {};
  try { baItems = JSON.parse(localStorage.getItem(BA_STORE_KEY) || '{}') || {}; } catch (e) { baItems = {}; }

  function baReadTs() { return Number(localStorage.getItem(BA_READ_KEY) || 0); }
  function baSave() {
    const keys = Object.keys(baItems);
    if (keys.length > BA_MAX) {
      keys.sort((a, b) => baItems[b].first - baItems[a].first).slice(BA_MAX).forEach((k) => delete baItems[k]);
    }
    try { localStorage.setItem(BA_STORE_KEY, JSON.stringify(baItems)); } catch (e) { }
  }
  function baTime(ts) {
    const d = new Date(ts);
    const today = new Date().toDateString() === d.toDateString();
    return today ? d.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' })
      : d.toLocaleString('ar-EG', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
  }

  function renderBlockedAttempts() {
    const unread = Object.values(baItems).filter((a) => a.first > baReadTs()).length;
    const badge = $('blockedAttemptsBadge');
    if (badge) {
      badge.textContent = unread > 99 ? '99+' : String(unread);
      badge.style.display = unread ? '' : 'none';
    }
    const panel = $('blockedAttemptsPanel');
    if (!panel || panel.style.display === 'none') return;
    const q = (($('blockedAttemptsSearch') || {}).value || '').trim().toLowerCase();
    const rows = Object.values(baItems)
      .filter((a) => !q || (a.device + ' ' + a.ip + ' ' + a.host).toLowerCase().includes(q))
      .sort((a, b) => b.first - a.first);
    const readTs = baReadTs();
    $('blockedAttemptsBody').innerHTML = rows.map((a) =>
      '<tr class="' + (a.first > readTs ? 'ba-new' : '') + '">' +
      '<td><strong>' + esc(a.device) + '</strong>' + (a.source === 'relay' ? ' <span class="ba-src">Relay</span>' : '') + '</td>' +
      '<td class="ba-mono">' + esc(a.ip || '—') + '</td>' +
      '<td class="ba-host">' + esc(a.host) + '</td>' +
      '<td class="ba-time">' + esc(baTime(a.first)) + '</td>' +
      '<td><button type="button" class="btn btn-success btn-sm" style="padding:2px 8px;font-size:11px;" data-ba-allow="' + esc(a.host) + '">✓ سماح</button></td>' +
      '</tr>').join('');
    $('blockedAttemptsEmpty').style.display = rows.length ? 'none' : 'block';
  }

  function baIngest(devices, source) {
    const now = Date.now();
    let changed = false;
    (devices || []).forEach((d) => {
      const denied = Array.isArray(d.denied) ? d.denied.filter(Boolean) : [];
      const id = d.device_id || d.hostname || d.ip || '?';
      const name = d.label || d.hostname || d.device_id || 'جهاز غير معروف';
      denied.forEach((host) => {
        // المفتاح بدون نوع الاتصال: نفس الجهاز لو ظهر عبر LAN و Relay يتسجل مرة واحدة.
        const key = id + '|' + host;
        const cur = baItems[key];
        if (!cur) {
          baItems[key] = { device: name, ip: d.ip || '', host: String(host), source, first: now };
          changed = true;
        } else if (cur.device !== name || (d.ip && cur.ip !== d.ip) || (source === 'lan' && cur.source !== 'lan')) {
          cur.device = name;
          if (d.ip) cur.ip = d.ip;
          if (source === 'lan') cur.source = 'lan';
          changed = true;
        }
      });
    });
    return changed;
  }

  // آخر قائمة أجهزة مدمجة (LAN + Relay) — يستخدمها الشريط العلوي ومؤشرات الرئيسية.
  let liveDevices = [];

  function renderLiveStats() {
    // نفس الجهاز قد يظهر عبر LAN و Relay؛ نعدّه مرة واحدة.
    const seen = {};
    liveDevices.forEach((d) => {
      const id = d.device_id || d.hostname || d.ip;
      if (!id) return;
      const prev = seen[id];
      seen[id] = { online: !!d.online || (prev && prev.online), blocked: !!d.blocked || (prev && prev.blocked) };
    });
    const list = Object.values(seen);
    const online = list.filter((x) => x.online).length;
    const blocked = list.filter((x) => x.blocked).length;
    if ($('tbOnline')) $('tbOnline').textContent = online;
    if ($('tbBlocked')) $('tbBlocked').textContent = blocked;
    if (typeof renderDashRings === 'function') renderDashRings(list.length, online, blocked);
  }

  let baBusy = false;
  let baTickCount = 0;
  async function pollBlockedAttempts() {
    if (baBusy) return;
    baBusy = true;
    baTickCount++;
    try {
      let changed = false;
      let lan = [];
      let relay = lastRelayDevicesSnapshot;
      if (api.getDevices) {
        try { lan = (await api.getDevices()) || []; } catch (e) { }
        changed = baIngest(lan, 'lan') || changed;
      }
      if (api.getRelayDevices && !relayDevicesBusy) {
        try {
          const r = await api.getRelayDevices();
          relay = Array.isArray(r) ? r : ((r && r.devices) || []);
          lastRelayDevicesSnapshot = relay;
        } catch (e) { }
      }
      changed = baIngest(relay, 'relay') || changed;
      liveDevices = lan.concat(relay);
      renderLiveStats();
      if (changed) baSave();
      renderBlockedAttempts();
      await loadAlerts();
      const archiveOpen = $('view-archive') && $('view-archive').classList.contains('active');
      if (archiveOpen || baTickCount % 3 === 1) {
        await loadArchiveFiles();
      }
    } finally {
      baBusy = false;
    }
  }

  // زر التنبيهات في الشريط العلوي يعكس عدّاد التنبيهات في القائمة الجانبية.
  (function initTopbarAlerts() {
    const src = $('navAlertCount');
    const dst = $('tbAlerts');
    const btn = $('tbAlertsBtn');
    if (!src || !dst || !btn) return;
    const sync = () => {
      const n = parseInt(src.textContent, 10) || 0;
      dst.textContent = n > 99 ? '99+' : String(n);
      btn.classList.toggle('has-alerts', n > 0);
    };
    new MutationObserver(sync).observe(src, { childList: true, characterData: true, subtree: true });
    sync();
    btn.addEventListener('click', () => {
      const nav = document.querySelector('.nav-item[data-view="alerts"]');
      if (nav) nav.click();
    });
  })();

  function startBlockedAttempts() {
    stopBlockedAttempts();
    pollBlockedAttempts();
    baTimer = setInterval(() => {
      if (!document.hidden) pollBlockedAttempts();
    }, 8000);
  }
  function stopBlockedAttempts() {
    if (baTimer) { clearInterval(baTimer); baTimer = null; }
  }

  (function initBlockedAttemptsUi() {
    const btn = $('blockedAttemptsBtn');
    const panel = $('blockedAttemptsPanel');
    if (!btn || !panel) return;
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      panel.style.display = panel.style.display === 'none' ? 'block' : 'none';
      renderBlockedAttempts();
    });
    panel.addEventListener('click', async (e) => {
      e.stopPropagation();
      const allowBtn = e.target.closest('[data-ba-allow]');
      if (allowBtn) {
        const host = cleanDomain(allowBtn.dataset.baAllow || '');
        if (!host) return;
        try {
          if (api.addSitesBulk) await api.addSitesBulk([host], 'allowed');
          else { await api.addSite(host); await api.syncPolicy(); }
          await loadSites();
          toast('✓ تم السماح للموقع (' + host + ') ومزامنة الصلاحيات');
        } catch (err) { toast(err.message || 'تعذر إضافة الموقع', 'error'); }
      }
    });
    document.addEventListener('click', () => { panel.style.display = 'none'; });
    $('blockedAttemptsSearch').addEventListener('input', renderBlockedAttempts);
    $('blockedAttemptsRead').addEventListener('click', () => {
      localStorage.setItem(BA_READ_KEY, String(Date.now()));
      renderBlockedAttempts();
    });
    $('blockedAttemptsClear').addEventListener('click', () => {
      if (!confirm('مسح سجل المحاولات المحظورة؟')) return;
      baItems = {};
      baSave();
      localStorage.setItem(BA_READ_KEY, String(Date.now()));
      renderBlockedAttempts();
    });
    renderBlockedAttempts();
  })();

  /* ---------- Server File Archive (Scalable Calendar, Gallery & Lightbox) ---------- */
  let archiveFilesCache = [];
  let archiveDailyIndex = [];
  let archiveSummary = null;
  let archiveDevicesList = [];
  let archiveCurPage = 1;
  let archiveTotalPages = 1;
  let archiveTotalMatching = 0;
  let archiveViewMode = localStorage.getItem('ibp_archive_view_mode') || 'gallery';
  let archLbIndex = -1;
  let archLbZoomed = false;
  let archSearchTimer = null;

  function formatArchiveBytes(n) {
    const b = Number(n || 0);
    if (!b) return '—';
    if (b >= 1024 * 1024) return (b / (1024 * 1024)).toFixed(2) + ' MB';
    if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
    return b + ' B';
  }

  function classifyArchiveExt(fileName) {
    const lower = String(fileName || '').toLowerCase();
    const dot = lower.lastIndexOf('.');
    const ext = dot >= 0 ? lower.slice(dot + 1) : '';
    if (['xls', 'xlsx', 'csv', 'doc', 'docx', 'pdf', 'ppt', 'pptx', 'txt', 'rtf', 'sql', 'db', 'sqlite', 'accdb', 'mdb', 'json', 'xml'].includes(ext)) return 'docs';
    if (['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg', 'heic'].includes(ext)) return 'images';
    if (['zip', 'rar', '7z', 'tar', 'gz', 'iso'].includes(ext)) return 'archives';
    return 'other';
  }

  function getFileExtUpper(fileName) {
    const s = String(fileName || '').trim();
    const dot = s.lastIndexOf('.');
    return dot >= 0 ? s.slice(dot + 1).toUpperCase().slice(0, 6) : 'FILE';
  }

  function formatArchiveExactDate(ts) {
    if (!ts) return { date: '—', time: '' };
    const d = new Date(Number(ts));
    if (isNaN(d.getTime())) return { date: '—', time: '' };
    const yyyy = d.getFullYear();
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    const time = d.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' });
    return { date: yyyy + '/' + mm + '/' + dd, time };
  }

  function toLocalYmd(d) {
    return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
  }

  function formatDayTitleAr(ymd) {
    const parts = String(ymd || '').split('-').map(Number);
    if (parts.length !== 3 || !parts[0]) return ymd;
    const d = new Date(parts[0], parts[1] - 1, parts[2], 12, 0, 0);
    return d.toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
  }

  function formatMonthTitleAr(ym) {
    const parts = String(ym || '').split('-').map(Number);
    if (parts.length < 2 || !parts[0]) return ym;
    const d = new Date(parts[0], parts[1] - 1, 1, 12, 0, 0);
    return d.toLocaleDateString('ar-EG', { month: 'long', year: 'numeric' });
  }

  function buildArchiveFileUrl(fileId, inline) {
    const base = serverHttpBase + '/api/uploads/' + encodeURIComponent(fileId || '');
    const params = [];
    if (inline) params.push('inline=1');
    if (authToken) params.push('token=' + encodeURIComponent(authToken));
    return params.length ? (base + '?' + params.join('&')) : base;
  }

  function computeArchiveTimeBounds() {
    const preset = ($('archiveDateFilter') && $('archiveDateFilter').value) || '';
    const dFrom = (($('archiveDateFrom') && $('archiveDateFrom').value) || '').trim();
    const dTo = (($('archiveDateTo') && $('archiveDateTo').value) || '').trim();

    if (dFrom || dTo) {
      const startYmd = dFrom || dTo;
      const endYmd = dTo || dFrom;
      const sp = startYmd.split('-').map(Number);
      const ep = endYmd.split('-').map(Number);
      const fromMs = sp.length === 3 ? new Date(sp[0], sp[1] - 1, sp[2], 0, 0, 0, 0).getTime() : 0;
      const toMs = ep.length === 3 ? new Date(ep[0], ep[1] - 1, ep[2], 23, 59, 59, 999).getTime() : 0;
      return { fromMs, toMs, singleDay: startYmd === endYmd ? startYmd : '' };
    }

    const now = new Date();
    if (preset === 'today' || preset === '1') {
      const s = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0, 0).getTime();
      const e = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 23, 59, 59, 999).getTime();
      return { fromMs: s, toMs: e, singleDay: toLocalYmd(now) };
    }
    if (preset === 'yesterday') {
      const y = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1, 12, 0, 0);
      const s = new Date(y.getFullYear(), y.getMonth(), y.getDate(), 0, 0, 0, 0).getTime();
      const e = new Date(y.getFullYear(), y.getMonth(), y.getDate(), 23, 59, 59, 999).getTime();
      return { fromMs: s, toMs: e, singleDay: toLocalYmd(y) };
    }
    const daysNum = parseInt(preset, 10) || 0;
    if (daysNum > 0) {
      return { fromMs: Date.now() - daysNum * 86400 * 1000, toMs: 0, singleDay: '' };
    }
    return { fromMs: 0, toMs: 0, singleDay: '' };
  }

  function buildArchiveQueryObject(overridePageSize) {
    const bounds = computeArchiveTimeBounds();
    const pageSize = overridePageSize || (parseInt(($('archPageSizeSelect') && $('archPageSizeSelect').value) || '60', 10) || 60);
    return {
      channel: ($('archiveChannelFilter') && $('archiveChannelFilter').value) || '',
      fromMs: bounds.fromMs || null,
      toMs: bounds.toMs || null,
      fileType: ($('archiveTypeFilter') && $('archiveTypeFilter').value) || '',
      device: ($('archiveDeviceFilter') && $('archiveDeviceFilter').value) || '',
      search: (($('archiveSearchInput') && $('archiveSearchInput').value) || '').trim(),
      page: overridePageSize ? 1 : archiveCurPage,
      pageSize,
      tzOffsetMins: new Date().getTimezoneOffset(),
    };
  }

  function hasActiveArchiveFilters() {
    return Boolean(
      (($('archiveDateFilter') && $('archiveDateFilter').value) || '') ||
      (($('archiveDateFrom') && $('archiveDateFrom').value) || '') ||
      (($('archiveDateTo') && $('archiveDateTo').value) || '') ||
      (($('archiveTypeFilter') && $('archiveTypeFilter').value) || '') ||
      (($('archiveDeviceFilter') && $('archiveDeviceFilter').value) || '') ||
      (($('archiveChannelFilter') && $('archiveChannelFilter').value) || '') ||
      ((($('archiveSearchInput') && $('archiveSearchInput').value) || '').trim())
    );
  }

  function syncArchiveViewTabsUi() {
    const tabsWrap = $('archiveViewTabs');
    if (tabsWrap) {
      tabsWrap.querySelectorAll('[data-archive-view]').forEach((btn) => {
        const active = btn.dataset.archiveView === archiveViewMode;
        btn.classList.toggle('btn-primary', active);
        btn.classList.toggle('btn-ghost', !active);
      });
    }
    if ($('archiveDaysPane')) $('archiveDaysPane').style.display = archiveViewMode === 'days' ? 'block' : 'none';
    if ($('archiveGalleryPane')) $('archiveGalleryPane').style.display = archiveViewMode === 'gallery' ? 'grid' : 'none';
    if ($('archiveTablePane')) $('archiveTablePane').style.display = archiveViewMode === 'table' ? 'block' : 'none';
  }

  function renderArchiveDaysPane() {
    const pane = $('archiveDaysPane');
    if (!pane) return;
    if (!archiveDailyIndex.length) {
      pane.innerHTML = '<div class="empty">لا توجد أيام مسجّلة في الأرشيف حتى الآن.</div>';
      return;
    }
    const byMonth = {};
    const monthOrder = [];
    archiveDailyIndex.forEach((d) => {
      const ym = String(d.day || '').slice(0, 7);
      if (!byMonth[ym]) { byMonth[ym] = []; monthOrder.push(ym); }
      byMonth[ym].push(d);
    });

    pane.innerHTML = monthOrder.map((ym) => {
      const days = byMonth[ym];
      const mTotal = days.reduce((s, x) => s + Number(x.total || 0), 0);
      const mImages = days.reduce((s, x) => s + Number(x.images || 0), 0);
      return '<div style="margin-bottom:18px;">' +
        '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;padding:0 4px;">' +
        '<div style="font-weight:800;font-size:14.5px;color:var(--primary-2);">🗓 ' + esc(formatMonthTitleAr(ym)) + '</div>' +
        '<div style="font-size:12px;color:var(--muted);font-weight:700;">' + mTotal + ' ملف · ' + mImages + ' صورة</div>' +
        '</div>' +
        '<div class="arch-day-grid">' +
        days.map((d) =>
          '<div class="arch-day-card">' +
          '<div style="display:flex;align-items:flex-start;justify-content:space-between;gap:8px;">' +
          '<div>' +
          '<div style="font-weight:800;font-size:13.5px;">' + esc(formatDayTitleAr(d.day)) + '</div>' +
          '<div class="mono" style="font-size:11px;color:var(--muted);margin-top:2px;">' + esc(d.day) + ' · ' + esc(formatArchiveBytes(d.bytes)) + '</div>' +
          '</div>' +
          '<span class="badge blue" style="font-weight:800;">' + Number(d.total || 0) + ' ملف</span>' +
          '</div>' +
          '<div style="display:flex;gap:6px;flex-wrap:wrap;font-size:11.5px;">' +
          '<span class="badge green">🖼 ' + Number(d.images || 0) + ' صورة</span>' +
          (d.docs ? ('<span class="badge red">📄 ' + Number(d.docs) + ' مستند</span>') : '') +
          (d.archives ? ('<span class="badge gold">📦 ' + Number(d.archives) + ' مضغوط</span>') : '') +
          '</div>' +
          '<div style="display:flex;gap:6px;margin-top:2px;">' +
          '<button type="button" class="btn btn-primary btn-sm" style="flex:1;justify-content:center;" data-jump-archive-day="' + esc(d.day) + '" data-jump-type="images">🖼 صور اليوم</button>' +
          '<button type="button" class="btn btn-ghost btn-sm" style="flex:1;justify-content:center;" data-jump-archive-day="' + esc(d.day) + '" data-jump-type="">📂 كل الملفات</button>' +
          '</div>' +
          '</div>'
        ).join('') +
        '</div></div>';
    }).join('');
  }

  function renderArchiveFiles() {
    const body = $('archiveTableBody');
    const gallery = $('archiveGalleryPane');
    const empty = $('archiveEmpty');
    if (!body || !empty || !gallery) return;

    syncArchiveViewTabsUi();

    const isLocalHost = Boolean(window.__TAURI__ && window.__TAURI__.core)
      || location.hostname === '127.0.0.1'
      || location.hostname === 'localhost';

    const sum = archiveSummary || {
      total_files: archiveFilesCache.length,
      total_bytes: 0,
      whatsapp_count: 0,
      sensitive_count: 0,
      images_count: 0,
      today_count: 0,
      top_device: '—',
      top_device_count: 0,
    };

    if ($('dlpKpiTotal')) $('dlpKpiTotal').textContent = Number(sum.total_files || 0).toLocaleString('en-US');
    if ($('dlpKpiSize')) $('dlpKpiSize').textContent = formatArchiveBytes(sum.total_bytes);
    if ($('dlpKpiSensitive')) $('dlpKpiSensitive').textContent = Number(sum.sensitive_count || 0).toLocaleString('en-US');
    if ($('dlpKpiToday')) $('dlpKpiToday').textContent = Number(sum.today_count || 0).toLocaleString('en-US');
    if ($('dlpKpiTopDevice')) $('dlpKpiTopDevice').textContent = sum.top_device || '—';
    if ($('dlpKpiTopCount')) $('dlpKpiTopCount').textContent = (sum.top_device_count || 0) + ' ملف';
    if ($('navArchiveCount')) $('navArchiveCount').textContent = sum.total_files || 0;
    if ($('archiveStatsText')) {
      $('archiveStatsText').textContent =
        (sum.total_files || 0) + ' ملف (' + (sum.images_count || 0) + ' صورة · ' + (sum.whatsapp_count || 0) + ' واتساب · ' + formatArchiveBytes(sum.total_bytes) + ')';
    }

    if ($('archiveDeviceFilter') && document.activeElement !== $('archiveDeviceFilter')) {
      const curDev = $('archiveDeviceFilter').value || '';
      $('archiveDeviceFilter').innerHTML = '<option value="">كل الأجهزة (' + archiveDevicesList.length + ')</option>' +
        archiveDevicesList.map((d) => '<option value="' + esc(d.name) + '"' + (d.name === curDev ? ' selected' : '') + '>' + esc(d.name) + ' (' + d.count + ')</option>').join('');
    }

    if ($('archiveResetFiltersBtn')) {
      $('archiveResetFiltersBtn').style.display = hasActiveArchiveFilters() ? '' : 'none';
    }

    const bounds = computeArchiveTimeBounds();
    const dayBanner = $('archiveActiveDayBanner');
    if (dayBanner) {
      if (bounds.singleDay) {
        dayBanner.style.display = 'flex';
        if ($('archiveActiveDayText')) {
          $('archiveActiveDayText').textContent = '📅 تتصفح الآن أرشيف يوم: ' + formatDayTitleAr(bounds.singleDay) + ' (' + archiveTotalMatching + ' ملف مطابق)';
        }
      } else {
        dayBanner.style.display = 'none';
      }
    }

    renderArchiveDaysPane();

    const pageSize = parseInt(($('archPageSizeSelect') && $('archPageSizeSelect').value) || '60', 10) || 60;
    const fromIdx = archiveTotalMatching ? ((archiveCurPage - 1) * pageSize + 1) : 0;
    const toIdx = Math.min(archiveTotalMatching, fromIdx + archiveFilesCache.length - 1);
    if ($('archiveMatchCounter')) {
      $('archiveMatchCounter').textContent = archiveViewMode === 'days'
        ? ('إجمالي الأيام النشطة: ' + archiveDailyIndex.length + ' يوم · إجمالي الملفات: ' + (sum.total_files || 0))
        : (archiveTotalMatching
          ? ('عرض ' + fromIdx + '–' + toIdx + ' من أصل ' + archiveTotalMatching.toLocaleString('en-US') + ' ملف مطابق')
          : '0 ملف مطابق');
    }

    const pagBar = $('archivePaginationBar');
    if (pagBar) {
      const showPag = archiveViewMode !== 'days' && archiveTotalMatching > 0;
      pagBar.style.display = showPag ? 'flex' : 'none';
      if ($('archPageInfo')) $('archPageInfo').textContent = 'صفحة ' + archiveCurPage + ' من ' + archiveTotalPages;
      if ($('archPageFirst')) $('archPageFirst').disabled = archiveCurPage <= 1;
      if ($('archPagePrev')) $('archPagePrev').disabled = archiveCurPage <= 1;
      if ($('archPageNext')) $('archPageNext').disabled = archiveCurPage >= archiveTotalPages;
      if ($('archPageLast')) $('archPageLast').disabled = archiveCurPage >= archiveTotalPages;
    }

    if (archiveViewMode === 'days') {
      empty.style.display = 'none';
      return;
    }

    if (!archiveFilesCache.length) {
      body.innerHTML = '';
      gallery.innerHTML = '';
      empty.style.display = 'block';
      return;
    }
    empty.style.display = 'none';

    // Render Photo Gallery Grid
    gallery.innerHTML = archiveFilesCache.map((f, idx) => {
      const cat = classifyArchiveExt(f.file_name);
      const isImg = cat === 'images';
      const inlineUrl = buildArchiveFileUrl(f.file_id, true);
      const dlUrl = buildArchiveFileUrl(f.file_id, false);
      const dt = formatArchiveExactDate(f.created_at);
      const ch = String(f.channel || 'whatsapp_web').toLowerCase();
      const chTag = ch.includes('whatsapp')
        ? '<span class="badge green" style="background:rgba(16,185,129,0.9);color:#fff;font-size:10.5px;">واتساب</span>'
        : '<span class="badge blue" style="background:rgba(37,99,235,0.9);color:#fff;font-size:10.5px;">ويب</span>';
      const extLabel = getFileExtUpper(f.file_name);
      const thumbInner = isImg
        ? '<img src="' + esc(inlineUrl) + '" alt="' + esc(f.file_name || '') + '" loading="lazy" decoding="async">'
        : '<div class="arch-doc-placeholder">' +
        '<div style="font-size:30px;">' + (cat === 'archives' ? '📦' : (extLabel === 'PDF' ? '📕' : '📄')) + '</div>' +
        '<span class="mono" style="background:rgba(255,255,255,0.14);padding:2px 8px;border-radius:6px;">' + esc(extLabel) + '</span>' +
        '</div>';
      const recip = f.recipient_name || f.page_url || '—';
      return '<div class="arch-photo-card">' +
        '<div class="arch-photo-thumb" data-arch-preview-idx="' + idx + '" title="اضغط للمعاينة المكبّرة">' +
        thumbInner +
        '<div class="arch-photo-overlay-top">' +
        chTag +
        '<span class="mono" style="background:rgba(15,23,42,0.78);color:#fff;padding:2px 7px;border-radius:6px;font-size:10.5px;font-weight:700;">' + esc(formatArchiveBytes(f.file_size)) + '</span>' +
        '</div>' +
        '</div>' +
        '<div class="arch-photo-body">' +
        '<div style="font-weight:800;font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;" title="' + esc(f.file_name || '') + '">' + esc(f.file_name || 'file.bin') + '</div>' +
        '<div class="mono" style="font-size:11px;color:var(--muted);">🗓 ' + esc(dt.date) + ' · ' + esc(dt.time) + '</div>' +
        '<div style="font-size:11.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">💻 <b>' + esc(f.device_name || f.device_id || '—') + '</b>' + (f.windows_user ? (' <span style="color:var(--muted);">(' + esc(f.windows_user) + ')</span>') : '') + '</div>' +
        '<div style="font-size:11.5px;color:var(--primary-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;" title="' + esc(recip + (f.recipient_phone ? (' ' + f.recipient_phone) : '')) + '">👤 ' + esc(recip) + (f.recipient_phone ? (' · <span class="mono" dir="ltr">' + esc(f.recipient_phone) + '</span>') : '') + '</div>' +
        '<div style="display:flex;gap:6px;margin-top:auto;padding-top:6px;">' +
        '<button type="button" class="btn btn-ghost btn-sm" style="flex:1;justify-content:center;padding:5px 8px;font-size:11.5px;" data-arch-preview-idx="' + idx + '">👁 معاينة</button>' +
        '<a class="btn btn-success btn-sm" style="flex:1;justify-content:center;padding:5px 8px;font-size:11.5px;text-decoration:none;" data-download-upload="' + esc(f.file_id || '') + '" data-file-name="' + esc(f.file_name || 'file') + '" href="' + esc(dlUrl) + '" target="_blank" rel="noreferrer" download="' + esc(f.file_name || 'file') + '">⬇ تحميل</a>' +
        '</div>' +
        '</div>' +
        '</div>';
    }).join('');

    // Render Detailed Table
    body.innerHTML = archiveFilesCache.map((f, idx) => {
      const cat = classifyArchiveExt(f.file_name);
      const isImg = cat === 'images';
      const inlineUrl = buildArchiveFileUrl(f.file_id, true);
      const dlUrl = buildArchiveFileUrl(f.file_id, false);
      const dt = formatArchiveExactDate(f.created_at);
      const ch = String(f.channel || 'whatsapp_web').toLowerCase();
      const chBadge = ch.includes('whatsapp')
        ? '<span class="badge green">واتساب</span>'
        : '<span class="badge">ويب</span>';
      const recipLine = esc(f.recipient_name || f.page_url || '—');
      const phoneLine = f.recipient_phone
        ? '<div class="mono" dir="ltr" style="font-size:11.5px;color:#2563eb;font-weight:700;">' + esc(f.recipient_phone) + '</div>'
        : '<div style="font-size:11px;color:#94a3b8;">بدون رقم ظاهر</div>';
      const shaShort = f.sha256 ? String(f.sha256).slice(0, 10) + '…' : '';
      const localBtn = (isLocalHost && f.stored_path)
        ? '<button class="btn btn-ghost btn-sm" type="button" data-open-archive-path="' + esc(f.stored_path) + '">📂</button>'
        : '';
      const miniThumb = isImg
        ? '<img class="arch-mini-thumb" src="' + esc(inlineUrl) + '" alt="" loading="lazy" decoding="async" data-arch-preview-idx="' + idx + '" title="اضغط لتكبير الصورة">'
        : '<div class="arch-mini-thumb" data-arch-preview-idx="' + idx + '" style="display:flex;align-items:center;justify-content:center;color:#fff;font-size:11px;font-weight:800;">' + esc(getFileExtUpper(f.file_name)) + '</div>';
      return '<tr>' +
        '<td style="white-space:nowrap;">' +
        '<div class="mono" style="font-weight:800;font-size:12px;">' + esc(dt.date) + '</div>' +
        '<div style="font-size:11px;color:var(--muted);">' + esc(dt.time) + ' · ' + esc(ago(f.created_at)) + '</div>' +
        '</td>' +
        '<td><div style="display:flex;align-items:center;gap:10px;">' +
        miniThumb +
        '<div style="min-width:0;">' +
        '<div style="font-weight:700;word-break:break-word;">' + esc(f.file_name || 'file.bin') + '</div>' +
        '<div style="font-size:11px;color:#94a3b8;margin-top:2px;">' +
        '<span class="mono">' + esc(formatArchiveBytes(f.file_size)) + '</span>' +
        (shaShort ? (' · <span class="badge green" style="font-size:10px;padding:1px 6px;" title="SHA-256: ' + esc(f.sha256) + '">✓ ' + esc(shaShort) + '</span>') : '') +
        '</div></div></div></td>' +
        '<td>' + chBadge + '</td>' +
        '<td><div><b>' + esc(f.device_name || f.device_id || '—') + '</b></div>' +
        (f.windows_user ? ('<div class="mono" style="font-size:11px;color:#94a3b8;">' + esc(f.windows_user) + '</div>') : '') +
        '</td>' +
        '<td><div><b>' + recipLine + '</b></div>' + phoneLine + '</td>' +
        '<td><div style="display:flex;gap:6px;flex-wrap:wrap;">' +
        '<button type="button" class="btn btn-ghost btn-sm" data-arch-preview-idx="' + idx + '">👁 معاينة</button>' +
        '<a class="btn btn-success btn-sm" data-download-upload="' + esc(f.file_id || '') + '" data-file-name="' + esc(f.file_name || 'file') + '" href="' + esc(dlUrl) + '" target="_blank" rel="noreferrer" download="' + esc(f.file_name || 'file') + '" style="text-decoration:none;">⬇ تحميل</a>' +
        localBtn +
        '</div></td>' +
        '</tr>';
    }).join('');
  }

  function openArchiveLightbox(idx) {
    if (idx < 0 || idx >= archiveFilesCache.length) return;
    archLbIndex = idx;
    archLbZoomed = false;
    const modal = $('archiveLightboxModal');
    if (!modal) return;
    const f = archiveFilesCache[idx];
    const dt = formatArchiveExactDate(f.created_at);
    const cat = classifyArchiveExt(f.file_name);
    const ext = getFileExtUpper(f.file_name);
    const inlineUrl = buildArchiveFileUrl(f.file_id, true);
    const dlUrl = buildArchiveFileUrl(f.file_id, false);

    if ($('archLbTitle')) $('archLbTitle').textContent = f.file_name || 'ملف مؤرشف';
    if ($('archLbMeta')) {
      const parts = [
        '🗓 ' + dt.date + ' ' + dt.time,
        '📦 ' + formatArchiveBytes(f.file_size),
        '💻 ' + (f.device_name || f.device_id || '—') + (f.windows_user ? (' (' + f.windows_user + ')') : ''),
        '👤 ' + (f.recipient_name || f.page_url || '—') + (f.recipient_phone ? (' · ' + f.recipient_phone) : ''),
      ];
      $('archLbMeta').textContent = parts.join('   |   ');
    }
    if ($('archLbCounter')) $('archLbCounter').textContent = (idx + 1) + ' / ' + archiveFilesCache.length;
    if ($('archLbPrev')) $('archLbPrev').disabled = idx <= 0;
    if ($('archLbNext')) $('archLbNext').disabled = idx >= archiveFilesCache.length - 1;
    if ($('archLbZoomBtn')) {
      $('archLbZoomBtn').style.display = cat === 'images' ? '' : 'none';
      $('archLbZoomBtn').textContent = '🔍 تكبير';
    }
    const dlBtn = $('archLbDownloadBtn');
    if (dlBtn) {
      dlBtn.href = dlUrl;
      dlBtn.setAttribute('download', f.file_name || 'file');
      dlBtn.dataset.downloadUpload = f.file_id || '';
      dlBtn.dataset.fileName = f.file_name || 'file';
    }

    const stage = $('archLbStage');
    if (stage) {
      if (cat === 'images') {
        stage.innerHTML = '<img id="archLbImg" src="' + esc(inlineUrl) + '" alt="' + esc(f.file_name || '') + '" style="max-width:100%;max-height:68vh;object-fit:contain;border-radius:8px;cursor:zoom-in;">';
      } else if (ext === 'PDF') {
        stage.innerHTML = '<iframe src="' + esc(inlineUrl) + '" style="width:100%;height:68vh;border:0;border-radius:8px;background:#fff;"></iframe>';
      } else {
        stage.innerHTML = '<div style="text-align:center;color:#e2e8f0;padding:40px 20px;">' +
          '<div style="font-size:52px;margin-bottom:12px;">' + (cat === 'archives' ? '📦' : '📄') + '</div>' +
          '<div style="font-weight:800;font-size:17px;margin-bottom:6px;">' + esc(f.file_name || '') + '</div>' +
          '<div style="font-size:13px;color:#94a3b8;margin-bottom:18px;">صيغة الملف (' + esc(ext) + ') · الحجم: ' + esc(formatArchiveBytes(f.file_size)) + '</div>' +
          (f.sha256 ? ('<div class="mono" style="font-size:11px;color:#64748b;margin-bottom:16px;">SHA-256: ' + esc(f.sha256) + '</div>') : '') +
          '<p style="font-size:13px;color:#cbd5e1;">اضغط «⬇ تحميل الأصل» بالأعلى لفتح النسخة الكاملة على جهازك.</p>' +
          '</div>';
      }
    }
    modal.style.display = 'flex';
    modal.classList.add('show');
  }

  function closeArchiveLightbox() {
    const modal = $('archiveLightboxModal');
    if (!modal) return;
    modal.classList.remove('show');
    modal.style.display = 'none';
    if ($('archLbStage')) $('archLbStage').innerHTML = '';
    archLbIndex = -1;
  }

  function toggleArchiveLightboxZoom() {
    const img = $('archLbImg');
    if (!img) return;
    archLbZoomed = !archLbZoomed;
    if (archLbZoomed) {
      img.style.maxWidth = 'none';
      img.style.maxHeight = 'none';
      img.style.width = '155%';
      img.style.cursor = 'zoom-out';
      if ($('archLbZoomBtn')) $('archLbZoomBtn').textContent = '🔍 تصغير';
    } else {
      img.style.maxWidth = '100%';
      img.style.maxHeight = '68vh';
      img.style.width = '';
      img.style.cursor = 'zoom-in';
      if ($('archLbZoomBtn')) $('archLbZoomBtn').textContent = '🔍 تكبير';
    }
  }

  function updateArchiveDiskBadge(freeBytes, totalBytes) {
    const badge = $('archiveDiskSpaceBadge');
    if (!badge) return;
    const free = Number(freeBytes || 0);
    const total = Number(totalBytes || 0);
    if (!total) {
      badge.style.display = 'none';
      return;
    }
    const freeGb = (free / (1024 * 1024 * 1024)).toFixed(1);
    const totalGb = (total / (1024 * 1024 * 1024)).toFixed(0);
    badge.style.display = 'inline-flex';
    badge.textContent = '💾 متاح بالقرص: ' + freeGb + ' GB من ' + totalGb + ' GB';
    if (free < 5 * 1024 * 1024 * 1024) badge.className = 'badge red';
    else if (free < 15 * 1024 * 1024 * 1024) badge.className = 'badge gold';
    else badge.className = 'badge green';
  }

  let archiveBusy = false;
  async function loadArchiveFiles(resetPage) {
    if (!api.getUploadedFiles || archiveBusy) return;
    if (resetPage === true) archiveCurPage = 1;
    archiveBusy = true;
    try {
      const r = await api.getUploadedFiles(buildArchiveQueryObject());
      archiveFilesCache = (r && Array.isArray(r.files)) ? r.files : [];
      archiveSummary = (r && r.summary) ? r.summary : null;
      archiveDevicesList = (r && Array.isArray(r.devices)) ? r.devices : [];
      archiveDailyIndex = (r && Array.isArray(r.daily_index)) ? r.daily_index : [];
      archiveTotalMatching = (r && typeof r.total_matching === 'number') ? r.total_matching : archiveFilesCache.length;
      archiveTotalPages = (r && r.total_pages) ? r.total_pages : 1;
      archiveCurPage = (r && r.page) ? r.page : archiveCurPage;

      if (r && r.archive_root) {
        if ($('archiveRootPath')) $('archiveRootPath').textContent = r.archive_root;
        if ($('archiveDirInput') && document.activeElement !== $('archiveDirInput')) {
          $('archiveDirInput').value = r.archive_root;
        }
      }
      if (r) updateArchiveDiskBadge(r.disk_free_bytes, r.disk_total_bytes);
      if (r && Array.isArray(r.drives)) {
        renderServerDriveButtons('archiveServerDrivesBar', 'archiveDirInput', 'IT-ELKHAWGA-Archive', r.drives);
      }
      if ($('toggleArchivePathBtn')) {
        $('toggleArchivePathBtn').style.display = hasSuperAdminAccess() ? '' : 'none';
      }
      if ($('browseArchiveDirBtn')) {
        $('browseArchiveDirBtn').style.display = (api.browseArchiveFolder && $('adminUpdateStatusBadge') && $('adminUpdateStatusBadge').textContent.includes('الرئيسي')) ? '' : 'none';
      }
    } catch (e) {
      archiveFilesCache = [];
    } finally {
      archiveBusy = false;
    }
    renderArchiveFiles();
  }

  async function fetchFilteredArchiveForExport() {
    try {
      const r = await api.getUploadedFiles(buildArchiveQueryObject(5000));
      return (r && Array.isArray(r.files)) ? r.files : archiveFilesCache;
    } catch (e) {
      return archiveFilesCache;
    }
  }

  if ($('toggleArchivePathBtn')) {
    $('toggleArchivePathBtn').addEventListener('click', () => {
      const card = $('archiveStorageCard');
      if (!card) return;
      const nextShow = card.style.display === 'none';
      card.style.display = nextShow ? 'block' : 'none';
      if (nextShow && $('archiveDirInput')) {
        if (!$('archiveDirInput').value && $('archiveRootPath')) {
          $('archiveDirInput').value = $('archiveRootPath').textContent || '';
        }
        $('archiveDirInput').focus();
      }
    });
  }
  if ($('browseArchiveDirBtn')) {
    $('browseArchiveDirBtn').addEventListener('click', async () => {
      if (!api.browseArchiveFolder) return;
      try {
        const r = await api.browseArchiveFolder();
        if (r && r.success && r.path && $('archiveDirInput')) {
          $('archiveDirInput').value = r.path;
        }
      } catch (e) {
        toast(e.message || 'تعذر فتح مستعرض المجلدات', 'error');
      }
    });
  }
  async function applyArchiveDirChange(pathStr) {
    if (!api.setArchiveDir) return;
    const moveExisting = Boolean($('moveExistingArchiveChk') && $('moveExistingArchiveChk').checked);
    const btn = $('saveArchiveDirBtn');
    const orig = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = '⏳ جارٍ التطبيق...'; }
    try {
      const r = await api.setArchiveDir(pathStr, moveExisting);
      if (r && r.success) {
        const movedMsg = r.moved_files ? (' (تم نقل ' + r.moved_files + ' ملف تلقائياً)') : '';
        toast('✓ تم تحديث مسار تخزين الأرشيف بنجاح' + movedMsg);
        if ($('archiveStorageCard')) $('archiveStorageCard').style.display = 'none';
        await loadArchiveFiles(false);
      } else {
        toast((r && r.error) || 'تعذر تغيير مسار التخزين', 'error');
      }
    } catch (e) {
      toast(e.message || 'تعذر تغيير مسار التخزين', 'error');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = orig; }
    }
  }
  if ($('saveArchiveDirBtn')) {
    $('saveArchiveDirBtn').addEventListener('click', () => {
      const target = (($('archiveDirInput') && $('archiveDirInput').value) || '').trim();
      if (!target) { toast('اكتب المسار الجديد أو اختره بالماوس أولاً', 'error'); return; }
      applyArchiveDirChange(target);
    });
  }
  if ($('resetArchiveDirBtn')) {
    $('resetArchiveDirBtn').addEventListener('click', () => {
      if (!confirm('إعادة مسار تخزين الأرشيف إلى المجلد الافتراضي (C:\\IT-ELKHAWGA-Archive)؟')) return;
      applyArchiveDirChange('');
    });
  }

  if ($('archiveViewTabs')) {
    $('archiveViewTabs').addEventListener('click', (e) => {
      const b = e.target.closest('[data-archive-view]');
      if (!b) return;
      archiveViewMode = b.dataset.archiveView;
      try { localStorage.setItem('ibp_archive_view_mode', archiveViewMode); } catch (_) { }
      renderArchiveFiles();
    });
  }

  if ($('refreshArchiveBtn')) $('refreshArchiveBtn').addEventListener('click', () => loadArchiveFiles(false));
  if ($('archiveChannelFilter')) $('archiveChannelFilter').addEventListener('change', () => loadArchiveFiles(true));
  if ($('archiveDateFilter')) {
    $('archiveDateFilter').addEventListener('change', () => {
      const val = $('archiveDateFilter').value;
      if (val !== 'custom') {
        if ($('archiveDateFrom')) $('archiveDateFrom').value = '';
        if ($('archiveDateTo')) $('archiveDateTo').value = '';
      }
      loadArchiveFiles(true);
    });
  }
  if ($('archiveDateFrom')) {
    $('archiveDateFrom').addEventListener('change', () => {
      if ($('archiveDateFilter')) $('archiveDateFilter').value = ($('archiveDateFrom').value || ($('archiveDateTo') && $('archiveDateTo').value)) ? 'custom' : '';
      loadArchiveFiles(true);
    });
  }
  if ($('archiveDateTo')) {
    $('archiveDateTo').addEventListener('change', () => {
      if ($('archiveDateFilter')) $('archiveDateFilter').value = ($('archiveDateTo').value || ($('archiveDateFrom') && $('archiveDateFrom').value)) ? 'custom' : '';
      loadArchiveFiles(true);
    });
  }
  if ($('archiveSameDayBtn')) {
    $('archiveSameDayBtn').addEventListener('click', () => {
      const fromEl = $('archiveDateFrom');
      const toEl = $('archiveDateTo');
      const chosen = (fromEl && fromEl.value) || (toEl && toEl.value) || toLocalYmd(new Date());
      if (fromEl) fromEl.value = chosen;
      if (toEl) toEl.value = chosen;
      if ($('archiveDateFilter')) $('archiveDateFilter').value = 'custom';
      loadArchiveFiles(true);
    });
  }
  if ($('archiveClearDayBtn')) {
    $('archiveClearDayBtn').addEventListener('click', () => {
      if ($('archiveDateFrom')) $('archiveDateFrom').value = '';
      if ($('archiveDateTo')) $('archiveDateTo').value = '';
      if ($('archiveDateFilter')) $('archiveDateFilter').value = '';
      loadArchiveFiles(true);
    });
  }
  if ($('archiveResetFiltersBtn')) {
    $('archiveResetFiltersBtn').addEventListener('click', () => {
      if ($('archiveDateFilter')) $('archiveDateFilter').value = '';
      if ($('archiveDateFrom')) $('archiveDateFrom').value = '';
      if ($('archiveDateTo')) $('archiveDateTo').value = '';
      if ($('archiveTypeFilter')) $('archiveTypeFilter').value = '';
      if ($('archiveDeviceFilter')) $('archiveDeviceFilter').value = '';
      if ($('archiveChannelFilter')) $('archiveChannelFilter').value = '';
      if ($('archiveSearchInput')) $('archiveSearchInput').value = '';
      loadArchiveFiles(true);
    });
  }
  if ($('archiveTypeFilter')) $('archiveTypeFilter').addEventListener('change', () => loadArchiveFiles(true));
  if ($('archiveDeviceFilter')) $('archiveDeviceFilter').addEventListener('change', () => loadArchiveFiles(true));
  if ($('archiveSearchInput')) {
    $('archiveSearchInput').addEventListener('input', () => {
      clearTimeout(archSearchTimer);
      archSearchTimer = setTimeout(() => loadArchiveFiles(true), 260);
    });
  }
  if ($('archPageSizeSelect')) $('archPageSizeSelect').addEventListener('change', () => loadArchiveFiles(true));
  if ($('archPageFirst')) $('archPageFirst').addEventListener('click', () => { if (archiveCurPage > 1) { archiveCurPage = 1; loadArchiveFiles(false); } });
  if ($('archPagePrev')) $('archPagePrev').addEventListener('click', () => { if (archiveCurPage > 1) { archiveCurPage--; loadArchiveFiles(false); } });
  if ($('archPageNext')) $('archPageNext').addEventListener('click', () => { if (archiveCurPage < archiveTotalPages) { archiveCurPage++; loadArchiveFiles(false); } });
  if ($('archPageLast')) $('archPageLast').addEventListener('click', () => { if (archiveCurPage < archiveTotalPages) { archiveCurPage = archiveTotalPages; loadArchiveFiles(false); } });

  if ($('archLbClose')) $('archLbClose').addEventListener('click', closeArchiveLightbox);
  if ($('archLbPrev')) $('archLbPrev').addEventListener('click', () => { if (archLbIndex > 0) openArchiveLightbox(archLbIndex - 1); });
  if ($('archLbNext')) $('archLbNext').addEventListener('click', () => { if (archLbIndex < archiveFilesCache.length - 1) openArchiveLightbox(archLbIndex + 1); });
  if ($('archLbZoomBtn')) $('archLbZoomBtn').addEventListener('click', toggleArchiveLightboxZoom);
  if ($('archiveLightboxModal')) {
    $('archiveLightboxModal').addEventListener('click', (e) => {
      if (e.target === $('archiveLightboxModal')) closeArchiveLightbox();
      else if (e.target && e.target.id === 'archLbImg') toggleArchiveLightboxZoom();
    });
  }
  document.addEventListener('keydown', (e) => {
    const modal = $('archiveLightboxModal');
    if (!modal || modal.style.display === 'none') return;
    if (e.key === 'Escape') closeArchiveLightbox();
    else if (e.key === 'ArrowLeft' && archLbIndex < archiveFilesCache.length - 1) openArchiveLightbox(archLbIndex + 1);
    else if (e.key === 'ArrowRight' && archLbIndex > 0) openArchiveLightbox(archLbIndex - 1);
  });

  document.addEventListener('click', (e) => {
    const dayBtn = e.target.closest('[data-jump-archive-day]');
    if (dayBtn) {
      const day = dayBtn.dataset.jumpArchiveDay || '';
      const jType = dayBtn.dataset.jumpType || '';
      if ($('archiveDateFrom')) $('archiveDateFrom').value = day;
      if ($('archiveDateTo')) $('archiveDateTo').value = day;
      if ($('archiveDateFilter')) $('archiveDateFilter').value = 'custom';
      if ($('archiveTypeFilter')) $('archiveTypeFilter').value = jType;
      archiveViewMode = jType === 'images' ? 'gallery' : 'table';
      try { localStorage.setItem('ibp_archive_view_mode', archiveViewMode); } catch (_) { }
      loadArchiveFiles(true);
      return;
    }
    const prevEl = e.target.closest('[data-arch-preview-idx]');
    if (prevEl) {
      const idx = parseInt(prevEl.dataset.archPreviewIdx, 10);
      if (!isNaN(idx)) openArchiveLightbox(idx);
    }
  });

  if ($('exportDlpCsvBtn')) {
    $('exportDlpCsvBtn').addEventListener('click', async () => {
      const list = await fetchFilteredArchiveForExport();
      if (!list.length) { toast('لا توجد ملفات مطابقة لتصديرها', 'error'); return; }
      const header = ['التاريخ والوقت', 'اسم الملف', 'الحجم', 'القناة', 'الجهاز', 'مستخدم الويندوز', 'المرسل إليه / الوجهة', 'رقم الهاتف', 'SHA-256', 'المسار على السيرفر'].map(csvCell).join(',');
      const rows = list.map((f) => [
        f.created_at ? new Date(f.created_at).toLocaleString('ar-EG') : '',
        f.file_name || '',
        formatArchiveBytes(f.file_size),
        String(f.channel || '').includes('whatsapp') ? 'واتساب ويب' : 'ويب',
        f.device_name || f.device_id || '',
        f.windows_user || '',
        f.recipient_name || f.page_url || '',
        f.recipient_phone || '',
        f.sha256 || '',
        f.stored_path || '',
      ].map(csvCell).join(','));
      const d = new Date().toISOString().slice(0, 10);
      await saveDownloadText([header].concat(rows).join('\r\n'), 'IT-ELKHAWGA-DLP-Report-' + d + '.csv', 'text/csv;charset=utf-8');
    });
  }
  if ($('exportDlpPrintBtn')) {
    $('exportDlpPrintBtn').addEventListener('click', async () => {
      const list = await fetchFilteredArchiveForExport();
      if (!list.length) { toast('لا توجد ملفات مطابقة لإنشاء التقرير', 'error'); return; }
      const nowStr = new Date().toLocaleString('ar-EG');
      const rowsHtml = list.map((f, idx) =>
        '<tr>' +
        '<td>' + (idx + 1) + '</td>' +
        '<td>' + esc(f.created_at ? new Date(f.created_at).toLocaleString('ar-EG') : '—') + '</td>' +
        '<td><b>' + esc(f.device_name || f.device_id || '—') + '</b><br><small>' + esc(f.windows_user || '') + '</small></td>' +
        '<td><b>' + esc(f.file_name || '') + '</b><br><small>' + esc(formatArchiveBytes(f.file_size)) + '</small></td>' +
        '<td>' + (String(f.channel || '').includes('whatsapp') ? 'واتساب ويب' : 'ويب') + '</td>' +
        '<td>' + esc(f.recipient_name || f.page_url || '—') + (f.recipient_phone ? ('<br><span dir="ltr">' + esc(f.recipient_phone) + '</span>') : '') + '</td>' +
        '<td style="font-family:monospace;font-size:10px;">' + esc((f.sha256 || '').slice(0, 16)) + '</td>' +
        '</tr>'
      ).join('');
      const reportHtml = '<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>تقرير حماية الملفات DLP - IT ELKHAWGA</title>' +
        '<style>body{font-family:Segoe UI,Tahoma,sans-serif;margin:28px;color:#0f172a}h1{margin:0 0 6px;font-size:22px;color:#0f4c81}.meta{color:#475569;font-size:13px;margin-bottom:18px}table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{border:1px solid #cbd5e1;padding:8px 10px;text-align:right;vertical-align:top}th{background:#f1f5f9;font-weight:800}@media print{.no-print{display:none}}</style></head><body>' +
        '<div class="no-print" style="margin-bottom:16px;"><button onclick="window.print()" style="padding:8px 18px;font-weight:700;cursor:pointer;">🖨 طباعة / حفظ كملف PDF</button></div>' +
        '<h1>IT ELKHAWGA — تقرير حماية الملفات والبيانات (DLP)</h1>' +
        '<div class="meta">تاريخ إصدار التقرير: ' + esc(nowStr) + ' · إجمالي السجلات بالتقرير: <b>' + list.length + '</b></div>' +
        '<table><thead><tr><th>#</th><th>التاريخ والوقت</th><th>الجهاز / المستخدم</th><th>الملف والحجم</th><th>القناة</th><th>المرسل إليه / الرقم</th><th>بصمة SHA-256</th></tr></thead><tbody>' + rowsHtml + '</tbody></table>' +
        '</body></html>';
      const d = new Date().toISOString().slice(0, 10);
      await saveDownloadText(reportHtml, 'IT-ELKHAWGA-DLP-Printable-' + d + '.html', 'text/html;charset=utf-8');
    });
  }
  if ($('openArchiveFolderBtn')) {
    $('openArchiveFolderBtn').addEventListener('click', async () => {
      try {
        const r = await api.openArchiveFolder(null);
        if (!r || r.success === false) {
          toast((r && r.error) || 'تعذر فتح مجلد الأرشيف', r && r.remote ? 'success' : 'error');
        }
      } catch (e) {
        toast(e.message || 'تعذر فتح مجلد الأرشيف', 'error');
      }
    });
  }
  document.addEventListener('click', async (e) => {
    const dlLink = e.target.closest('[data-download-upload]');
    if (dlLink && api.saveUploadedFile) {
      e.preventDefault();
      const fid = dlLink.dataset.downloadUpload || '';
      const fname = dlLink.dataset.fileName || '';
      toast('⬇ جارٍ تنزيل الملف الأصلي إلى مجلد Downloads...');
      try {
        const r = await api.saveUploadedFile(fid, fname);
        if (r && r.success) {
          toast('✓ تم حفظ الملف بنجاح في مجلد التنزيلات (Downloads)');
        } else {
          toast((r && r.error) || 'تعذر تحميل الملف الأصلي', 'error');
        }
      } catch (err) {
        toast(err.message || 'تعذر تحميل الملف الأصلي', 'error');
      }
      return;
    }
    if (dlLink && isAppleTouch) {
      e.preventDefault();
      const fid = dlLink.dataset.downloadUpload || '';
      if (fid) {
        const tokPart = authToken ? ('&token=' + encodeURIComponent(authToken)) : '';
        window.open(serverHttpBase + '/api/uploads/' + encodeURIComponent(fid) + '?inline=1' + tokPart, '_blank', 'noopener,noreferrer');
      }
      return;
    }
    const b = e.target.closest('[data-open-archive-path]');
    if (!b || !api.openArchiveFolder) return;
    try {
      const r = await api.openArchiveFolder(b.dataset.openArchivePath);
      if (!r || r.success === false) toast((r && r.error) || 'تعذر فتح موقع الملف', 'error');
    } catch (err) { toast(err.message || 'تعذر فتح موقع الملف', 'error'); }
  });

  let connTimer = null;
  let connBusy = false;
  async function refreshServerConnectionPill(manualClick) {
    const pill = $('adminServerConnPill');
    const txt = $('adminServerConnText');
    if (!pill || !txt || connBusy) return;
    connBusy = true;
    const t0 = performance.now();
    try {
      const info = api.checkServerConnection
        ? await api.checkServerConnection()
        : await api.getServerInfo();
      const rtt = Math.max(1, Math.round(performance.now() - t0));
      const relayOk = info && info.relay_connected !== undefined ? Boolean(info.relay_connected) : true;
      const isHost = Boolean(info && info.is_host_server);
      const lanOk = Boolean(info && Number(info.lan_port || info.port || 0) > 0);
      const pingMs = Number(info && info.relay_latency_ms) || rtt;

      if (relayOk) {
        pill.className = 'live-pill srv-conn ok';
        txt.textContent = isHost ? 'السيرفر الرئيسي متصل' : ('متصل بالسيرفر · ' + pingMs + 'ms');
        pill.title = isHost
          ? ('أنت تعمل على السيرفر الرئيسي مباشرة (LAN :' + (info.lan_port || 8787) + ' + Relay متاح)')
          : ('متصل بسيرفر الشركة بنجاح — زمن الاستجابة: ' + pingMs + 'ms');
        if (manualClick) toast('✓ متصل بالسيرفر بنجاح (' + pingMs + 'ms)');
      } else if (lanOk && isTauriRuntime) {
        pill.className = 'live-pill srv-conn warn';
        txt.textContent = 'متصل محلياً فقط (السحابي غير متاح)';
        pill.title = (info && info.error) || 'تعذر الوصول للسيرفر السحابي حالياً';
        if (manualClick) toast('⚠ البرنامج يعمل محلياً لكن تعذر الوصول للسيرفر السحابي: ' + ((info && info.error) || ''), 'error');
      } else {
        pill.className = 'live-pill srv-conn offline';
        txt.textContent = 'غير متصل بالسيرفر!';
        pill.title = (info && info.error) || 'انقطع الاتصال بالسيرفر';
        if (manualClick) toast('🔴 غير متصل بالسيرفر: ' + ((info && info.error) || 'تحقق من الإنترنت أو تشغيل السيرفر'), 'error');
      }
    } catch (err) {
      pill.className = 'live-pill srv-conn offline';
      txt.textContent = 'غير متصل بالسيرفر!';
      pill.title = 'انقطع الاتصال بالسيرفر — جاري إعادة المحاولة تلقائياً';
      if (manualClick) toast('🔴 تعذر الاتصال بالسيرفر حالياً — تأكد من الإنترنت أو حالة السيرفر الرئيسي', 'error');
    } finally {
      connBusy = false;
    }
  }
  if ($('adminServerConnPill')) {
    $('adminServerConnPill').addEventListener('click', () => refreshServerConnectionPill(true));
  }

  /* ---------- WhatsApp Bot Center ---------- */
  let waBotPollTimer = null;
  let waBotDirty = false;
  let waBotLoadedOnce = false;
  let waBotLastState = 'disconnected';

  async function callWaBotApi(shimName, rpcCmd, rpcArgs) {
    if (api && typeof api[shimName] === 'function') {
      if (shimName === 'saveWaBotConfig') return api.saveWaBotConfig(rpcArgs && rpcArgs.config);
      if (shimName === 'disconnectWaBot') return api.disconnectWaBot(Boolean(rpcArgs && rpcArgs.logout));
      return api[shimName]();
    }
    if (window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === 'function') {
      return window.__TAURI__.core.invoke(rpcCmd, rpcArgs || {});
    }
    const headers = { 'Content-Type': 'application/json' };
    const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
    if (tok) headers['Authorization'] = 'Bearer ' + tok;
    const resp = await fetch('/api/rpc', {
      method: 'POST',
      headers,
      body: JSON.stringify({ cmd: rpcCmd, args: rpcArgs || {} }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data.result;
  }

  function updateWaBotFeatureCountBadge() {
    const boxes = Array.from(document.querySelectorAll('input[data-wa-feat]'));
    const active = boxes.filter((b) => b.checked).length;
    const badge = $('waBotActiveFeatCount');
    if (badge) {
      badge.textContent = 'الخصائص المفعّلة: ' + active + ' من ' + (boxes.length || 13);
      badge.className = 'badge ' + (active > 0 ? 'green' : 'gray');
    }
  }

  function collectWaBotConfigFromUi() {
    const features = {};
    document.querySelectorAll('input[data-wa-feat]').forEach((el) => {
      const k = el.getAttribute('data-wa-feat');
      if (k) features[k] = Boolean(el.checked);
    });
    return {
      enabled: Boolean($('waBotEnabledToggle') && $('waBotEnabledToggle').checked),
      recipients: (($('waBotRecipientsInput') && $('waBotRecipientsInput').value) || '').trim(),
      max_file_mb: Math.max(1, Math.min(64, Number(($('waBotMaxMbInput') && $('waBotMaxMbInput').value) || 25) || 25)),
      custom_aliases: (($('waBotCustomAliasesInput') && $('waBotCustomAliasesInput').value) || '').trim(),
      features,
    };
  }

  function renderWaBotStatus(st, forceSyncForm) {
    if (!st || (!st.ok && !st.success)) return;
    const state = st.state || 'disconnected';
    waBotLastState = state;
    const badge = $('waBotStateBadge');
    const desc = $('waBotStateDesc');
    const navBadge = $('navWaBotBadge');
    const qrBox = $('waBotQrBox');
    const qrImg = $('waBotQrImg');
    const errBanner = $('waBotErrorBanner');
    const connectBtn = $('waBotConnectBtn');
    const testBtn = $('waBotTestBtn');
    const pauseBtn = $('waBotPauseBtn');
    const logoutBtn = $('waBotLogoutBtn');

    if (navBadge) {
      if (state === 'connected') {
        navBadge.style.display = '';
        navBadge.textContent = st.config && st.config.enabled ? 'نشط' : 'متصل';
        navBadge.style.background = st.config && st.config.enabled ? 'rgba(16,185,129,0.18)' : 'rgba(59,130,246,0.16)';
        navBadge.style.color = st.config && st.config.enabled ? '#10b981' : '#3b82f6';
      } else if (state === 'qr_ready') {
        navBadge.style.display = '';
        navBadge.textContent = 'QR';
        navBadge.style.background = 'rgba(245,158,11,0.18)';
        navBadge.style.color = '#f59e0b';
      } else {
        navBadge.style.display = 'none';
      }
    }

    if (badge) {
      if (state === 'connected') {
        badge.className = 'badge green';
        badge.textContent = '🟢 متصل' + (st.bot_phone ? (' (+' + st.bot_phone + ')') : '');
      } else if (state === 'qr_ready') {
        badge.className = 'badge amber';
        badge.textContent = '🟡 بانتظار مسح رمز QR';
      } else if (state === 'connecting') {
        badge.className = 'badge blue';
        badge.textContent = '🔄 جاري الاتصال بواتساب...';
      } else {
        badge.className = 'badge gray';
        badge.textContent = st.has_saved_session ? '⏸ متوقف مؤقتاً (الجلسة محفوظة)' : '⚪ غير مرتبط';
      }
    }

    if (desc) {
      if (state === 'connected') {
        desc.innerHTML = '✅ تم ربط هاتف البوت بنجاح' +
          (st.bot_name ? (' (<b>' + esc(st.bot_name) + '</b>)') : '') +
          '. اختر الخصائص التي تريد تفعيلها بالأسفل أو أرسل رسالة اختبار للتأكد من وصول التنبيهات لهاتفك.';
      } else if (state === 'qr_ready') {
        desc.innerHTML = '📱 امسح رمز <b>QR</b> الظاهر على اليسار من تطبيق واتساب على شريحة البوت (الأجهزة المرتبطة ⬅ ربط جهاز). يتم التحديث تلقائياً فور المسح.';
      } else if (state === 'connecting') {
        desc.innerHTML = '⏳ جاري تهيئة الاتصال المشفّر مع خوادم واتساب وتجهيز الجلسة...';
      } else {
        desc.innerHTML = 'اربط رقم شريحة البوت بمسح رمز <b>QR</b> مرة واحدة فقط، ثم شغّل أو أوقف كل خاصية على حدة بحرية كاملة.';
      }
    }

    if (qrBox && qrImg) {
      if (state === 'qr_ready' && st.qr_data_url) {
        qrImg.src = st.qr_data_url;
        qrBox.style.display = 'flex';
      } else {
        qrBox.style.display = 'none';
      }
    }

    if (errBanner) {
      if (st.last_error) {
        errBanner.textContent = '⚠ ' + st.last_error;
        errBanner.style.display = 'block';
      } else {
        errBanner.style.display = 'none';
      }
    }

    if (connectBtn) {
      connectBtn.style.display = state === 'connected' ? 'none' : '';
      connectBtn.textContent = st.has_saved_session && state === 'disconnected'
        ? '▶ استئناف اتصال البوت'
        : (state === 'qr_ready' ? '↻ توليد رمز QR جديد' : '🔗 ربط / توليد رمز QR');
    }
    if (testBtn) testBtn.style.display = state === 'connected' ? '' : 'none';
    if (pauseBtn) pauseBtn.style.display = (state === 'connected' || state === 'connecting' || state === 'qr_ready') ? '' : 'none';
    if (logoutBtn) logoutBtn.style.display = (state === 'connected' || st.has_saved_session) ? '' : 'none';

    if ((forceSyncForm || !waBotLoadedOnce || !waBotDirty) && st.config) {
      waBotLoadedOnce = true;
      const cfg = st.config;
      if ($('waBotEnabledToggle')) $('waBotEnabledToggle').checked = Boolean(cfg.enabled);
      if ($('waBotRecipientsInput')) $('waBotRecipientsInput').value = cfg.recipients || '';
      if ($('waBotMaxMbInput')) $('waBotMaxMbInput').value = cfg.max_file_mb || 25;
      if ($('waBotCustomAliasesInput')) $('waBotCustomAliasesInput').value = cfg.custom_aliases || '';
      const feats = cfg.features || {};
      document.querySelectorAll('input[data-wa-feat]').forEach((el) => {
        const k = el.getAttribute('data-wa-feat');
        el.checked = Boolean(k && feats[k]);
      });
      if (forceSyncForm) waBotDirty = false;
      updateWaBotFeatureCountBadge();
    }

    const logsEl = $('waBotLogsBox');
    if (logsEl && Array.isArray(st.logs)) {
      logsEl.textContent = st.logs.length
        ? st.logs.map((l) => '[' + (l.time || '') + '] ' + (l.text || '')).join('\n')
        : 'لا توجد أحداث مسجلة بعد.';
    }
  }

  async function loadWaBotStatus(forceSyncForm) {
    try {
      const st = await callWaBotApi('getWaBotStatus', 'get_wa_bot_status', {});
      renderWaBotStatus(st, Boolean(forceSyncForm));
    } catch (_) { }
  }

  function startWaBotPoll() {
    stopWaBotPoll();
    waBotPollTimer = setInterval(() => {
      if (document.hidden) return;
      const open = $('view-wabot') && $('view-wabot').classList.contains('active');
      if (!open) return;
      loadWaBotStatus(false);
    }, 2500);
  }

  function stopWaBotPoll() {
    if (waBotPollTimer) {
      clearInterval(waBotPollTimer);
      waBotPollTimer = null;
    }
  }

  async function saveWaBotSettings(showToastMsg = true) {
    const cfg = collectWaBotConfigFromUi();
    const res = await callWaBotApi('saveWaBotConfig', 'save_wa_bot_config', { config: cfg });
    if (res && (res.ok || res.success)) {
      waBotDirty = false;
      renderWaBotStatus(res, true);
      if (showToastMsg) toast('✓ تم حفظ إعدادات وخصائص بوت واتساب بنجاح');
      return true;
    }
    if (showToastMsg) toast((res && res.error) || 'تعذر حفظ إعدادات البوت', 'error');
    return false;
  }

  (function initWaBotUi() {
    document.querySelectorAll('input[data-wa-feat], #waBotEnabledToggle, #waBotRecipientsInput, #waBotMaxMbInput, #waBotCustomAliasesInput').forEach((el) => {
      el.addEventListener('change', () => {
        waBotDirty = true;
        updateWaBotFeatureCountBadge();
      });
      if ((el.tagName === 'INPUT' && el.type !== 'checkbox') || el.tagName === 'TEXTAREA') {
        el.addEventListener('input', () => { waBotDirty = true; });
      }
    });

    if ($('waBotSelectAllBtn')) {
      $('waBotSelectAllBtn').addEventListener('click', () => {
        document.querySelectorAll('input[data-wa-feat]').forEach((el) => { el.checked = true; });
        if ($('waBotEnabledToggle')) $('waBotEnabledToggle').checked = true;
        waBotDirty = true;
        updateWaBotFeatureCountBadge();
      });
    }

    if ($('waBotClearAllBtn')) {
      $('waBotClearAllBtn').addEventListener('click', () => {
        document.querySelectorAll('input[data-wa-feat]').forEach((el) => { el.checked = false; });
        waBotDirty = true;
        updateWaBotFeatureCountBadge();
      });
    }

    ['waBotSaveBtn', 'waBotSaveBtnBottom'].forEach((id) => {
      if ($(id)) {
        $(id).addEventListener('click', async () => {
          const btn = $(id);
          const orig = btn.innerHTML;
          btn.disabled = true;
          btn.innerHTML = '<span class="spinner"></span> جاري الحفظ...';
          try { await saveWaBotSettings(true); } finally { btn.disabled = false; btn.innerHTML = orig; }
        });
      }
    });

    if ($('waBotConnectBtn')) {
      $('waBotConnectBtn').addEventListener('click', async () => {
        const btn = $('waBotConnectBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري تجهيز QR...';
        try {
          if (waBotDirty) await saveWaBotSettings(false);
          const res = await callWaBotApi('connectWaBot', 'connect_wa_bot', {});
          if (res && (res.ok || res.success)) {
            renderWaBotStatus(res, false);
            startWaBotPoll();
            if (res.state === 'qr_ready') {
              toast('📱 تم توليد رمز QR — امسحه الآن من هاتف البوت');
            }
          } else {
            toast((res && res.error) || 'تعذر بدء ربط البوت', 'error');
          }
        } catch (e) {
          toast('خطأ: ' + (e.message || e), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    if ($('waBotPauseBtn')) {
      $('waBotPauseBtn').addEventListener('click', async () => {
        const res = await callWaBotApi('disconnectWaBot', 'disconnect_wa_bot', { logout: false });
        if (res && (res.ok || res.success)) {
          renderWaBotStatus(res, false);
          toast('تم إيقاف اتصال البوت مؤقتاً مع الاحتفاظ بالجلسة');
        } else {
          toast((res && res.error) || 'تعذر الإيقاف', 'error');
        }
      });
    }

    if ($('waBotLogoutBtn')) {
      $('waBotLogoutBtn').addEventListener('click', async () => {
        if (!window.confirm('هل تريد فك ربط رقم الهاتف الحالي نهائياً ومسح الجلسة لربط رقم جديد؟')) return;
        const res = await callWaBotApi('disconnectWaBot', 'disconnect_wa_bot', { logout: true });
        if (res && (res.ok || res.success)) {
          renderWaBotStatus(res, false);
          toast('تم فك ربط الرقم بنجاح — يمكنك مسح QR لرقم جديد');
        } else {
          toast((res && res.error) || 'تعذر فك الربط', 'error');
        }
      });
    }

    if ($('waBotTestBtn')) {
      $('waBotTestBtn').addEventListener('click', async () => {
        const btn = $('waBotTestBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري الإرسال...';
        try {
          if (waBotDirty) await saveWaBotSettings(false);
          const res = await callWaBotApi('sendWaBotTest', 'send_wa_bot_test', {});
          if (res && (res.ok || res.success)) {
            toast('✅ تم إرسال رسالة الاختبار إلى واتساب بنجاح!');
            loadWaBotStatus(false);
          } else {
            toast((res && res.error) || 'تعذر إرسال رسالة الاختبار', 'error');
          }
        } catch (e) {
          toast('تعذر الإرسال: ' + (e.message || e), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    if ($('waBotRefreshBtn')) {
      $('waBotRefreshBtn').addEventListener('click', () => loadWaBotStatus(true));
    }
  })();

  /* ---------- Dahua Next-Generation Enterprise Video Player (MediaMTX WebRTC + fMP4/MSE Zero-Transcode + HLS Fallback) ---------- */
  if (!localStorage.getItem('ibp_cctv_v547_clean')) {
    try {
      localStorage.setItem('ibp_cctv_v547_clean', '1');
      localStorage.removeItem('ibp_cctv_custom_layout');
      localStorage.setItem('ibp_cctv_grid_cols', '2');
    } catch (_) { }
  }
  let cctvDvrs = [];
  try {
    const cachedDvrsRaw = localStorage.getItem('ibp_cctv_dvrs_cache_v2');
    if (cachedDvrsRaw) {
      const parsedDvrs = JSON.parse(cachedDvrsRaw);
      if (Array.isArray(parsedDvrs) && parsedDvrs.length > 0) cctvDvrs = parsedDvrs;
    }
  } catch (_) {}
  let cctvSettings = { super_only: false, auto_hide_empty: true, favorites: [] };
  function normalizeSavedGridPreset(rawVal) {
    const n = Number(rawVal || 4) || 4;
    if (n === 1) return 1;
    if (n === 2 || n === 4) return 4;
    if (n === 3 || n === 9) return 9;
    if (n === 12) return 12;
    if (n === 16) return 16;
    if (n === 5 || n === 24 || n === 25) return 24;
    if (n >= 6) return 32;
    return 4;
  }
  let cctvGridPreset = normalizeSavedGridPreset(localStorage.getItem('ibp_cctv_grid_preset') || localStorage.getItem('ibp_cctv_grid_cols') || 4);
  let cctvGridCols = 2;
  let cctvSquareTileMode = localStorage.getItem('ibp_cctv_square_mode') !== '0';
  let cctvSelectedBranch = localStorage.getItem('ibp_cctv_selected_branch') || 'all';
  let cctvChannelPage = 0;
  let cctvLivePlaying = true;
  let cctvAutoTourTimer = null;
  let cctvStreamEpoch = 0;
  let cctvLastWallSwipeAt = 0;
  let cctvDetectedChannelNames = null;
  let cctvBridgeDevicesCache = [];
  let cctvEngineMode = localStorage.getItem('ibp_cctv_engine_mode') || 'nextgen'; // 'nextgen' | 'webrtc' | 'mse' | 'hls' | 'legacy'
  let cctvStreamQualityMode = 'sub'; // Always start multi-camera grids in ultra-fast Sub Stream SD (enlarging any camera automatically opens in Full HD 1080p!)
  try { localStorage.setItem('ibp_cctv_quality_mode', 'sub'); } catch (_) {}
  const isCctvTouchDevice = Boolean(
    typeof window !== 'undefined' && (
      ('ontouchstart' in window) ||
      (navigator && Number(navigator.maxTouchPoints || 0) > 0) ||
      (window.matchMedia && window.matchMedia('(pointer: coarse)').matches)
    )
  );
  const isAppleWebKitTouch = Boolean(
    isCctvTouchDevice && typeof navigator !== 'undefined' && (
      /iPad|iPhone|iPod/i.test(navigator.userAgent || '') ||
      (navigator.platform === 'MacIntel' && Number(navigator.maxTouchPoints || 0) > 1)
    )
  );
  if (isCctvTouchDevice && typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.classList.add('itk-touch-device');
  }
  function getCctvMediaSourceCtor() {
    if (typeof window === 'undefined') return null;
    return window.MediaSource || window.ManagedMediaSource || null;
  }
  function isCctvMseMimeSupported(mime) {
    const Ctor = getCctvMediaSourceCtor();
    if (!Ctor || typeof Ctor.isTypeSupported !== 'function') return false;
    try { return Boolean(Ctor.isTypeSupported(mime)); } catch (_) { return false; }
  }
  function prepareVideoForMse(vidEl) {
    if (!vidEl) return;
    try { vidEl.playsInline = true; } catch (_) {}
    try { vidEl.setAttribute('playsinline', ''); vidEl.setAttribute('webkit-playsinline', ''); } catch (_) {}
    // Required by Apple iPadOS 17/18 Safari ManagedMediaSource so 'sourceopen' fires immediately!
    try { vidEl.disableRemotePlayback = true; vidEl.setAttribute('disableremoteplayback', ''); } catch (_) {}
  }
  let cctvPseudoFsActive = false;
  function getNativeFullscreenEl() {
    return document.fullscreenElement || document.webkitFullscreenElement || null;
  }
  function isCctvAnyFullscreen() {
    return Boolean(getNativeFullscreenEl() || cctvPseudoFsActive);
  }
  async function exitAnyCctvFullscreen() {
    if (cctvPseudoFsActive) {
      cctvPseudoFsActive = false;
      document.documentElement.classList.remove('itk-cctv-fs-active');
      const stg = $('cctvTheaterStage');
      if (stg) stg.classList.remove('itk-pseudo-fs');
      document.dispatchEvent(new Event('itkfullscreenchange'));
    }
    const fsEl = getNativeFullscreenEl();
    if (fsEl) {
      if (typeof document.exitFullscreen === 'function') {
        await document.exitFullscreen().catch(() => {});
      } else if (typeof document.webkitExitFullscreen === 'function') {
        try { document.webkitExitFullscreen(); } catch (_) {}
      }
    }
  }
  async function toggleCrossPlatformCctvFullscreen(targetStageEl) {
    const stage = targetStageEl || $('cctvTheaterStage') || $('view-cameras');
    if (!stage) return;
    if (isCctvAnyFullscreen()) {
      await exitAnyCctvFullscreen();
      return;
    }
    const isStandalonePwa = Boolean(window.navigator && window.navigator.standalone);
    if (!isStandalonePwa) {
      try {
        if (typeof stage.requestFullscreen === 'function') {
          await stage.requestFullscreen();
          return;
        }
        if (typeof stage.webkitRequestFullscreen === 'function') {
          stage.webkitRequestFullscreen();
          if (getNativeFullscreenEl()) return;
        }
      } catch (_) {
        // Fall through to rock-solid CSS Theater Fullscreen on iPadOS / PWA!
      }
    }
    cctvPseudoFsActive = true;
    document.documentElement.classList.add('itk-cctv-fs-active');
    const mainStage = $('cctvTheaterStage') || stage;
    mainStage.classList.add('itk-pseudo-fs');
    document.dispatchEvent(new Event('itkfullscreenchange'));
  }
  let cctvBufferMode = localStorage.getItem('ibp_cctv_buffer_mode') || (isAppleWebKitTouch ? 'smooth3s' : 'realtime');
  let cctvAspectFitMode = localStorage.getItem('ibp_cctv_aspect_fit') || 'fill'; // 'fill' (Fill Screen 100%) | 'contain' (Fit to Screen 16:9)
  let cctvFocusedTileKey = ''; // dvrId:channel promoted to Main Stream HD when clicked in multi-cam grids
  const cctvTileStreamOverride = new Map(); // tileKey -> 'hd' | 'sd' per-camera manual override
  const cctvTileZoomState = new Map(); // tileKey -> { scale, x, y } for in-place mouse-wheel zoom on any tile
  const cctvTileFpsTracker = new Map(); // tileKey -> { count, lastSec, fps, kbps, bytesSec }
  const cctvActiveRecorders = new Map(); // tileKey -> { canvas, ctx, recorder, chunks, timer, startedAt, fileName }
  const cctvFrameVault = new Map(); // tileKey -> { src, at, transport, hd, fps } for 0ms instant first-frame paint
  const cctvActiveTilePlayers = new Map(); // tileKey -> { stop: () => void, kind: string, hd: boolean, videoEl: HTMLVideoElement }
  let cctvActiveWallMuxSession = null; // { stop: () => void } single-socket multiplexed stream for 2–36 multi-cam wall
  let cctvHdActivePlayer = null; // { stop: () => void, kind: string, hd: boolean }
  let cctvCustomLayoutOrder = []; // Array of tileKey ('dvrId:channel') saved by Drag & Drop / Save Layout
  try {
    const savedLayout = JSON.parse(localStorage.getItem('ibp_cctv_custom_layout') || 'null');
    if (savedLayout && Array.isArray(savedLayout.order)) {
      cctvCustomLayoutOrder = savedLayout.order;
    }
  } catch (_) { }
  let cctvDragSourceKey = '';
  let cctvHdTarget = null; // { dvrId, channel, tilesList, index, item, hdOverride }
  let cctvHdEpoch = 0;
  let cctvHdLastDataUrl = '';
  let cctvZoomScale = 1;
  let cctvPanX = 0;
  let cctvPanY = 0;
  let cctvDragging = false;
  let cctvDragStart = { x: 0, y: 0 };
  let cctvHudIdleTimer = null;
  let cctvHudVisible = true;
  let cctvWallFsIdleTimer = null;

  let cctvDirectRelayOrigin = null;
  if (typeof window !== 'undefined' && window.location && window.location.protocol === 'http:' && window.location.port === '8787') {
    const candidateRelay = 'http://' + window.location.hostname + ':8790';
    const probeCtrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const probeTimer = setTimeout(() => { try { if (probeCtrl) probeCtrl.abort(); } catch (_) { } }, 1200);
    fetch(candidateRelay + '/healthz', { method: 'GET', mode: 'cors', signal: probeCtrl ? probeCtrl.signal : undefined })
      .then((r) => {
        clearTimeout(probeTimer);
        if (r && r.ok) {
          cctvDirectRelayOrigin = candidateRelay;
        }
      })
      .catch(() => { clearTimeout(probeTimer); });
  }

  function resolveCctvRelayOrigin() {
    try {
      if (isNativeTauriOrigin) return 'http://127.0.0.1:8790';
      if (typeof window !== 'undefined' && window.location) {
        const loc = window.location;
        if (loc.port === '8790' || (loc.protocol === 'https:' && loc.hostname !== 'tauri.localhost')) {
          return loc.origin;
        }
        if (loc.port === '8787') {
          const h = (loc.hostname && loc.hostname !== 'tauri.localhost') ? loc.hostname : '127.0.0.1';
          return 'http://' + h + ':8790';
        }
      }
    } catch (_) {}
    return cctvDirectRelayOrigin || '';
  }

  // Dedicated Off-Main-Thread Stream Demuxer Worker (isolates network stream IO & binary framing from UI thread!)
  let cctvMuxWorkerBlobUrl = '';
  function spawnCctvMuxWorker() {
    if (typeof Worker === 'undefined' || typeof Blob === 'undefined') return null;
    try {
      if (!cctvMuxWorkerBlobUrl) {
        const workerCode = [
          'let ctrl = null;',
          'let slots = new Map();',
          'let flushTimer = null;',
          'function flushChunks() {',
          '  flushTimer = null;',
          '  if (!slots.size) return;',
          '  const batch = [];',
          '  const transfers = [];',
          '  for (const [slotIdx, arr] of slots.entries()) {',
          '    if (!arr.length) continue;',
          '    let total = 0;',
          '    for (let i = 0; i < arr.length; i++) total += arr[i].byteLength;',
          '    const merged = new Uint8Array(total);',
          '    let off = 0;',
          '    for (let i = 0; i < arr.length; i++) { merged.set(arr[i], off); off += arr[i].byteLength; }',
          '    arr.length = 0;',
          '    batch.push({ slotIdx, buf: merged.buffer });',
          '    transfers.push(merged.buffer);',
          '  }',
          '  if (batch.length) self.postMessage({ type: "chunks", batch }, transfers);',
          '}',
          'self.onmessage = async (ev) => {',
          '  const msg = ev.data || {};',
          '  if (msg.cmd === "stop") {',
          '    if (ctrl) { try { ctrl.abort(); } catch (_) {} ctrl = null; }',
          '    if (flushTimer) { clearTimeout(flushTimer); flushTimer = null; }',
          '    slots.clear();',
          '    self.close();',
          '    return;',
          '  }',
          '  if (msg.cmd === "start") {',
          '    ctrl = new AbortController();',
          '    const dec = new TextDecoder("utf-8");',
          '    try {',
          '      const hdrs = { "Content-Type": "application/json" };',
          '      if (msg.token) hdrs["Authorization"] = "Bearer " + msg.token;',
          '      const resp = await fetch(msg.url, { method: "POST", headers: hdrs, body: JSON.stringify(msg.body), signal: ctrl.signal });',
          '      if (!resp.ok || !resp.body) { self.postMessage({ type: "fatal", status: resp.status }); return; }',
          '      const reader = resp.body.getReader();',
          '      let acc = new Uint8Array(0);',
          '      while (true) {',
          '        const { done, value } = await reader.read();',
          '        if (done) break;',
          '        if (!value || !value.byteLength) continue;',
          '        if (acc.byteLength === 0) acc = value;',
          '        else { const m = new Uint8Array(acc.byteLength + value.byteLength); m.set(acc, 0); m.set(value, acc.byteLength); acc = m; }',
          '        let off = 0;',
          '        while (off + 6 <= acc.byteLength) {',
          '          const slotIdx = acc[off];',
          '          const pktType = acc[off + 1];',
          '          const len = ((acc[off + 2] << 24) >>> 0) + ((acc[off + 3] << 16) >>> 0) + ((acc[off + 4] << 8) >>> 0) + (acc[off + 5] >>> 0);',
          '          if (off + 6 + len > acc.byteLength) break;',
          '          if (slotIdx !== 0xff && pktType !== 0) {',
          '            const slice = acc.slice(off + 6, off + 6 + len);',
          '            if (pktType === 1) {',
          '              let meta = {}; try { meta = JSON.parse(dec.decode(slice)); } catch (_) {}',
          '              self.postMessage({ type: "meta", slotIdx, meta });',
          '            } else if (pktType === 2) {',
          '              let q = slots.get(slotIdx); if (!q) { q = []; slots.set(slotIdx, q); }',
          '              q.push(slice);',
          '              if (!flushTimer) flushTimer = setTimeout(flushChunks, 55);',
          '            } else if (pktType === 3) {',
          '              let err = {}; try { err = JSON.parse(dec.decode(slice)); } catch (_) {}',
          '              self.postMessage({ type: "slot_err", slotIdx, err });',
          '            }',
          '          }',
          '          off += 6 + len;',
          '        }',
          '        if (off > 0) acc = off === acc.byteLength ? new Uint8Array(0) : acc.slice(off);',
          '      }',
          '      flushChunks();',
          '      self.postMessage({ type: "ended" });',
          '    } catch (e) {',
          '      self.postMessage({ type: "fatal", error: String((e && e.message) || e) });',
          '    }',
          '  }',
          '};',
        ].join('\n');
        cctvMuxWorkerBlobUrl = URL.createObjectURL(new Blob([workerCode], { type: 'application/javascript' }));
      }
      return new Worker(cctvMuxWorkerBlobUrl);
    } catch (_) {
      return null;
    }
  }

  let cctvWebRtcAvailableState = 'unknown'; // 'unknown' | 'ok' | 'blocked'
  let cctvWebRtcCheckedAt = 0;
  const cctvTabSessionId = 'tab_' + Math.random().toString(36).slice(2, 10) + '_' + Date.now().toString(36);

  function buildCctvTileDomId(dvrId, channel) {
    const safeDvr = String(dvrId || '').replace(/[^A-Za-z0-9_-]/g, '_');
    return 'cctvTile_' + safeDvr + '_' + Number(channel || 1);
  }

  function destroyAllActiveTilePlayers() {
    if (cctvActiveWallMuxSession) {
      try { if (typeof cctvActiveWallMuxSession.stop === 'function') cctvActiveWallMuxSession.stop(); } catch (_) { }
      cctvActiveWallMuxSession = null;
    }
    for (const p of cctvActiveTilePlayers.values()) {
      try { if (p && typeof p.stop === 'function') p.stop(); } catch (_) { }
    }
    cctvActiveTilePlayers.clear();
    document.querySelectorAll('#cctvWallGrid img').forEach((imgEl) => {
      if (imgEl._cctvObjUrl) {
        try { URL.revokeObjectURL(imgEl._cctvObjUrl); } catch (_) { }
        imgEl._cctvObjUrl = '';
      }
    });
  }

  function destroyHdActivePlayer() {
    if (cctvHdActivePlayer) {
      try { if (typeof cctvHdActivePlayer.stop === 'function') cctvHdActivePlayer.stop(); } catch (_) { }
      cctvHdActivePlayer = null;
    }
    const hdImg = $('cctvHdImg');
    if (hdImg && hdImg._cctvObjUrl) {
      try { URL.revokeObjectURL(hdImg._cctvObjUrl); } catch (_) { }
      hdImg._cctvObjUrl = '';
    }
    const vid = $('cctvHdVideo');
    if (vid) {
      try { vid.pause(); } catch (_) { }
      try { vid.srcObject = null; } catch (_) { }
      try { vid.removeAttribute('src'); vid.load(); } catch (_) { }
      vid.style.display = 'none';
    }
  }

  function captureVideoElementDataUrl(videoEl, imgFallbackEl) {
    if (videoEl && videoEl.style.display !== 'none' && videoEl.readyState >= 2 && videoEl.videoWidth > 0) {
      try {
        const c = document.createElement('canvas');
        const rawW = videoEl.videoWidth;
        const rawH = videoEl.videoHeight;
        c.width = (rawW === 960 && rawH === 1080) ? 1920 : rawW;
        c.height = rawH;
        const ctx = c.getContext('2d');
        ctx.drawImage(videoEl, 0, 0, c.width, c.height);
        return c.toDataURL('image/jpeg', 0.94);
      } catch (_) { }
    }
    if (imgFallbackEl && imgFallbackEl.complete && imgFallbackEl.naturalWidth > 0) {
      try {
        const c = document.createElement('canvas');
        c.width = imgFallbackEl.naturalWidth;
        c.height = imgFallbackEl.naturalHeight;
        const ctx = c.getContext('2d');
        ctx.drawImage(imgFallbackEl, 0, 0, c.width, c.height);
        return c.toDataURL('image/jpeg', 0.94);
      } catch (_) { }
    }
    if (imgFallbackEl && imgFallbackEl.src && imgFallbackEl.src.startsWith('data:')) {
      return imgFallbackEl.src;
    }
    return '';
  }

  function setCctvHdHudVisible(visible) {
    cctvHudVisible = Boolean(visible);
    const topHud = $('cctvHdTopHud');
    const botHud = $('cctvHdBottomHud');
    const ptzPad = $('cctvPtzPad');
    const vp = $('cctvHdViewport');
    if (topHud) {
      topHud.style.opacity = cctvHudVisible ? '1' : '0';
      topHud.style.transform = cctvHudVisible ? 'translateY(0)' : 'translateY(-16px)';
      topHud.style.pointerEvents = cctvHudVisible ? 'auto' : 'none';
    }
    if (botHud) {
      botHud.style.opacity = cctvHudVisible ? '1' : '0';
      botHud.style.transform = cctvHudVisible ? 'translateY(0)' : 'translateY(16px)';
      botHud.style.pointerEvents = cctvHudVisible ? 'auto' : 'none';
    }
    if (ptzPad && ptzPad.style.display !== 'none') {
      ptzPad.style.opacity = '1';
      ptzPad.style.pointerEvents = 'auto';
    }
    if (vp) {
      vp.style.cursor = cctvHudVisible
        ? (cctvZoomScale > 1 ? (cctvDragging ? 'grabbing' : 'grab') : 'default')
        : 'none';
    }
  }

  function wakeCctvHdHud() {
    const modal = $('cctvHdModal');
    if (!modal || !modal.classList.contains('show')) return;
    if (!cctvHudVisible) {
      setCctvHdHudVisible(true);
    }
    if (cctvHudIdleTimer) clearTimeout(cctvHudIdleTimer);
    cctvHudIdleTimer = setTimeout(() => {
      const m = $('cctvHdModal');
      if (!m || !m.classList.contains('show')) return;
      const padOpen = Boolean($('cctvPtzPad') && $('cctvPtzPad').style.display !== 'none');
      if (padOpen || cctvTalkTarget) return;
      setCctvHdHudVisible(false);
    }, isCctvTouchDevice ? 6500 : 3200);
  }

  function setCctvWallFsHudVisible(visible) {
    const nativeFs = getNativeFullscreenEl();
    const isFs = Boolean((nativeFs && nativeFs.id === 'cctvTheaterStage') || cctvPseudoFsActive);
    const topCard = $('cctvTopControlCard');
    const wall = $('cctvWallGrid');
    if (!isFs) {
      if (topCard) topCard.style.display = '';
      document.querySelectorAll('.cctv-tile-hud').forEach((el) => {
        el.style.opacity = '1';
        el.style.pointerEvents = el.dataset.hudInteractive === '1' ? 'auto' : 'none';
      });
      if (wall) wall.style.cursor = '';
      return;
    }
    if (topCard) {
      topCard.style.display = visible ? '' : 'none';
    }
    if (wall) {
      wall.style.height = visible ? 'calc(100vh - 64px)' : '100vh';
      wall.style.minHeight = visible ? 'calc(100vh - 64px)' : '100vh';
      wall.style.cursor = visible ? 'pointer' : 'none';
    }
    document.querySelectorAll('.cctv-tile-hud').forEach((el) => {
      el.style.transition = 'opacity 0.32s ease';
      el.style.opacity = visible ? '1' : '0';
      if (el.dataset.hudInteractive === '1') {
        el.style.pointerEvents = visible ? 'auto' : 'none';
      }
    });
  }

  function wakeCctvWallFsHud() {
    const nativeFs = getNativeFullscreenEl();
    const isFs = Boolean((nativeFs && nativeFs.id === 'cctvTheaterStage') || cctvPseudoFsActive);
    if (!isFs) return;
    setCctvWallFsHudVisible(true);
    if (cctvWallFsIdleTimer) clearTimeout(cctvWallFsIdleTimer);
    cctvWallFsIdleTimer = setTimeout(() => {
      const curFs = getNativeFullscreenEl();
      const stillFs = Boolean((curFs && curFs.id === 'cctvTheaterStage') || cctvPseudoFsActive);
      if (stillFs) setCctvWallFsHudVisible(false);
    }, isCctvTouchDevice ? 6500 : 3200);
  }

  // Live Camera Audio state (`0% CPU` & `0 B/s` when muted)
  let cctvAudioTarget = null; // { dvrId, channel, label }
  let cctvAudioEpoch = 0;
  let cctvAudioCtx = null;
  let cctvAudioGain = null;
  let cctvAudioVolume = 1.35;
  let cctvAudioNextTime = 0;
  let cctvAudioLastAdtsTail = null; // { bytes: Uint8Array, count: number }
  const cctvAudioScanAttempted = new Set();

  // True whenever running inside the installed Tauri Desktop Admin app (`http://tauri.localhost` or `tauri://`)
  // so camera frames & clip downloads route through Rust -> Cloud Relay HTTPS instead of relative `/api/cctv/...`!
  const isNativeTauriOrigin = Boolean(
    window.__TAURI__ &&
    window.__TAURI__.core &&
    (location.hostname === 'tauri.localhost' || (location.protocol !== 'http:' && location.protocol !== 'https:'))
  );

  async function callCctvApi(shimName, rpcCmd, rpcArgs) {
    if (api && typeof api[shimName] === 'function') {
      if (shimName === 'cctvSaveDvr') return api.cctvSaveDvr(rpcArgs && rpcArgs.dvr);
      if (shimName === 'cctvDeleteDvr') return api.cctvDeleteDvr(rpcArgs && rpcArgs.id);
      if (shimName === 'cctvTestDvr') return api.cctvTestDvr(rpcArgs && rpcArgs.dvr);
      if (shimName === 'cctvScanLan') return api.cctvScanLan(rpcArgs && rpcArgs.bridgeDeviceId);
      if (shimName === 'cctvSetSettings') return api.cctvSetSettings(Boolean(rpcArgs && rpcArgs.superOnly));
      if (shimName === 'cctvGetFrameB64') return api.cctvGetFrameB64(rpcArgs.dvrId, rpcArgs.channel, rpcArgs.hd);
      if (shimName === 'cctvAction') return api.cctvAction(rpcArgs.action, rpcArgs.payload);
      return api[shimName]();
    }
    if (window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === 'function') {
      return window.__TAURI__.core.invoke(rpcCmd, rpcArgs || {});
    }
    const headers = { 'Content-Type': 'application/json' };
    const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
    if (tok) headers['Authorization'] = 'Bearer ' + tok;
    const resp = await fetch('/api/rpc', {
      method: 'POST',
      headers,
      body: JSON.stringify({ cmd: rpcCmd, args: rpcArgs || {} }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data.result;
  }

  function isChannelFav(dvrId, channel) {
    const favs = Array.isArray(cctvSettings.favorites) ? cctvSettings.favorites : [];
    return favs.some((f) => f.dvr_id === dvrId && Number(f.channel) === Number(channel));
  }

  async function toggleChannelFav(dvrId, channel) {
    const cur = Array.isArray(cctvSettings.favorites) ? cctvSettings.favorites.slice() : [];
    const idx = cur.findIndex((f) => f.dvr_id === dvrId && Number(f.channel) === Number(channel));
    const added = idx === -1;
    if (added) {
      cur.push({ dvr_id: dvrId, channel: Number(channel) });
    } else {
      cur.splice(idx, 1);
    }
    const res = await callCctvApi('cctvAction', 'cctv_action', {
      action: 'save_favorites',
      payload: { favorites: cur },
    });
    if (res && res.ok && res.settings) {
      cctvSettings = res.settings;
      syncCctvBranchAndPageSelectors();
      toast(added ? '⭐ تمت إضافة الكاميرا إلى شاشة الإدارة المفضّلة (VIP)' : 'تمت إزالة الكاميرا من المفضّلة');
      renderCctvWall();
    }
  }

  function applyCctvRoleVisibility() {
    const isSuper = hasSuperAdminAccess();
    const isViewer = String(currentAdminRole || '').toLowerCase() === 'viewer';
    const navItem = $('navCamerasItem');
    if (navItem) {
      navItem.style.display = (cctvSettings.super_only && !isSuper) ? 'none' : '';
    }
    const superWrap = $('cctvSuperOnlyWrap');
    if (superWrap) {
      superWrap.style.display = isSuper ? 'inline-flex' : 'none';
    }
    const superSw = $('cctvSuperOnlySwitch');
    if (superSw) {
      superSw.checked = Boolean(cctvSettings.super_only);
    }
    const autoHideSw = $('cctvAutoHideSwitch');
    if (autoHideSw) {
      autoHideSw.checked = cctvSettings.auto_hide_empty !== false;
    }
    const manageBtn = $('cctvManageToggleBtn');
    if (manageBtn) {
      manageBtn.style.display = isViewer ? 'none' : '';
    }
  }

  function buildCctvFrameUrl(dvrId, channel, hd) {
    const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
    const qs = new URLSearchParams({
      dvr_id: String(dvrId || ''),
      channel: String(channel || 1),
      hd: hd ? '1' : '0',
      _t: String(Date.now()) + '_' + Math.random().toString(36).slice(2, 6),
    });
    if (tok) qs.set('token', tok);
    return '/api/cctv/frame?' + qs.toString();
  }

  // Smart Auto-Skip & Auto-Restore state for No-Signal / Video-Loss CCTV Channels
  // Zero-Reload Architecture: never calls renderCctvWall() while streams are running so active cameras stay 100% steady!
  const cctvAutoSkippedChannels = new Map(); // `${dvrId}:${channel}` -> { dvrId, channel, branchName, camLabel, reason, at }
  let cctvSignalMonitorTimer = null;
  let cctvSignalProbeBusy = false;
  let cctvRenderedPageTiles = []; // Exact snapshot of pageTiles currently mounted in #cctvWallGrid DOM

  function hideSkippedTileInPlace(dvrId, channel) {
    const targetKey = String(dvrId || '') + ':' + Number(channel || 1);
    document.querySelectorAll('#cctvWallGrid .cctv-tile').forEach((tileEl) => {
      if (tileEl.getAttribute('data-tile-key') === targetKey) {
        tileEl.style.display = 'none';
      }
    });
  }

  let cctvNoSignalRelayoutTimer = null;

  function markCctvChannelNoSignal(dvrId, channel, reason) {
    if (cctvSettings.auto_hide_empty === false) return false;
    const dvr = cctvDvrs.find((d) => d.id === dvrId);
    if (!dvr) return false;
    const ch = Number(channel || 1);
    const totalCh = Math.max(1, Number(dvr.channels_count || 8));

    // Never hide all channels of a DVR if the whole branch router is offline
    let currentlySkippedForDvr = 0;
    for (let i = 1; i <= totalCh; i++) {
      if (i === ch) continue;
      if (isChannelSkipped(dvr, i)) currentlySkippedForDvr++;
    }
    if (currentlySkippedForDvr >= totalCh - 1 && totalCh > 1) {
      return false;
    }

    const key = dvr.id + ':' + ch;
    if (cctvFrameVault.has(key)) return false;
    // Never mark a channel as no-signal if it has already delivered a valid frame in this session!
    if (cctvFrameVault.has(key)) {
      return false;
    }

    const customTitle = (dvr.channel_names && dvr.channel_names[String(ch)]) || '';
    const camLabel = customTitle ? ('كاميرا ' + ch + ' · ' + customTitle) : ('كاميرا ' + ch);

    hideSkippedTileInPlace(dvr.id, ch);

    cctvAutoSkippedChannels.set(key, {
      dvrId: dvr.id,
      channel: ch,
      branchName: dvr.name || dvr.id,
      camLabel,
      reason: reason || 'لا توجد صورة حالياً',
      at: Date.now(),
    });
    if (!Array.isArray(dvr.dead_channels)) dvr.dead_channels = [];
    if (!dvr.dead_channels.includes(ch)) dvr.dead_channels.push(ch);

    renderCctvHealthBar();
    renderCctvBranchPillsBar();
    renderCctvVmsTreeSidebar();
    return true;
  }

  async function probeSkippedCctvChannelsNow(manualNotify) {
    if (cctvSignalProbeBusy) return;
    if (!cctvDvrs.length) return;
    const skippedMap = new Map();
    for (const [k, v] of cctvAutoSkippedChannels.entries()) {
      skippedMap.set(k, { dvr_id: v.dvrId, channel: v.channel });
    }
    for (const d of cctvDvrs) {
      if (Array.isArray(d.dead_channels)) {
        for (const ch of d.dead_channels) {
          const k = d.id + ':' + Number(ch);
          if (!skippedMap.has(k)) skippedMap.set(k, { dvr_id: d.id, channel: Number(ch) });
        }
      }
    }
    const skippedArr = Array.from(skippedMap.values());
    // When there are no skipped channels, do 0 network requests so live streaming is never touched!
    if (!skippedArr.length) {
      if (manualNotify) toast('✓ جميع الكاميرات المعروضة تعمل ولا توجد قنوات متخطاة');
      return;
    }

    cctvSignalProbeBusy = true;
    try {
      if (manualNotify) {
        toast('🔄 جاري فحص الكاميرات المتخطاة (' + skippedArr.length + ')...');
      }

      const res = await callCctvApi('cctvAction', 'cctv_action', {
        action: 'probe_channels_signal',
        payload: { skipped: skippedArr },
      });
      if (!res || !res.ok) return;

      let restoredAny = false;
      const restoredLabels = [];

      if (Array.isArray(res.restored) && res.restored.length > 0) {
        for (const r of res.restored) {
          const dvrId = String(r.dvr_id || '');
          const ch = Number(r.channel || 0);
          const key = dvrId + ':' + ch;
          const prevInfo = cctvAutoSkippedChannels.get(key);
          const dvr = cctvDvrs.find((d) => d.id === dvrId);
          if (cctvAutoSkippedChannels.delete(key)) restoredAny = true;
          if (dvr && Array.isArray(dvr.dead_channels)) {
            const idx = dvr.dead_channels.indexOf(ch);
            if (idx !== -1) {
              dvr.dead_channels.splice(idx, 1);
              restoredAny = true;
            }
          }
          const bName = (prevInfo && prevInfo.branchName) || (dvr && dvr.name) || dvrId;
          const cLbl = (prevInfo && prevInfo.camLabel) || ('كاميرا ' + ch);
          restoredLabels.push(bName + ' (' + cLbl + ')');
        }
      }

      renderCctvHealthBar();
      if (restoredLabels.length > 0) {
        toast('🎥 عادت الصورة وتم إرجاع: ' + restoredLabels.join(' ، '));
        const camOpen = $('view-cameras') && $('view-cameras').classList.contains('active');
        const hdOpen = $('cctvHdModal') && $('cctvHdModal').classList.contains('show');
        if (restoredAny && camOpen && !hdOpen) {
          renderCctvWall();
        }
      } else if (manualNotify) {
        toast('لا تزال الكاميرات المتخطاة بدون إشارة صورة حالياً');
      }
    } catch (_) {
    } finally {
      cctvSignalProbeBusy = false;
    }
  }

  function ensureCctvAutoSignalLoop() {
    // Disabled automatic 60s background probing so live camera streams never suffer DVR HTTP/RTSP contention.
  }

  function isChannelSkipped(dvr, ch) {
    const manualHidden = Array.isArray(dvr.hidden_channels) && dvr.hidden_channels.includes(Number(ch));
    if (manualHidden) return true;
    if (cctvSettings.auto_hide_empty !== false) {
      const deadArr = Array.isArray(dvr.dead_channels) ? dvr.dead_channels : [];
      if (deadArr.includes(Number(ch))) return true;
      if (cctvAutoSkippedChannels.has(dvr.id + ':' + Number(ch))) return true;
    }
    return false;
  }

  // Enterprise VMS 100-300+ Camera Management State (Smart Zones, Instant Search, Branch Tree & Fleet Matrix)
  let cctvActiveZone = 'all'; // 'all' | 'overview' | 'vip' | 'cashier' | 'entrance' | 'warehouse' | 'audio'
  let cctvQuickSearchQuery = '';
  let cctvTreeSidebarOpen = false;
  let cctvTreeShowChannels = false;
  let cctvFleetDrawerQuery = '';
  let cctvHealthBarExpanded = false;
  let cctvFilterStripCollapsed = localStorage.getItem('ibp_cctv_filters_collapsed') === '1';

  // Calculates optimal Columns x Rows so each channel box is SQUARE / compact (~1:1 to 5:4) on wide laptop screens!
  function computeSmartCctvGridLayout(tileCount) {
    const n = Math.max(1, Number(tileCount || cctvGridPreset || 4));
    const vpW = Math.max(360, window.innerWidth || 1366);
    const vpH = Math.max(420, window.innerHeight || 768);
    const isPortraitOrNarrow = vpW < 760;

    if (n <= 1) return { cols: 1, rows: 1 };
    if (isPortraitOrNarrow) {
      const c = n <= 4 ? 2 : 3;
      return { cols: c, rows: Math.ceil(n / c) };
    }

    if (cctvSquareTileMode) {
      // Wide laptop viewport (~2:1 area): more columns than rows so tiles become crisp SQUARES instead of wide 2:1 strips!
      if (n <= 2) return { cols: 2, rows: 1 };
      if (n <= 4) return { cols: 2, rows: 2 };
      if (n <= 6) return { cols: 3, rows: 2 };
      if (n <= 9) return (vpH < 800 && n >= 7) ? { cols: 4, rows: Math.ceil(n / 4) } : { cols: 3, rows: 3 };
      if (n <= 12) return { cols: 4, rows: Math.ceil(n / 4) }; // 4x3 = square-proportioned!
      if (n <= 16) return vpH < 820 ? { cols: 5, rows: Math.ceil(n / 5) } : { cols: 4, rows: 4 }; // 5x4 on short laptops!
      if (n <= 24) return { cols: 6, rows: Math.ceil(n / 6) }; // 6x4 = 24 crisp square tiles in only 4 rows!
      return { cols: 8, rows: Math.ceil(n / 8) }; // 8x4 = 32 pure 1:1 square tiles on 1 screen!
    }

    if (n <= 4) return { cols: 2, rows: Math.ceil(n / 2) };
    if (n <= 9) return { cols: 3, rows: Math.ceil(n / 3) };
    if (n <= 12) return { cols: 4, rows: Math.ceil(n / 4) };
    if (n <= 16) return { cols: 4, rows: Math.ceil(n / 4) };
    if (n <= 25) return { cols: 5, rows: Math.ceil(n / 5) };
    return { cols: 6, rows: Math.ceil(n / 6) };
  }

  function applyCctvWallGeometry(wallEl) {
    const wall = wallEl || $('cctvWallGrid');
    if (!wall) return;
    const tileCount = cctvRenderedPageTiles.length || wall.querySelectorAll('.cctv-tile').length || cctvGridPreset;
    const dims = computeSmartCctvGridLayout(tileCount);
    cctvGridCols = dims.cols;
    const rowsCount = Math.max(1, dims.rows);
    const isFs = isCctvAnyFullscreen();
    const vpH = Math.max(420, window.innerHeight || 768);
    const headerReservePx = isFs ? 46 : (cctvFilterStripCollapsed ? 92 : 134);
    const availH = Math.max(280, vpH - headerReservePx);
    const estRowH = (availH - (rowsCount * 5)) / rowsCount;

    wall.setAttribute('data-grid-cols', String(dims.cols));
    wall.style.gridTemplateColumns = 'repeat(' + dims.cols + ', minmax(0, 1fr))';
    wall.classList.remove('cctv-natural-16x9');

    const needScroll = estRowH < 92;
    wall.classList.toggle('cctv-scroll-square', needScroll);
    if (needScroll) {
      wall.style.gridTemplateRows = 'none';
      wall.style.gridAutoRows = 'auto';
      wall.style.overflowY = 'auto';
    } else {
      wall.style.gridTemplateRows = 'repeat(' + rowsCount + ', minmax(0, 1fr))';
      wall.style.gridAutoRows = '';
      wall.style.overflowY = 'hidden';
    }
    wall.style.height = isFs ? 'calc(100dvh - 46px)' : ('calc(100dvh - ' + headerReservePx + 'px)');
    wall.style.minHeight = isFs ? 'calc(100dvh - 46px)' : '320px';
  }
  const cctvTreeExpandedBranches = new Set();

  function dvrHasAnyZoneNamedChannel(dvr, regex) {
    const names = (dvr && dvr.channel_names) || {};
    for (const val of Object.values(names)) {
      if (regex.test(String(val || ''))) return true;
    }
    return false;
  }

  function matchesCctvSmartZone(dvr, ch, customTitle, zone) {
    const z = String(zone || 'all');
    if (z === 'all') return true;
    const chNum = Number(ch || 1);
    const titleStr = String(customTitle || '').trim();
    if (z === 'vip') return isChannelFav(dvr.id, chNum);
    if (z === 'audio') return hasChannelAudio(dvr, chNum);
    if (z === 'cashier') {
      const rx = /كاشير|خزن|حساب|مبيعات|مكتب|cash|pos|till|desk/i;
      if (rx.test(titleStr)) return true;
      return !dvrHasAnyZoneNamedChannel(dvr, rx) && chNum === 1;
    }
    if (z === 'entrance') {
      const rx = /مدخل|بواب|باب|واجه|شارع|خارج|استقبال|سلم|entran|door|gate|front|street/i;
      if (rx.test(titleStr)) return true;
      return !dvrHasAnyZoneNamedChannel(dvr, rx) && chNum === 2;
    }
    if (z === 'warehouse') {
      const rx = /مخزن|مستودع|صال|معرض|تحميل|توريد|رفوف|دور|store|ware|hall|floor|stock/i;
      if (rx.test(titleStr) || /مخزن|مستودع/i.test(String(dvr.name || ''))) return true;
      return !dvrHasAnyZoneNamedChannel(dvr, rx) && chNum === 3;
    }
    return true;
  }

  function matchesCctvQuickSearch(dvr, ch, customTitle, camLabel, query) {
    const q = String(query || '').trim().toLowerCase();
    if (!q) return true;
    const hay = (
      String(dvr.name || '') + ' ' +
      String(customTitle || '') + ' ' +
      String(camLabel || '') + ' ' +
      'كاميرا ' + ch + ' ك' + ch + ' ch' + ch
    ).toLowerCase();
    return hay.includes(q);
  }

  function getVisibleCctvTiles() {
    const enabledDvrs = cctvDvrs.filter((d) => d.enabled !== false);
    if (!enabledDvrs.length) return { allTiles: [], pageTiles: [], totalPages: 1 };
    const perPage = Math.max(1, Number(cctvGridPreset || 4));

    const filterTileByZoneAndSearch = (t) => {
      const customTitle = (t.dvr && t.dvr.channel_names && t.dvr.channel_names[String(t.channel)]) || '';
      if (!matchesCctvSmartZone(t.dvr, t.channel, customTitle, cctvActiveZone)) return false;
      if (!matchesCctvQuickSearch(t.dvr, t.channel, customTitle, t.camLabel, cctvQuickSearchQuery)) return false;
      return true;
    };

    if (cctvSelectedBranch === 'vip' || cctvActiveZone === 'vip') {
      const favs = Array.isArray(cctvSettings.favorites) ? cctvSettings.favorites : [];
      const tiles = [];
      for (const f of favs) {
        const d = enabledDvrs.find((x) => x.id === f.dvr_id);
        if (!d) continue;
        if (cctvSelectedBranch !== 'all' && cctvSelectedBranch !== 'vip' && d.id !== cctvSelectedBranch) continue;
        const ch = Number(f.channel || 1);
        const customTitle = (d.channel_names && d.channel_names[String(ch)]) || '';
        const item = {
          dvr: d,
          dvrId: d.id,
          channel: ch,
          branchName: d.name,
          camLabel: customTitle ? ('ك' + ch + ' · ' + customTitle) : ('كاميرا ' + ch),
        };
        if (matchesCctvQuickSearch(d, ch, customTitle, item.camLabel, cctvQuickSearchQuery)) {
          tiles.push(item);
        }
      }
      const totalPages = Math.max(1, Math.ceil(tiles.length / perPage));
      if (cctvChannelPage >= totalPages) cctvChannelPage = 0;
      const start = cctvChannelPage * perPage;
      return { allTiles: tiles, pageTiles: tiles.slice(start, start + perPage), totalPages };
    }

    if (cctvSelectedBranch === 'all') {
      const tiles = [];
      if (cctvActiveZone === 'overview') {
        // Executive Overview Mode («🏢 نظرة الفروع»): pick the primary 2 active cameras from each branch side-by-side!
        for (const d of enabledDvrs) {
          const totalCh = Math.max(1, Number(d.channels_count || 8));
          let pickedForBranch = 0;
          for (let ch = 1; ch <= totalCh && pickedForBranch < 2; ch++) {
            if (isChannelSkipped(d, ch)) continue;
            const customTitle = (d.channel_names && d.channel_names[String(ch)]) || '';
            const item = {
              dvr: d,
              dvrId: d.id,
              channel: ch,
              branchName: d.name,
              camLabel: customTitle ? ('ك' + ch + ' · ' + customTitle) : ('كاميرا ' + ch),
            };
            if (matchesCctvQuickSearch(d, ch, customTitle, item.camLabel, cctvQuickSearchQuery)) {
              tiles.push(item);
              pickedForBranch += 1;
            }
          }
        }
      } else {
        // Clean Logical Branch-by-Branch Ordering: keeps every branch's cameras grouped together in order (Ch 1..N)
        // and prevents hammering all 6 branch routers simultaneously on a single page!
        for (const d of enabledDvrs) {
          const totalCh = Math.max(1, Number(d.channels_count || 8));
          for (let ch = 1; ch <= totalCh && tiles.length < 512; ch++) {
            if (!isChannelSkipped(d, ch)) {
              const customTitle = (d.channel_names && d.channel_names[String(ch)]) || '';
              const item = {
                dvr: d,
                dvrId: d.id,
                channel: ch,
                branchName: d.name,
                camLabel: customTitle ? ('ك' + ch + ' · ' + customTitle) : ('كاميرا ' + ch),
              };
              if (filterTileByZoneAndSearch(item)) {
                tiles.push(item);
              }
            }
          }
        }
      }
      if (cctvCustomLayoutOrder.length > 0 && cctvActiveZone === 'all') {
        const orderMap = new Map(cctvCustomLayoutOrder.map((k, i) => [k, i]));
        tiles.sort((a, b) => {
          const ka = a.dvrId + ':' + a.channel;
          const kb = b.dvrId + ':' + b.channel;
          const ia = orderMap.has(ka) ? orderMap.get(ka) : 9999;
          const ib = orderMap.has(kb) ? orderMap.get(kb) : 9999;
          return ia - ib;
        });
      }
      const totalPages = Math.max(1, Math.ceil(tiles.length / perPage));
      if (cctvChannelPage >= totalPages) cctvChannelPage = 0;
      const start = cctvChannelPage * perPage;
      return { allTiles: tiles, pageTiles: tiles.slice(start, start + perPage), totalPages };
    }

    const dvr = enabledDvrs.find((d) => d.id === cctvSelectedBranch) || enabledDvrs[0];
    if (!dvr) return { allTiles: [], pageTiles: [], totalPages: 1 };
    const totalCh = Math.max(1, Number(dvr.channels_count || 8));
    const tiles = [];
    for (let ch = 1; ch <= totalCh; ch++) {
      if (isChannelSkipped(dvr, ch)) continue;
      const customTitle = (dvr.channel_names && dvr.channel_names[String(ch)]) || '';
      const item = {
        dvr,
        dvrId: dvr.id,
        channel: ch,
        branchName: dvr.name,
        camLabel: customTitle ? ('كاميرا ' + ch + ' · ' + customTitle) : ('كاميرا ' + ch),
      };
      if (filterTileByZoneAndSearch(item)) {
        tiles.push(item);
      }
    }
    if (cctvCustomLayoutOrder.length > 0) {
      const orderMap = new Map(cctvCustomLayoutOrder.map((k, i) => [k, i]));
      tiles.sort((a, b) => {
        const ka = a.dvrId + ':' + a.channel;
        const kb = b.dvrId + ':' + b.channel;
        const ia = orderMap.has(ka) ? orderMap.get(ka) : 9999;
        const ib = orderMap.has(kb) ? orderMap.get(kb) : 9999;
        return ia - ib;
      });
    }
    const totalPages = Math.max(1, Math.ceil(tiles.length / perPage));
    if (cctvChannelPage >= totalPages) cctvChannelPage = 0;
    const start = cctvChannelPage * perPage;
    return { allTiles: tiles, pageTiles: tiles.slice(start, start + perPage), totalPages };
  }

  function renderCctvVmsTreeSidebar() {
    const enabledDvrs = cctvDvrs.filter((d) => d.enabled !== false);
    let totalAllChannels = 0;
    let totalActiveChannels = 0;
    enabledDvrs.forEach((d) => {
      const cnt = Math.max(1, Number(d.channels_count || 8));
      totalAllChannels += cnt;
      for (let c = 1; c <= cnt; c++) {
        if (!isChannelSkipped(d, c)) totalActiveChannels++;
      }
    });

    const summaryBadge = $('cctvFleetSummaryBadge');
    if (summaryBadge) {
      summaryBadge.textContent = '🏢 ' + enabledDvrs.length + ' فرع · 🎥 ' + totalActiveChannels + '/' + totalAllChannels + ' كاميرا نشطة';
    }

    const sidebar = $('cctvVmsTreeSidebar');
    const toggleBtn = $('cctvTreeToggleBtn');
    const isFs = isCctvAnyFullscreen();
    if (sidebar) {
      sidebar.style.display = (!isFs && cctvTreeSidebarOpen && enabledDvrs.length > 0) ? 'flex' : 'none';
    }
    if (toggleBtn) {
      const selDvrObj = enabledDvrs.find((x) => x.id === cctvSelectedBranch);
      let activeLabel = '🏢 كل الفروع (' + enabledDvrs.length + ' جهاز · ' + totalActiveChannels + ' كاميرا)';
      if (cctvSelectedBranch === 'vip') {
        activeLabel = '⭐ شاشة المفضلة VIP';
      } else if (selDvrObj) {
        const idxD = enabledDvrs.indexOf(selDvrObj) + 1;
        let selAct = 0;
        const cMax = Math.max(1, Number(selDvrObj.channels_count || 8));
        for (let c = 1; c <= cMax; c++) { if (!isChannelSkipped(selDvrObj, c)) selAct++; }
        activeLabel = '🏢 [' + idxD + '/' + enabledDvrs.length + '] ' + selDvrObj.name + ' (' + selAct + ' كاميرا)';
      }
      toggleBtn.textContent = activeLabel + ' ' + (cctvTreeSidebarOpen ? '▴' : '▾');
    }
    const expBtn = $('cctvTreeExpandAllBtn');
    if (expBtn) {
      expBtn.textContent = cctvTreeShowChannels ? '📁 طي القنوات (عرض مضغوط لـ 30+ جهاز)' : '📂 إظهار القنوات الفردية';
    }

    const listEl = $('cctvVmsTreeList');
    if (!listEl) return;
    if (!enabledDvrs.length) {
      listEl.innerHTML = '<div class="empty" style="padding:12px;font-size:12px;">لا توجد فروع مضافة بعد</div>';
      return;
    }

    const q = String(cctvFleetDrawerQuery || cctvQuickSearchQuery || '').trim().toLowerCase();
    const showChGrid = Boolean(cctvTreeShowChannels || q);
    const htmlParts = [];

    enabledDvrs.forEach((d, dIdx) => {
      const totalCh = Math.max(1, Number(d.channels_count || 8));
      let activeChCount = 0;
      const camCells = [];
      for (let ch = 1; ch <= totalCh; ch++) {
        const skipped = isChannelSkipped(d, ch);
        if (!skipped) activeChCount++;
        if (!showChGrid && !cctvTreeExpandedBranches.has(d.id)) continue;
        const customTitle = (d.channel_names && d.channel_names[String(ch)]) || '';
        const lbl = customTitle ? ('ك' + ch + ' · ' + customTitle) : ('كاميرا ' + ch);
        if (q && !matchesCctvQuickSearch(d, ch, customTitle, lbl, q)) continue;
        const hasMic = hasChannelAudio(d, ch);
        const fav = isChannelFav(d.id, ch);
        const dotClr = skipped ? '#64748b' : '#10b981';
        const cellBg = skipped ? 'rgba(15,23,42,0.45)' : 'rgba(30,41,59,0.92)';
        const cellBdr = fav
          ? '1px solid rgba(251,191,36,0.55)'
          : (skipped ? '1px solid rgba(148,163,184,0.12)' : '1px solid rgba(56,189,248,0.24)');
        const shortSub = customTitle ? esc(customTitle) : (skipped ? 'فارغ' : ('ك ' + ch));
        camCells.push(
          '<div data-tree-cam-open="' + esc(d.id) + ':' + ch + '" ' +
          'style="position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;padding:4px 3px;border-radius:7px;background:' + cellBg + ';border:' + cellBdr + ';cursor:pointer;user-select:none;' + (skipped ? 'opacity:0.48;' : '') + '" ' +
          'title="' + esc(d.name + ' · ' + lbl) + '">' +
          '<div style="display:flex;align-items:center;gap:3px;font-size:11px;font-weight:800;color:#f8fafc;line-height:1.1;">' +
          '<span style="width:6px;height:6px;border-radius:50%;background:' + dotClr + ';flex-shrink:0;"></span>' +
          '<span>' + ch + '</span>' +
          (hasMic ? '<span style="font-size:9px;">🎙️</span>' : '') +
          '</div>' +
          '<span style="font-size:9px;color:' + (customTitle ? '#38bdf8' : '#94a3b8') + ';max-width:100%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding:0 2px;line-height:1.1;">' + shortSub + '</span>' +
          '<button type="button" data-tree-cam-fav="' + esc(d.id) + ':' + ch + '" style="position:absolute;top:1px;left:2px;background:none;border:none;padding:0;font-size:9px;line-height:1;cursor:pointer;color:' + (fav ? '#fbbf24' : 'rgba(148,163,184,0.45)') + ';">' + (fav ? '★' : '☆') + '</button>' +
          '</div>'
        );
      }

      if (q && String(d.name || '').toLowerCase().indexOf(q) === -1 && camCells.length === 0) return;
      const isSelectedBranch = cctvSelectedBranch === d.id;
      const isBranchExpanded = showChGrid || cctvTreeExpandedBranches.has(d.id);
      const bdr = isSelectedBranch ? '1.5px solid #34d399' : '1px solid rgba(148,163,184,0.22)';
      const bg = isSelectedBranch ? 'rgba(16,185,129,0.15)' : 'rgba(15,23,42,0.86)';

      htmlParts.push(
        '<div style="display:flex;flex-direction:column;border-radius:10px;border:' + bdr + ';background:' + bg + ';padding:7px 9px;gap:6px;">' +
        '<div style="display:flex;align-items:center;justify-content:space-between;gap:5px;">' +
        '<div data-tree-watch="' + esc(d.id) + '" style="display:flex;align-items:center;gap:6px;min-width:0;flex:1;cursor:pointer;padding:3px 4px;border-radius:6px;" title="اضغط لفتح كاميرات ' + esc(d.name) + '">' +
        '<span style="width:8px;height:8px;border-radius:50%;background:' + (activeChCount > 0 ? '#10b981' : '#ef4444') + ';box-shadow:' + (activeChCount > 0 ? '0 0 7px #10b981' : 'none') + ';flex-shrink:0;"></span>' +
        '<span style="font-size:10.5px;color:#94a3b8;font-weight:700;flex-shrink:0;">#' + (dIdx + 1) + '</span>' +
        '<strong style="font-size:12.5px;color:#f8fafc;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">' + esc(d.name) + '</strong>' +
        '</div>' +
        '<div style="display:flex;align-items:center;gap:4px;flex-shrink:0;">' +
        '<span class="badge ' + (activeChCount > 0 ? 'green' : 'gray') + '" style="font-size:10px;padding:1px 6px;">' + activeChCount + '/' + totalCh + '</span>' +
        '<button type="button" data-tree-branch="' + esc(d.id) + '" style="padding:2px 6px;border-radius:6px;border:1px solid rgba(148,163,184,0.25);background:rgba(2,6,23,0.6);color:#cbd5e1;font-size:10px;cursor:pointer;" title="إظهار/إخفاء قنوات هذا الجهاز">' + (isBranchExpanded ? '▴' : '▾') + '</button>' +
        '</div>' +
        '</div>' +
        (isBranchExpanded && camCells.length > 0
          ? ('<div style="display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:4px;padding-top:4px;border-top:1px solid rgba(148,163,184,0.12);">' + camCells.join('') + '</div>')
          : '') +
        '</div>'
      );
    });

    listEl.innerHTML = htmlParts.length
      ? htmlParts.join('')
      : '<div class="empty" style="padding:14px;font-size:12px;grid-column:1/-1;">لا توجد كاميرات تطابق البحث</div>';
  }

  function renderCctvFleetMatrixPanel() {
    const body = $('cctvFleetMatrixBody');
    if (!body) return;
    if (!cctvDvrs.length) {
      body.innerHTML = '<div class="empty">لا توجد أجهزة DVR مضافة بعد</div>';
      return;
    }
    const rowsHtml = cctvDvrs.map((d) => {
      const totalCh = Math.max(1, Number(d.channels_count || 8));
      let activeCh = 0;
      let skippedCh = 0;
      for (let c = 1; c <= totalCh; c++) {
        if (isChannelSkipped(d, c)) skippedCh++;
        else activeCh++;
      }
      const h = d.health || {};
      let hddBadge = '<span class="badge gray">لم يُفحص بعد</span>';
      if (h.hdd_status === 'ok') {
        const sp = h.total_gb > 0 ? (' (' + h.free_gb + 'GB متاح من ' + h.total_gb + 'GB)') : '';
        hddBadge = '<span class="badge green">🟢 سليم' + esc(sp) + '</span>';
      } else if (h.hdd_status === 'error') {
        hddBadge = '<span class="badge red">🚨 عطل هارد!</span>';
      } else if (h.hdd_status === 'missing') {
        hddBadge = '<span class="badge amber">⚠️ بدون هارد</span>';
      }
      const modeLbl = d.connection_mode === 'router'
        ? ('🌐 راوتر مباشر (' + esc((d.router_host || d.host) + ':' + (d.router_http_port || 8085)) + ')')
        : (d.connection_mode === 'bridge' ? '🌉 جسر فرع' : '🖧 شبكة محلية');
      const micCount = Array.isArray(d.audio_channels) ? d.audio_channels.length : 0;
      return (
        '<tr style="border-bottom:1px solid var(--border);font-size:12.5px;">' +
        '<td style="padding:8px 10px;font-weight:800;">🏢 ' + esc(d.name) + '</td>' +
        '<td style="padding:8px 10px;" class="mono" dir="ltr">' + modeLbl + '</td>' +
        '<td style="padding:8px 10px;"><span class="badge green">' + activeCh + ' نشطة</span>' + (skippedCh > 0 ? (' <span class="badge amber">' + skippedCh + ' بلا صورة</span>') : '') + ' <span class="hint">من ' + totalCh + '</span></td>' +
        '<td style="padding:8px 10px;">' + (micCount > 0 ? ('<span class="badge blue">🎙️ ' + micCount + ' بصوت</span>') : '<span class="hint">—</span>') + '</td>' +
        '<td style="padding:8px 10px;">' + hddBadge + '</td>' +
        '<td style="padding:8px 10px;display:flex;gap:5px;flex-wrap:wrap;">' +
        '<button type="button" class="btn btn-primary btn-sm" data-tree-watch="' + esc(d.id) + '" style="padding:2px 8px;font-size:11px;">👁 عرض الفرع</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-pullnames="' + esc(d.id) + '" style="padding:2px 8px;font-size:11px;">🏷️ سحب الأسماء</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-edit="' + esc(d.id) + '" style="padding:2px 8px;font-size:11px;">✏ إعدادات</button>' +
        '</td>' +
        '</tr>'
      );
    }).join('');

    body.innerHTML =
      '<table style="width:100%;border-collapse:collapse;text-align:right;">' +
      '<thead>' +
      '<tr style="border-bottom:2px solid var(--border);font-size:12px;color:var(--muted);">' +
      '<th style="padding:7px 10px;">الفرع / المخزن</th>' +
      '<th style="padding:7px 10px;">اتصال الراوتر / الشبكة</th>' +
      '<th style="padding:7px 10px;">الكاميرات النشطة</th>' +
      '<th style="padding:7px 10px;">الصوت</th>' +
      '<th style="padding:7px 10px;">حالة هارد التسجيل (HDD)</th>' +
      '<th style="padding:7px 10px;">إجراءات سريعة</th>' +
      '</tr>' +
      '</thead>' +
      '<tbody>' + rowsHtml + '</tbody>' +
      '</table>';
  }

  function stopCctvAutoTour() {
    if (cctvAutoTourTimer) {
      clearInterval(cctvAutoTourTimer);
      cctvAutoTourTimer = null;
    }
    const btn = $('cctvAutoTourBtn');
    if (btn) {
      btn.className = 'btn btn-ghost btn-sm';
      btn.textContent = '🔄 دوران';
    }
  }

  function toggleCctvAutoTour() {
    if (cctvAutoTourTimer) {
      stopCctvAutoTour();
      toast('تم إيقاف الدوران التلقائي');
      return;
    }
    const btn = $('cctvAutoTourBtn');
    if (btn) {
      btn.className = 'btn btn-primary btn-sm';
      btn.textContent = '🔄 يدور الآن (12ث)';
    }
    toast('🔄 تم تشغيل وضع الدوران التلقائي لغرفة العمليات (يقلب كل 12 ثانية)');
    cctvAutoTourTimer = setInterval(() => {
      if (document.hidden) return;
      const open = $('view-cameras') && $('view-cameras').classList.contains('active');
      if (!open) { stopCctvAutoTour(); return; }
      const computed = getVisibleCctvTiles();
      const totalPages = computed.totalPages || 1;
      if (totalPages > 1) {
        cctvChannelPage = (cctvChannelPage + 1) % totalPages;
        renderCctvWall();
      } else if (cctvDvrs.length > 1) {
        const ids = ['all'].concat(cctvDvrs.map((d) => d.id));
        const curIdx = ids.indexOf(cctvSelectedBranch);
        cctvSelectedBranch = ids[(curIdx + 1) % ids.length];
        cctvChannelPage = 0;
        if ($('cctvBranchSelect')) $('cctvBranchSelect').value = cctvSelectedBranch;
        renderCctvWall();
      }
    }, 12000);
  }

  function stopCctvWall() {
    cctvStreamEpoch += 1;
    destroyAllActiveTilePlayers();
    destroyHdActivePlayer();
    stopCctvAutoTour();
    stopCctvTalk(true);
    stopCctvAudio(true);
    closeCctvHdModal();
    callCctvApi('cctvAction', 'cctv_action', { action: 'stop_wall_streams', payload: {} }).catch(() => { });
  }

  function hasChannelAudio(dvr, channel) {
    if (!dvr || !Array.isArray(dvr.audio_channels)) return false;
    return dvr.audio_channels.includes(Number(channel));
  }

  function isAudioPlayingFor(dvrId, channel) {
    return Boolean(
      cctvAudioTarget &&
      cctvAudioTarget.dvrId === dvrId &&
      Number(cctvAudioTarget.channel) === Number(channel)
    );
  }

  function ensureCctvAudioContext() {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) {
      throw new Error('متصفحك الحالي لا يدعم تشغيل الصوت المباشر (Web Audio API)');
    }
    if (!cctvAudioCtx || cctvAudioCtx.state === 'closed') {
      cctvAudioCtx = new AudioCtx();
      cctvAudioGain = cctvAudioCtx.createGain();
      cctvAudioGain.gain.value = cctvAudioVolume;
      cctvAudioGain.connect(cctvAudioCtx.destination);
    }
    if (cctvAudioCtx.state === 'suspended') {
      cctvAudioCtx.resume().catch(() => { });
    }
    // Unlock iPadOS / iOS Safari audio output inside user gesture
    try {
      const silent = cctvAudioCtx.createBuffer(1, 1, 22050);
      const sNode = cctvAudioCtx.createBufferSource();
      sNode.buffer = silent;
      sNode.connect(cctvAudioGain);
      sNode.start(0);
    } catch (_) { }
    return cctvAudioCtx;
  }

  function setCctvAudioVolumePercent(pct) {
    const clamped = Math.max(20, Math.min(250, Number(pct || 135) || 135));
    cctvAudioVolume = clamped / 100;
    if (cctvAudioGain && cctvAudioCtx) {
      try { cctvAudioGain.gain.setValueAtTime(cctvAudioVolume, cctvAudioCtx.currentTime); } catch (_) {
        cctvAudioGain.gain.value = cctvAudioVolume;
      }
    }
    if ($('cctvWallVolumeSlider') && Number($('cctvWallVolumeSlider').value) !== clamped) {
      $('cctvWallVolumeSlider').value = String(clamped);
    }
    if ($('cctvHdVolumeSlider') && Number($('cctvHdVolumeSlider').value) !== clamped) {
      $('cctvHdVolumeSlider').value = String(clamped);
    }
  }

  function sliceTailAdtsFrames(u8, maxFrames) {
    const slices = [];
    let pos = 0;
    while (pos + 7 <= u8.length) {
      if (u8[pos] === 0xff && (u8[pos + 1] & 0xf0) === 0xf0 && (u8[pos + 1] & 0x06) === 0x00) {
        const len = ((u8[pos + 3] & 0x03) << 11) | (u8[pos + 4] << 3) | ((u8[pos + 5] & 0xe0) >> 5);
        if (len >= 7 && len <= 2048 && pos + len <= u8.length) {
          slices.push(u8.subarray(pos, pos + len));
          pos += len;
          continue;
        }
      }
      pos += 1;
    }
    if (!slices.length) return null;
    const picked = slices.slice(-maxFrames);
    let total = 0;
    picked.forEach((s) => { total += s.length; });
    const out = new Uint8Array(total);
    let off = 0;
    picked.forEach((s) => { out.set(s, off); off += s.length; });
    return { bytes: out, count: picked.length };
  }

  async function scheduleCctvAudioChunk(chunk, boundEpoch) {
    if (!chunk || !chunk.data_b64 || !cctvAudioCtx || !cctvAudioGain) return;
    if (boundEpoch !== cctvAudioEpoch || !cctvAudioTarget) return;
    const bin = atob(chunk.data_b64);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    if (!u8.length) return;

    if (chunk.format === 'aac') {
      const prevTail = cctvAudioLastAdtsTail;
      cctvAudioLastAdtsTail = sliceTailAdtsFrames(u8, 2);
      let decodeU8 = u8;
      let warmupFrames = 0;
      if (prevTail && prevTail.bytes && prevTail.bytes.length) {
        decodeU8 = new Uint8Array(prevTail.bytes.length + u8.length);
        decodeU8.set(prevTail.bytes, 0);
        decodeU8.set(u8, prevTail.bytes.length);
        warmupFrames = prevTail.count;
      }
      try {
        const audioBuf = await cctvAudioCtx.decodeAudioData(decodeU8.buffer.slice(0));
        if (boundEpoch !== cctvAudioEpoch || !cctvAudioTarget) return;
        const sr = Math.max(8000, Number(chunk.sample_rate || 16000) || 16000);
        const fc = Math.max(1, Number(chunk.frame_count || 1) || 1);
        const expectedDur = (fc * 1024) / sr;
        const warmupOffset = warmupFrames > 0
          ? Math.max(0, Math.min(Math.max(0, audioBuf.duration - expectedDur), (warmupFrames * 1024) / sr))
          : 0;
        const playDur = Math.max(0.01, Math.min(expectedDur, audioBuf.duration - warmupOffset));
        const nowCtx = cctvAudioCtx.currentTime;
        if (cctvAudioNextTime < nowCtx + 0.04) {
          cctvAudioNextTime = nowCtx + 0.28;
        } else if (cctvAudioNextTime > nowCtx + 1.5) {
          cctvAudioNextTime = nowCtx + 0.30;
        }
        const src = cctvAudioCtx.createBufferSource();
        src.buffer = audioBuf;
        src.connect(cctvAudioGain);
        src.start(cctvAudioNextTime, warmupOffset, playDur);
        cctvAudioNextTime += playDur;
      } catch (_) { }
      return;
    }

    // 16-bit Little-Endian PCM (`pcm16`, e.g. decoded G.711A / G.711Mu @ 8000 Hz)
    const sampleCount = Math.floor(u8.length / 2);
    if (sampleCount <= 0) return;
    const sr = Math.max(8000, Number(chunk.sample_rate || 8000) || 8000);
    const audioBuf = cctvAudioCtx.createBuffer(1, sampleCount, sr);
    const chData = audioBuf.getChannelData(0);
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    for (let i = 0; i < sampleCount; i++) {
      chData[i] = dv.getInt16(i * 2, true) / 32768;
    }
    const nowCtx = cctvAudioCtx.currentTime;
    if (cctvAudioNextTime < nowCtx + 0.04) {
      cctvAudioNextTime = nowCtx + 0.26;
    } else if (cctvAudioNextTime > nowCtx + 1.5) {
      cctvAudioNextTime = nowCtx + 0.28;
    }
    const src = cctvAudioCtx.createBufferSource();
    src.buffer = audioBuf;
    src.connect(cctvAudioGain);
    src.start(cctvAudioNextTime);
    cctvAudioNextTime += audioBuf.duration;
  }

  // ----- Two-Way Audio Talkback State (Browser Mic -> 8kHz G.711A -> Dahua Speaker) -----
  let cctvTalkTarget = null; // { dvrId, channel, label }
  let cctvTalkEpoch = 0;
  let cctvTalkStream = null;
  let cctvTalkCtx = null;
  let cctvTalkProc = null;
  let cctvTalkSendBusy = false;
  let cctvTalkPendingBytes = [];

  function isTalkActiveFor(dvrId, channel) {
    return Boolean(cctvTalkTarget && cctvTalkTarget.dvrId === dvrId && Number(cctvTalkTarget.channel) === Number(channel));
  }

  function encodeFloat32ToAlaw8k(float32Arr, inSampleRate) {
    const sr = Math.max(8000, Number(inSampleRate || 48000) || 48000);
    const ratio = sr / 8000;
    const outLen = Math.floor(float32Arr.length / ratio);
    if (outLen <= 0) return null;
    const out = new Uint8Array(outLen);
    for (let i = 0; i < outLen; i++) {
      const start = Math.floor(i * ratio);
      const end = Math.min(float32Arr.length, Math.max(start + 1, Math.floor((i + 1) * ratio)));
      let sum = 0;
      for (let j = start; j < end; j++) sum += float32Arr[j];
      let sample = (sum / (end - start)) * 1.65; // Clear voice projection boost
      if (sample > 1) sample = 1;
      else if (sample < -1) sample = -1;
      let pcm = Math.round(sample * 32767);
      let mask = 0xd5;
      if (pcm < 0) {
        pcm = -pcm - 1;
        mask = 0x55;
      }
      if (pcm > 32635) pcm = 32635;
      let aval;
      if (pcm >= 256) {
        let exp = 7;
        for (let expMask = 0x4000; (pcm & expMask) === 0 && exp > 0; exp--, expMask >>= 1) { /* segment */ }
        aval = (exp << 4) | ((pcm >> (exp + 3)) & 0x0f);
      } else {
        aval = pcm >> 4;
      }
      out[i] = (aval ^ mask) & 0xff;
    }
    return out;
  }

  function uint8ToBase64Fast(u8) {
    let bin = '';
    const step = 4096;
    for (let i = 0; i < u8.length; i += step) {
      bin += String.fromCharCode.apply(null, u8.subarray(i, Math.min(u8.length, i + step)));
    }
    return btoa(bin);
  }

  function stopCctvTalk(notifyBackend) {
    const prev = cctvTalkTarget;
    cctvTalkEpoch += 1;
    cctvTalkTarget = null;
    cctvTalkPendingBytes = [];
    cctvTalkSendBusy = false;
    if (cctvTalkProc) {
      try { cctvTalkProc.onaudioprocess = null; cctvTalkProc.disconnect(); } catch (_) { }
      cctvTalkProc = null;
    }
    if (cctvTalkStream) {
      try { cctvTalkStream.getTracks().forEach((tr) => tr.stop()); } catch (_) { }
      cctvTalkStream = null;
    }
    if (cctvTalkCtx && cctvTalkCtx.state !== 'closed') {
      try { cctvTalkCtx.close(); } catch (_) { }
    }
    cctvTalkCtx = null;
    syncCctvAudioButtonsUi();
    if (notifyBackend && prev) {
      callCctvApi('cctvAction', 'cctv_action', {
        action: 'talk_stop',
        payload: { dvr_id: prev.dvrId },
      }).catch(() => { });
    }
  }

  async function toggleCctvTalk(dvr, channel, label) {
    if (!dvr) return;
    if (String(currentAdminRole || '').toLowerCase() === 'viewer') {
      toast('صلاحية المشاهد فقط لا تسمح بالتحدث عبر الكاميرات', 'error');
      return;
    }
    const ch = Number(channel || 1) || 1;
    if (isTalkActiveFor(dvr.id, ch)) {
      stopCctvTalk(true);
      toast('🔇 تم إيقاف التحدث عبر الكاميرا');
      return;
    }
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
      toast('🔒 لتشغيل المايكروفون في المتصفح: افتح اللوحة عبر الرابط الآمن (HTTPS) أو localhost أو من تطبيق الهاتف', 'error');
      return;
    }

    stopCctvTalk(true);
    // Mute incoming speaker audio while talking (half-duplex echo elimination)
    if (cctvAudioTarget) {
      stopCctvAudio(true);
    }

    // Unlock WebAudio Context synchronously inside iPadOS Safari user-gesture BEFORE any await!
    let preUnlockedTalkCtx = null;
    try {
      const AudioCtxPre = window.AudioContext || window.webkitAudioContext;
      if (AudioCtxPre) {
        preUnlockedTalkCtx = new AudioCtxPre();
        if (preUnlockedTalkCtx.state === 'suspended') {
          preUnlockedTalkCtx.resume().catch(() => {});
        }
      }
    } catch (_) {}

    let micStream;
    try {
      micStream = await navigator.mediaDevices.getUserMedia({
        audio: {
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
          channelCount: 1,
        },
      });
    } catch (err) {
      if (preUnlockedTalkCtx && preUnlockedTalkCtx.state !== 'closed') { try { preUnlockedTalkCtx.close(); } catch (_) {} }
      toast('تعذر الوصول للمايكروفون — يرجى السماح بصلاحية المايكروفون في المتصفح: ' + ((err && err.message) || err), 'error');
      return;
    }

    const myEpoch = ++cctvTalkEpoch;
    const talkLbl = label || (dvr.name + ' · كاميرا ' + ch);
    cctvTalkTarget = { dvrId: dvr.id, channel: ch, label: talkLbl };
    cctvTalkStream = micStream;
    syncCctvAudioButtonsUi();

    try {
      const startRes = await callCctvApi('cctvAction', 'cctv_action', {
        action: 'talk_start',
        payload: { dvr_id: dvr.id, channel: ch },
      });
      if (myEpoch !== cctvTalkEpoch) return;
      if (!startRes || !startRes.ok) {
        stopCctvTalk(false);
        toast((startRes && startRes.error) || 'هذه الكاميرا لا تدعم التحدث الصوتي حالياً', 'error');
        return;
      }
    } catch (e) {
      stopCctvTalk(false);
      toast('تعذر بدء التحدث مع الكاميرا: ' + (e.message || e), 'error');
      return;
    }

    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      const ctx = (preUnlockedTalkCtx && preUnlockedTalkCtx.state !== 'closed') ? preUnlockedTalkCtx : new AudioCtx();
      if (ctx.state === 'suspended') ctx.resume().catch(() => { });
      const src = ctx.createMediaStreamSource(micStream);
      const proc = ctx.createScriptProcessor(4096, 1, 1);
      const zeroGain = ctx.createGain();
      zeroGain.gain.value = 0;
      src.connect(proc);
      proc.connect(zeroGain);
      zeroGain.connect(ctx.destination);
      cctvTalkCtx = ctx;
      cctvTalkProc = proc;

      const flushTalkQueue = async () => {
        if (cctvTalkSendBusy || myEpoch !== cctvTalkEpoch || !cctvTalkTarget || !cctvTalkPendingBytes.length) return;
        cctvTalkSendBusy = true;
        while (myEpoch === cctvTalkEpoch && cctvTalkTarget && cctvTalkPendingBytes.length > 0) {
          let total = 0;
          for (let i = 0; i < cctvTalkPendingBytes.length; i++) total += cctvTalkPendingBytes[i].length;
          const merged = new Uint8Array(total);
          let off = 0;
          while (cctvTalkPendingBytes.length > 0) {
            const p = cctvTalkPendingBytes.shift();
            merged.set(p, off);
            off += p.length;
          }
          const b64 = uint8ToBase64Fast(merged);
          const r = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'talk_chunk',
            payload: { dvr_id: dvr.id, channel: ch, data_b64: b64, format: 'g711a' },
          }).catch((err) => ({ ok: false, error: err.message }));
          if (!r || !r.ok) {
            if (myEpoch === cctvTalkEpoch) {
              stopCctvTalk(false);
              toast((r && r.error) || 'انقطع اتصال التحدث مع الكاميرا', 'error');
            }
            break;
          }
        }
        cctvTalkSendBusy = false;
      };

      proc.onaudioprocess = (ev) => {
        if (myEpoch !== cctvTalkEpoch || !cctvTalkTarget) return;
        const camOpen = ($('view-cameras') && $('view-cameras').classList.contains('active')) ||
          ($('cctvHdModal') && $('cctvHdModal').classList.contains('show'));
        if (!camOpen) {
          stopCctvTalk(true);
          return;
        }
        const input = ev.inputBuffer.getChannelData(0);
        const alaw = encodeFloat32ToAlaw8k(input, ctx.sampleRate);
        if (alaw && alaw.length > 0) {
          cctvTalkPendingBytes.push(alaw);
          if (cctvTalkPendingBytes.length > 10) {
            cctvTalkPendingBytes.splice(0, cctvTalkPendingBytes.length - 6);
          }
          flushTalkQueue();
        }
      };

      toast('🎙️ المايك مفتوح الآن — تحدث مباشرةً مع الموظفين في: ' + talkLbl);
    } catch (e) {
      stopCctvTalk(true);
      toast('تعذر تشغيل معالج المايكروفون: ' + (e.message || e), 'error');
    }
  }

  function syncCctvAudioButtonsUi() {
    const topBar = $('cctvActiveAudioBar');
    const topLbl = $('cctvActiveAudioLabel');
    const muteTop = $('cctvMuteTopBtn');
    if (topBar) {
      const hasAnyVoice = Boolean(cctvTalkTarget || cctvAudioTarget);
      topBar.style.display = hasAnyVoice ? 'inline-flex' : 'none';
      if (cctvTalkTarget) {
        topBar.style.background = 'rgba(239,68,68,0.18)';
        topBar.style.borderColor = 'rgba(248,113,113,0.55)';
        if (topLbl) {
          topLbl.style.color = '#fca5a5';
          topLbl.textContent = '🎙️ تتحدث الآن: ' + (cctvTalkTarget.label || ('كاميرا ' + cctvTalkTarget.channel));
        }
        if (muteTop) {
          muteTop.textContent = '⏹ إيقاف التحدث';
          muteTop.className = 'btn btn-sm cctv-talk-live';
        }
      } else if (cctvAudioTarget) {
        topBar.style.background = 'rgba(16,185,129,0.16)';
        topBar.style.borderColor = 'rgba(16,185,129,0.45)';
        if (topLbl) {
          topLbl.style.color = '#34d399';
          topLbl.textContent = '🔊 سماع: ' + (cctvAudioTarget.label || ('كاميرا ' + cctvAudioTarget.channel));
        }
        if (muteTop) {
          muteTop.textContent = '🔊 كتم';
          muteTop.className = 'btn btn-success btn-sm';
        }
      }
    }

    const computed = getVisibleCctvTiles();
    const pageTiles = cctvRenderedPageTiles.length ? cctvRenderedPageTiles : (computed.pageTiles || []);
    document.querySelectorAll('[data-cctv-audio]').forEach((btn) => {
      const idx = Number(btn.getAttribute('data-cctv-audio') || 0);
      const t = pageTiles[idx];
      if (!t) return;
      const playing = isAudioPlayingFor(t.dvrId, t.channel);
      const hasMic = hasChannelAudio(t.dvr, t.channel);
      const scannedNoMic = Boolean(t.dvr && t.dvr.audio_scanned && !hasMic);
      if (playing) {
        btn.textContent = '🔊 شغّال';
        btn.style.background = 'rgba(16,185,129,0.92)';
        btn.style.color = '#ffffff';
        btn.style.borderColor = '#34d399';
        btn.style.opacity = '1';
      } else if (hasMic) {
        btn.textContent = '🔇 صوت';
        btn.style.background = 'rgba(15,23,42,0.84)';
        btn.style.color = '#34d399';
        btn.style.borderColor = 'rgba(52,211,153,0.55)';
        btn.style.opacity = '1';
      } else {
        btn.textContent = '🔇';
        btn.style.background = 'rgba(15,23,42,0.75)';
        btn.style.color = '#94a3b8';
        btn.style.borderColor = 'rgba(148,163,184,0.28)';
        btn.style.opacity = scannedNoMic ? '0.52' : '0.88';
      }
    });

    const hdBtn = $('cctvHdAudioBtn');
    const hdVol = $('cctvHdVolumeSlider');
    if (hdBtn && cctvHdTarget && cctvHdTarget.item) {
      const it = cctvHdTarget.item;
      const playing = isAudioPlayingFor(it.dvrId, it.channel);
      const hasMic = hasChannelAudio(it.dvr, it.channel);
      if (playing) {
        hdBtn.className = 'btn btn-success btn-sm';
        hdBtn.style.color = '#fff';
        hdBtn.textContent = '🔊 الصوت يعمل (كتم)';
        if (hdVol) hdVol.style.display = '';
      } else {
        hdBtn.className = 'btn btn-ghost btn-sm';
        hdBtn.style.color = hasMic ? '#34d399' : '#94a3b8';
        hdBtn.style.borderColor = hasMic ? 'rgba(52,211,153,0.5)' : 'rgba(148,163,184,0.3)';
        hdBtn.textContent = (it.dvr && it.dvr.audio_scanned && !hasMic)
          ? '🔇 بدون مايك'
          : (hasMic ? '🔇 تشغيل الصوت 🎙️' : '🔇 تشغيل الصوت');
        if (hdVol) hdVol.style.display = 'none';
      }
    }

    const hdTalkBtn = $('cctvHdTalkBtn');
    if (hdTalkBtn && cctvHdTarget && cctvHdTarget.item) {
      const it = cctvHdTarget.item;
      if (String(currentAdminRole || '').toLowerCase() === 'viewer') {
        hdTalkBtn.style.display = 'none';
      } else {
        hdTalkBtn.style.display = '';
        const talking = isTalkActiveFor(it.dvrId, it.channel);
        if (talking) {
          hdTalkBtn.className = 'btn btn-sm cctv-talk-live';
          hdTalkBtn.textContent = '🎙️ جاري التحدث ● إيقاف';
        } else {
          hdTalkBtn.className = 'btn btn-ghost btn-sm';
          hdTalkBtn.style.background = 'rgba(15,23,42,0.86)';
          hdTalkBtn.style.color = '#fbbf24';
          hdTalkBtn.style.borderColor = 'rgba(251,191,36,0.5)';
          hdTalkBtn.textContent = '🎙️ تحدث مع الفرع';
        }
      }
    }

    document.querySelectorAll('[data-cctv-talk]').forEach((btn) => {
      const idx = Number(btn.getAttribute('data-cctv-talk') || 0);
      const t = pageTiles[idx];
      if (!t) return;
      const talking = isTalkActiveFor(t.dvrId, t.channel);
      if (talking) {
        btn.className = 'btn btn-sm cctv-talk-live';
        btn.textContent = '🎙️ حي';
      } else {
        btn.className = 'btn btn-ghost btn-sm';
        btn.style.background = 'rgba(15,23,42,0.84)';
        btn.style.color = '#fbbf24';
        btn.style.borderColor = 'rgba(251,191,36,0.42)';
        btn.textContent = '🎙️';
      }
    });
  }

  function stopCctvAudio(notifyBackend) {
    const prev = cctvAudioTarget;
    cctvAudioEpoch += 1;
    cctvAudioTarget = null;
    cctvAudioNextTime = 0;
    cctvAudioLastAdtsTail = null;
    if (cctvAudioCtx && cctvAudioCtx.state === 'running') {
      // Reset scheduled nodes cleanly by recreating gain node
      try {
        if (cctvAudioGain) cctvAudioGain.disconnect();
        cctvAudioGain = cctvAudioCtx.createGain();
        cctvAudioGain.gain.value = cctvAudioVolume;
        cctvAudioGain.connect(cctvAudioCtx.destination);
      } catch (_) { }
    }
    syncCctvAudioButtonsUi();
    if (notifyBackend && prev) {
      callCctvApi('cctvAction', 'cctv_action', {
        action: 'stop_audio',
        payload: { dvr_id: prev.dvrId },
      }).catch(() => { });
    }
  }

  async function toggleCctvAudio(dvr, channel, label) {
    if (!dvr) return;
    const ch = Number(channel || 1) || 1;
    if (isAudioPlayingFor(dvr.id, ch)) {
      stopCctvAudio(true);
      toast('🔇 تم كتم صوت الكاميرا');
      return;
    }

    try {
      ensureCctvAudioContext();
    } catch (e) {
      toast(e.message || 'تعذر تهيئة الصوت', 'error');
      return;
    }

    if (cctvAudioTarget && cctvAudioTarget.dvrId !== dvr.id) {
      callCctvApi('cctvAction', 'cctv_action', {
        action: 'stop_audio',
        payload: { dvr_id: cctvAudioTarget.dvrId },
      }).catch(() => { });
    }

    cctvAudioEpoch += 1;
    const myAudioEpoch = cctvAudioEpoch;
    cctvAudioTarget = {
      dvrId: dvr.id,
      channel: ch,
      label: label || (dvr.name + ' · كاميرا ' + ch),
    };
    cctvAudioNextTime = 0;
    cctvAudioLastAdtsTail = null;
    syncCctvAudioButtonsUi();
    toast('🔊 جاري تشغيل الصوت المباشر: ' + cctvAudioTarget.label);

    let lastSeq = 0;
    const pollLoop = async () => {
      if (myAudioEpoch !== cctvAudioEpoch || !cctvAudioTarget) return;
      const camOpen = ($('view-cameras') && $('view-cameras').classList.contains('active')) ||
        ($('cctvHdModal') && $('cctvHdModal').classList.contains('show'));
      if (!camOpen || document.hidden) {
        if (!camOpen) {
          stopCctvAudio(true);
          return;
        }
        setTimeout(pollLoop, 500);
        return;
      }
      try {
        const res = await callCctvApi('cctvAction', 'cctv_action', {
          action: 'poll_audio',
          payload: {
            dvr_id: dvr.id,
            channel: ch,
            since_seq: lastSeq,
          },
        });
        if (myAudioEpoch !== cctvAudioEpoch || !cctvAudioTarget) return;
        if (!res || !res.ok) {
          const errMsg = (res && res.error) || 'هذه الكاميرا غير مزوّدة بمايكروفون';
          if (res && Array.isArray(res.audio_channels)) {
            dvr.audio_channels = res.audio_channels;
            dvr.audio_scanned = true;
          }
          stopCctvAudio(false);
          toast(errMsg, 'error');
          return;
        }
        if (typeof res.seq === 'number' && res.seq > lastSeq) {
          lastSeq = res.seq;
        }
        if (Array.isArray(res.chunks) && res.chunks.length) {
          for (const c of res.chunks) {
            await scheduleCctvAudioChunk(c, myAudioEpoch);
          }
        }
        setTimeout(pollLoop, 260);
      } catch (e) {
        if (myAudioEpoch !== cctvAudioEpoch) return;
        setTimeout(pollLoop, 900);
      }
    };
    pollLoop();
  }

  function renderCctvHealthBar() {
    const bar = $('cctvHealthSummaryBar');
    if (!bar) return;
    if (!cctvDvrs.length) {
      bar.style.display = 'none';
      return;
    }
    const okHddCnt = cctvDvrs.filter((d) => d.health && d.health.hdd_status === 'ok').length;
    const errHddCnt = cctvDvrs.filter((d) => d.health && (d.health.hdd_status === 'error' || d.health.hdd_status === 'missing')).length;
    const hBtn = $('cctvCheckHealthBtn');
    if (hBtn && !hBtn.disabled) {
      if (errHddCnt > 0) {
        hBtn.innerHTML = '🛡️ الهاردات 🚨 ' + errHddCnt;
        hBtn.style.borderColor = 'rgba(239,68,68,0.65)';
      } else if (okHddCnt > 0) {
        hBtn.innerHTML = '🛡️ الهاردات 🟢 ' + okHddCnt + '/' + cctvDvrs.length;
        hBtn.style.borderColor = 'rgba(16,185,129,0.45)';
      } else {
        hBtn.innerHTML = '🛡️ الهاردات';
      }
    }
    const badges = cctvDvrs.map((d) => {
      const h = d.health || {};
      if (!h.checked_at) {
        return '<span class="badge gray" title="اضغط «🛡️ فحص الهاردات» لفحص حالة التسجيل">🏢 ' + esc(d.name) + ': لم يُفحص الهارد بعد</span>';
      }
      if (h.hdd_status === 'ok') {
        const space = h.total_gb > 0 ? (' · متاح ' + h.free_gb + 'GB من ' + h.total_gb + 'GB') : '';
        return '<span class="badge green">🟢 ' + esc(d.name) + ': هارد سليم' + esc(space) + '</span>';
      }
      if (h.hdd_status === 'error') {
        return '<span class="badge red">🚨 ' + esc(d.name) + ': عطل في هارد التسجيل!</span>';
      }
      if (h.hdd_status === 'missing') {
        return '<span class="badge amber">⚠️ ' + esc(d.name) + ': لا يوجد هارد مكتشف</span>';
      }
      return '<span class="badge blue">🏢 ' + esc(d.name) + (h.device_model ? (' · ' + esc(h.device_model)) : '') + '</span>';
    });

    if (cctvSettings.auto_hide_empty !== false) {
      const skippedKeys = new Set();
      const skippedNames = [];
      for (const [k, v] of cctvAutoSkippedChannels.entries()) {
        skippedKeys.add(k);
        skippedNames.push((v.branchName || v.dvrId) + ' (' + v.camLabel + ')');
      }
      for (const d of cctvDvrs) {
        if (Array.isArray(d.dead_channels)) {
          for (const ch of d.dead_channels) {
            const k = d.id + ':' + Number(ch);
            if (!skippedKeys.has(k)) {
              skippedKeys.add(k);
              skippedNames.push(d.name + ' (كاميرا ' + ch + ')');
            }
          }
        }
      }
      if (skippedKeys.size > 0) {
        badges.push(
          '<button type="button" class="badge amber" data-cctv-recheck-skipped="1" ' +
          'style="cursor:pointer;border:1px solid rgba(245,158,11,0.45);display:inline-flex;align-items:center;gap:5px;" ' +
          'title="الكاميرات المتخطاة حالياً: ' + esc(skippedNames.join(' ، ')) + ' — اضغط لإعادة فحصها فوراً">' +
          '🙈 تم تخطي ' + skippedKeys.size + ' كاميرا بلا صورة (تعود تلقائياً فور عملها · 🔄 فحص الآن)' +
          '</button>'
        );
      }
    }

    badges.push('<button type="button" class="badge gray" data-cctv-hide-hbar="1" style="cursor:pointer;margin-right:auto;" title="إخفاء شريط الهاردات لتوسيع الكاميرات">✕ إخفاء</button>');
    bar.innerHTML = badges.join('');
    bar.style.display = (cctvHealthBarExpanded || errHddCnt > 0) ? 'flex' : 'none';
  }

  function renderCctvBranchPillsBar() {
    const bar = $('cctvBranchPillsBar');
    if (!bar) return;
    const enabledDvrs = cctvDvrs.filter((d) => d.enabled !== false);
    const favCount = Array.isArray(cctvSettings.favorites) ? cctvSettings.favorites.length : 0;
    let totalActiveAll = 0;
    enabledDvrs.forEach((d) => {
      const cnt = Math.max(1, Number(d.channels_count || 8));
      for (let c = 1; c <= cnt; c++) {
        if (!isChannelSkipped(d, c)) totalActiveAll++;
      }
    });

    const pills = [];
    const isAll = cctvSelectedBranch === 'all';
    pills.push(
      '<button type="button" class="btn ' + (isAll ? 'btn-primary' : 'btn-ghost') + ' btn-sm" data-cctv-branch-pill="all" style="height:31px;padding:3px 11px;font-size:12px;font-weight:800;border-radius:8px;">' +
      '🌐 كل الفروع <span class="badge ' + (isAll ? 'blue' : 'gray') + '" style="margin-right:4px;font-size:10.5px;padding:1px 6px;">' + totalActiveAll + '</span>' +
      '</button>'
    );
    if (favCount > 0 || cctvSelectedBranch === 'vip') {
      const isVip = cctvSelectedBranch === 'vip';
      pills.push(
        '<button type="button" class="btn ' + (isVip ? 'btn-primary' : 'btn-ghost') + ' btn-sm" data-cctv-branch-pill="vip" style="height:31px;padding:3px 10px;font-size:12px;font-weight:800;border-radius:8px;">' +
        '⭐ المفضلة (' + favCount + ')' +
        '</button>'
      );
    }
    enabledDvrs.forEach((d) => {
      const isSel = cctvSelectedBranch === d.id;
      const cnt = Math.max(1, Number(d.channels_count || 8));
      let activeCnt = 0;
      for (let c = 1; c <= cnt; c++) {
        if (!isChannelSkipped(d, c)) activeCnt++;
      }
      pills.push(
        '<button type="button" class="btn ' + (isSel ? 'btn-primary' : 'btn-ghost') + ' btn-sm" data-cctv-branch-pill="' + esc(d.id) + '" style="height:31px;padding:3px 11px;font-size:12px;font-weight:800;border-radius:8px;">' +
        '🏢 ' + esc(d.name) + ' <span class="badge ' + (activeCnt > 0 ? 'green' : 'gray') + '" style="margin-right:4px;font-size:10px;padding:1px 5px;">' + activeCnt + '</span>' +
        '</button>'
      );
    });
    bar.innerHTML = pills.join('');
  }

  function syncCctvBranchAndPageSelectors() {
    const sel = $('cctvBranchSelect');
    if (sel) {
      const prev = cctvSelectedBranch;
      const favCount = Array.isArray(cctvSettings.favorites) ? cctvSettings.favorites.length : 0;
      const opts = [
        '<option value="all">🌐 غرفة العمليات الموحدة (كل الفروع — ' + cctvDvrs.length + ')</option>',
      ];
      if (favCount > 0 || prev === 'vip') {
        opts.unshift('<option value="vip">⭐ شاشة الإدارة المفضّلة VIP (' + favCount + ' كاميرات)</option>');
      }
      cctvDvrs.forEach((d) => {
        const modeTag = d.connection_mode === 'router' ? '🌐 راوتر مباشر 100%' : (d.connection_mode === 'bridge' ? '🌉 جسر فرع' : '🖧 مباشر');
        opts.push(
          '<option value="' + esc(d.id) + '">🏢 ' + esc(d.name) + ' (' + (d.channels_count || 8) + ' كاميرات · ' + modeTag + ')</option>'
        );
      });
      sel.innerHTML = opts.join('');
      if ((prev === 'vip' && favCount > 0) || (prev !== 'all' && cctvDvrs.some((d) => d.id === prev))) {
        sel.value = prev;
      } else {
        cctvSelectedBranch = 'all';
        sel.value = 'all';
      }
    }

    renderCctvBranchPillsBar();
    syncCctvSmartPlaybackDropdowns();
    syncCctvNamingBranchDropdown();

    const navCnt = $('navCctvCount');
    if (navCnt) navCnt.textContent = String(cctvDvrs.length || 0);
    renderCctvHealthBar();
  }

  function renderCctvSavedList() {
    const box = $('cctvSavedList');
    if (!box) return;
    if (!cctvDvrs.length) {
      box.innerHTML = '<div class="empty" style="padding:16px;">لم يتم إضافة أي جهاز Dahua DVR بعد. أضف أول فرع أو مخزن بالأعلى.</div>';
      return;
    }
    box.innerHTML = '<div style="display:grid;gap:8px;">' + cctvDvrs.map((d) => {
      const modeBadge = d.connection_mode === 'router'
        ? '<span class="badge green">🌐 راوتر الفرع مباشر 100%: ' + esc((d.router_host || d.host) + ':' + (d.router_http_port || 8085)) + '</span>'
        : (d.connection_mode === 'bridge'
          ? '<span class="badge blue">🌉 جسر الفرع: ' + esc(d.bridge_device_name || d.bridge_device_id || 'غير محدد') + '</span>'
          : '<span class="badge green">🖧 مباشر على شبكة السيرفر</span>');
      const hiddenCnt = Array.isArray(d.hidden_channels) ? d.hidden_channels.length : 0;
      return (
        '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;padding:10px 13px;border-radius:10px;background:var(--surface-2);border:1px solid var(--border);">' +
        '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '<strong style="font-size:13.5px;">🏢 ' + esc(d.name) + '</strong>' +
        modeBadge +
        '<span class="mono" dir="ltr" style="font-size:12px;color:var(--muted);">' + esc(d.host) + ':' + (d.http_port || 80) + '</span>' +
        '<span class="badge gray">' + (d.channels_count || 8) + ' كاميرات' + (hiddenCnt ? (' · ' + hiddenCnt + ' مخفية') : '') + '</span>' +
        (d.allowed_admins ? '<span class="badge amber">👥 مخصّص لـ: ' + esc(d.allowed_admins) + '</span>' : '') +
        '</div>' +
        '<div style="display:flex;gap:6px;flex-wrap:wrap;">' +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-watch="' + esc(d.id) + '">👁 عرض</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-pullnames="' + esc(d.id) + '" title="سحب أسماء الكاميرات من داخل الـ DVR">🏷️ سحب الأسماء</button>' +
        (hiddenCnt ? '<button type="button" class="btn btn-ghost btn-sm" data-cctv-unhideall="' + esc(d.id) + '">👁 إظهار المخفي</button>' : '') +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-edit="' + esc(d.id) + '">✏ تعديل</button>' +
        '<button type="button" class="btn btn-danger btn-sm" data-cctv-del="' + esc(d.id) + '">🗑 حذف</button>' +
        '</div>' +
        '</div>'
      );
    }).join('') + '</div>';
  }

  // ==========================================================================
  // Dahua Next-Generation Enterprise Video Stream Session Manager
  // (WebRTC WHEP + Direct Zero-Transcode fMP4/MSE + Low-Latency HLS + Legacy Fallback)
  // ==========================================================================
  function startNextGenVideoStreamSession({
    dvrId,
    channel,
    hd,
    staggerMs = 0,
    videoEl,
    imgFallbackEl,
    statusOverlayEl,
    statusDotEl,
    fpsBadgeEl,
    timeBadgeEl,
    codecBadgeEl,
    onReady,
    onOffline,
  }) {
    let cancelled = false;
    let pc = null;
    let abortCtrl = null;
    let mediaSource = null;
    let sourceBuffer = null;
    let msUrl = '';
    let retryTimer = null;
    let telemetryTimer = null;
    let retryAttempt = 0;
    let bytesCounter = 0;
    let lastMeasureAt = Date.now();
    let streamProtocolLabel = '';
    let streamCodecLabel = '';
    let firstFrameElapsedMs = 0;
    const sessionStartAt = Date.now();

    const setStatusOverlay = (mode, text, subText) => {
      if (cancelled) return;
      const hasLiveImgLayer = Boolean(imgFallbackEl && imgFallbackEl.dataset && imgFallbackEl.dataset.lastSrc);
      if (statusDotEl) {
        const isGreen = mode === 'live' || hasLiveImgLayer;
        statusDotEl.style.background = isGreen ? '#10b981' : (mode === 'offline' ? '#ef4444' : '#f59e0b');
        statusDotEl.style.boxShadow = '0 0 8px ' + (isGreen ? '#10b981' : (mode === 'offline' ? '#ef4444' : '#f59e0b'));
      }
      if (!statusOverlayEl) return;
      // Dual-Layer Hybrid VMS Rule: Never cover an active Layer-1 live camera frame with "جاري إعادة الاتصال التلقائي"!
      if (mode === 'live' || (hasLiveImgLayer && mode !== 'offline')) {
        statusOverlayEl.style.display = 'none';
        if (hasLiveImgLayer && imgFallbackEl && (!videoEl || videoEl.style.display === 'none' || videoEl.readyState < 2)) {
          imgFallbackEl.style.display = 'block';
        }
        return;
      }
      if (hasLiveImgLayer && mode === 'offline') {
        statusOverlayEl.style.display = 'none';
        imgFallbackEl.style.display = 'block';
        return;
      }
      statusOverlayEl.style.display = 'flex';
      statusOverlayEl.style.flexDirection = 'column';
      statusOverlayEl.style.alignItems = 'center';
      statusOverlayEl.style.justifyContent = 'center';
      statusOverlayEl.style.gap = '6px';
      const icon = mode === 'offline' ? '📵' : '⚡';
      const clr = mode === 'offline' ? '#fca5a5' : '#e2e8f0';
      statusOverlayEl.innerHTML =
        '<div style="font-size:20px;">' + icon + '</div>' +
        '<div style="font-weight:800;font-size:12.5px;color:' + clr + ';">' + esc(text || '') + '</div>' +
        (subText ? '<div style="font-size:11px;color:#94a3b8;">' + esc(subText) + '</div>' : '');
    };

    const cleanupMediaResources = () => {
      if (telemetryTimer) {
        clearInterval(telemetryTimer);
        telemetryTimer = null;
      }
      if (abortCtrl) {
        try { abortCtrl.abort(); } catch (_) { }
        abortCtrl = null;
      }
      if (pc) {
        try { pc.close(); } catch (_) { }
        pc = null;
      }
      if (videoEl) {
        try { videoEl.pause(); } catch (_) { }
        try { videoEl.srcObject = null; } catch (_) { }
        try { videoEl.removeAttribute('src'); } catch (_) { }
        videoEl.style.display = 'none';
      }
      if (imgFallbackEl && imgFallbackEl.dataset && imgFallbackEl.dataset.lastSrc) {
        imgFallbackEl.style.display = 'block';
      }
      if (msUrl) {
        try { URL.revokeObjectURL(msUrl); } catch (_) { }
        msUrl = '';
      }
      mediaSource = null;
      sourceBuffer = null;
    };

    const scheduleReconnect = (reason) => {
      if (cancelled) return;
      cleanupMediaResources();
      retryAttempt += 1;
      // If Main Stream HD timed out on a legacy channel, automatically switch retry to fast Sub Stream SD
      if (hd && retryAttempt >= 1) {
        hd = false;
      }
      const hasLiveImgLayer = Boolean(imgFallbackEl && imgFallbackEl.dataset && imgFallbackEl.dataset.lastSrc);
      if (retryAttempt >= 3) {
        if (!hasLiveImgLayer) {
          setStatusOverlay('offline', 'الفرع أو الكاميرا غير متصلة حالياً (Offline)', reason || 'تعذر الوصول إلى منفذ البث 554');
        }
        if (typeof onOffline === 'function') onOffline(reason);
      } else if (!hasLiveImgLayer) {
        setStatusOverlay('loading', '⚡ جاري استلام البث الحي المباشر...', hd ? 'Main Stream HD' : 'Sub Stream SD');
      }
      const delay = Math.min(7000, 1400 * retryAttempt);
      retryTimer = setTimeout(() => {
        if (!cancelled) startAttempt();
      }, delay);
    };

    const startTelemetryLoop = () => {
      if (telemetryTimer) clearInterval(telemetryTimer);
      lastMeasureAt = Date.now();
      bytesCounter = 0;
      let lastVideoPos = -1;
      let stallCount = 0;
      telemetryTimer = setInterval(() => {
        if (cancelled || !videoEl) return;
        const nowMs = Date.now();
        const dtSec = Math.max(0.25, (nowMs - lastMeasureAt) / 1000);
        const kbps = bytesCounter > 0 ? Math.max(48, Math.round((bytesCounter * 8) / (dtSec * 1000))) : (hd ? 420 : 140);
        bytesCounter = 0;
        lastMeasureAt = nowMs;

        // Smooth steady playback + automatic TimeRanges gap-jumper & freeze healer:
        if (videoEl.buffered && videoEl.buffered.length > 0) {
          const bLen = videoEl.buffered.length;
          const firstStart = videoEl.buffered.start(0);
          const bufEnd = videoEl.buffered.end(bLen - 1);
          const lastRangeStart = videoEl.buffered.start(bLen - 1);

          // Jump immediately if playhead is before first buffered range or stuck at a disjoint TimeRanges gap
          if (videoEl.currentTime < firstStart - 0.05) {
            try { videoEl.currentTime = firstStart + 0.04; } catch (_) { }
          } else if (bLen > 1 && videoEl.currentTime < lastRangeStart - 0.05 && videoEl.currentTime >= videoEl.buffered.end(0) - 0.15) {
            try { videoEl.currentTime = Math.max(lastRangeStart, bufEnd - 0.45); } catch (_) { }
          }

          const steadyTargetLag = cctvBufferMode === 'smooth3s' ? 2.6 : 1.25;
          const gentleCatchupThreshold = cctvBufferMode === 'smooth3s' ? 4.8 : 3.4;
          const hardJumpThreshold = cctvBufferMode === 'smooth3s' ? 11.5 : 9.5;

          // Detect frozen playhead when data exists ahead in buffer — leave full steadyTargetLag cushion so it NEVER re-starves!
          const curT = Number(videoEl.currentTime || 0);
          if (Math.abs(curT - lastVideoPos) < 0.02) {
            stallCount += 1;
            if (stallCount >= 2 && bufEnd - curT > steadyTargetLag + 0.55) {
              try { videoEl.currentTime = Math.max(lastRangeStart, bufEnd - steadyTargetLag); } catch (_) { }
              try { videoEl.play().catch(() => { }); } catch (_) { }
              stallCount = 0;
            }
          } else {
            lastVideoPos = curT;
            stallCount = 0;
          }

          const lagSec = Math.max(0, bufEnd - videoEl.currentTime);
          if (lagSec > hardJumpThreshold) {
            try { videoEl.currentTime = Math.max(0, bufEnd - steadyTargetLag); } catch (_) { }
            try { if (videoEl.playbackRate !== 1.0) videoEl.playbackRate = 1.0; } catch (_) { }
          } else if (lagSec > gentleCatchupThreshold) {
            try { if (videoEl.playbackRate !== 1.03) videoEl.playbackRate = 1.03; } catch (_) { }
          } else if (lagSec <= steadyTargetLag + 0.25 && videoEl.playbackRate !== 1.0) {
            try { videoEl.playbackRate = 1.0; } catch (_) { }
          }
        }

        let latencyMs = 220;
        if (videoEl.buffered && videoEl.buffered.length > 0) {
          const lag = Math.max(0.08, videoEl.buffered.end(videoEl.buffered.length - 1) - videoEl.currentTime);
          latencyMs = Math.round(lag * 1000);
        }

        if (fpsBadgeEl) {
          fpsBadgeEl.textContent =
            streamProtocolLabel +
            (streamCodecLabel ? (' · ' + streamCodecLabel) : '') +
            ' · ' + latencyMs + 'ms · ' + kbps + ' kbps';
        }
        if (codecBadgeEl) {
          codecBadgeEl.textContent =
            streamProtocolLabel +
            (streamCodecLabel ? (' · ' + streamCodecLabel) : '') +
            ' · TTFF ' + (firstFrameElapsedMs || 380) + 'ms · Latency ' + latencyMs + 'ms';
        }
        if (timeBadgeEl) {
          timeBadgeEl.textContent = 'LIVE ' + new Date().toLocaleTimeString('en-GB', { hour12: false });
        }
        // NOTE: Do NOT call captureVideoElementDataUrl(videoEl) every second in multi-camera grids!
        // Synchronous canvas drawImage + JPEG toDataURL on 4–9 concurrent videos freezes the main UI thread.
        // Instead, snapshots are captured on-demand right when enlarging a camera in openCctvHdModal!
      }, 1150);
    };

    const markVideoPlaying = (protoLabel, codecLbl) => {
      if (cancelled) return;
      retryAttempt = 0;
      streamProtocolLabel = protoLabel;
      streamCodecLabel = codecLbl || '';
      if (!firstFrameElapsedMs) {
        firstFrameElapsedMs = Math.max(80, Date.now() - sessionStartAt);
      }
      if (videoEl) {
        videoEl.style.display = 'block';
        videoEl.style.objectFit = cctvAspectFitMode === 'contain' ? 'contain' : 'fill';
      }
      if (imgFallbackEl) {
        imgFallbackEl.style.display = 'none';
      }
      setStatusOverlay('live', '', '');
      startTelemetryLoop();
      if (typeof onReady === 'function') {
        onReady({ protocol: protoLabel, codec: codecLbl, ttffMs: firstFrameElapsedMs });
      }
    };

    // 1. WebRTC WHEP Ultra-Low-Latency Attempt (via MediaMTX Gateway)
    const tryWebRtcWhep = async () => {
      if (typeof RTCPeerConnection === 'undefined') throw new Error('WebRTC unsupported');
      cleanupMediaResources();
      pc = new RTCPeerConnection({ iceServers: [] });
      pc.addTransceiver('video', { direction: 'recvonly' });

      const trackReadyPromise = new Promise((resolve, reject) => {
        const tId = setTimeout(() => reject(new Error('WebRTC track timeout')), 4200);
        pc.ontrack = (ev) => {
          clearTimeout(tId);
          if (cancelled || !videoEl) return;
          const stream = (ev.streams && ev.streams[0]) || new MediaStream([ev.track]);
          videoEl.srcObject = stream;
          videoEl.play().catch(() => { });
          resolve(true);
        };
        pc.oniceconnectionstatechange = () => {
          if (!pc) return;
          if (pc.iceConnectionState === 'failed' || pc.iceConnectionState === 'disconnected') {
            clearTimeout(tId);
            reject(new Error('WebRTC ICE disconnected'));
          }
        };
      });

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);

      // Wait briefly for local host ICE candidate (gathering with iceServers:[] takes <15ms)
      await new Promise((r) => {
        if (!pc || pc.iceGatheringState === 'complete') return r();
        const tm = setTimeout(r, 85);
        pc.onicegatheringstatechange = () => {
          if (pc && pc.iceGatheringState === 'complete') {
            clearTimeout(tm);
            r();
          }
        };
      });

      const localSdp = (pc && pc.localDescription && pc.localDescription.sdp) || offer.sdp;
      const hostHint = (typeof window !== 'undefined' && window.location && window.location.hostname) || '';
      const res = await callCctvApi('cctvAction', 'cctv_action', {
        action: 'webrtc_whep',
        payload: { dvr_id: dvrId, channel, hd: Boolean(hd), offer_sdp: localSdp, host_hint: hostHint },
      });
      if (cancelled) return;
      if (!res || !res.ok || !res.answer_sdp) {
        throw new Error((res && res.error) || 'WebRTC WHEP rejected');
      }
      await pc.setRemoteDescription({ type: 'answer', sdp: res.answer_sdp });
      await trackReadyPromise;

      // Verify actual UDP RTP packets arrive within 1.65s (confirms UDP 8794 is reachable across LAN/Tailscale/Direct!)
      await new Promise((resolve, reject) => {
        if (!videoEl) return reject(new Error('no video element'));
        if (videoEl.readyState >= 2 && videoEl.videoWidth > 0) return resolve();
        const tm = setTimeout(() => reject(new Error('WebRTC UDP unreachable')), 1650);
        const onLoaded = () => {
          clearTimeout(tm);
          videoEl.removeEventListener('loadeddata', onLoaded);
          resolve();
        };
        videoEl.addEventListener('loadeddata', onLoaded);
      });

      cctvWebRtcAvailableState = 'ok';
      cctvWebRtcCheckedAt = Date.now();
      markVideoPlaying('WebRTC UDP', hd ? 'HD Live' : 'SD Live');
    };

    // 2. Direct Zero-Transcode fMP4 over MSE / iPadOS ManagedMediaSource
    const tryFmp4MseStream = async (remuxMode = 'copy') => {
      const MseCtor = getCctvMediaSourceCtor();
      if (!MseCtor) {
        if (videoEl && videoEl.canPlayType && videoEl.canPlayType('application/vnd.apple.mpegurl')) {
          return tryHlsFallback();
        }
        throw new Error('MSE unsupported');
      }
      cleanupMediaResources();
      abortCtrl = new AbortController();

      const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
      const baseOrigin = resolveCctvRelayOrigin();
      const qs = new URLSearchParams({
        dvr_id: String(dvrId || ''),
        channel: String(channel || 1),
        hd: hd ? '1' : '0',
        mode: remuxMode,
        tab_sid: cctvTabSessionId,
        _t: String(Date.now()),
      });
      if (tok) qs.set('token', tok);
      const mseUrl = `${baseOrigin}/api/cctv/mse?${qs.toString()}`;

      const fetchTimer = setTimeout(() => {
        if (abortCtrl) {
          try { abortCtrl.abort(); } catch (_) { }
        }
      }, 13500);

      const resp = await fetch(mseUrl, {
        method: 'GET',
        headers: tok ? { Authorization: 'Bearer ' + tok } : {},
        signal: abortCtrl.signal,
      });
      clearTimeout(fetchTimer);

      if (!resp.ok || !resp.body) {
        if (resp.headers && resp.headers.get('X-Cctv-No-Signal') === '1') {
          markCctvChannelNoSignal(dvrId, channel, 'لا توجد صورة في هذه الكاميرا حالياً');
        }
        throw new Error('MSE HTTP ' + resp.status);
      }

      const detectedCodec = resp.headers.get('X-Video-Codec') || 'H.264';
      const detectedMime = resp.headers.get('X-Codec-Mime') || 'video/mp4; codecs="avc1.640020"';
      const serverTtff = Number(resp.headers.get('X-First-Frame-Ms') || 0);
      if (serverTtff > 0 && !firstFrameElapsedMs) {
        firstFrameElapsedMs = serverTtff;
      }

      // Check if browser's Hardware GPU decoder supports this codec:
      // Dahua IP cameras & XVRs using Smart H.265+ (hev1) freeze Chromium's MSE SourceBuffer in -c:v copy mode,
      // so automatically switch H.265 / hev1 streams to on-demand H.264 ultrafast zero-latency mode!
      if (
        remuxMode === 'copy' &&
        (!isCctvMseMimeSupported(detectedMime) ||
          detectedMime.includes('hev1') ||
          detectedMime.includes('hvc1') ||
          detectedCodec.includes('H.265') ||
          detectedCodec.includes('HEVC'))
      ) {
        try { abortCtrl.abort(); } catch (_) { }
        return tryFmp4MseStream('h264');
      }

      mediaSource = new MseCtor();
      msUrl = URL.createObjectURL(mediaSource);
      prepareVideoForMse(videoEl);
      videoEl.src = msUrl;

      await new Promise((resolve, reject) => {
        const tm = setTimeout(() => reject(new Error('MediaSource sourceopen timeout')), 3000);
        mediaSource.addEventListener('sourceopen', () => {
          clearTimeout(tm);
          resolve();
        }, { once: true });
      });

      if (cancelled) return;
      sourceBuffer = mediaSource.addSourceBuffer(detectedMime);
      sourceBuffer.mode = 'segments';

      const pendingChunks = [];
      let appending = false;
      let startedPlayback = false;

      const pumpSourceBuffer = () => {
        if (cancelled || !sourceBuffer || !mediaSource || mediaSource.readyState !== 'open') return;
        if (appending || sourceBuffer.updating || !pendingChunks.length) return;
        appending = true;
        // Coalesce all queued chunks into a single Uint8Array so SourceBuffer updates 5x-10x fewer times per second!
        let nextChunk;
        if (pendingChunks.length === 1) {
          nextChunk = pendingChunks.shift();
        } else {
          let totalBytes = 0;
          for (let i = 0; i < pendingChunks.length; i++) totalBytes += pendingChunks[i].byteLength;
          nextChunk = new Uint8Array(totalBytes);
          let offset = 0;
          while (pendingChunks.length > 0) {
            const part = pendingChunks.shift();
            nextChunk.set(part, offset);
            offset += part.byteLength;
          }
        }
        try {
          sourceBuffer.appendBuffer(nextChunk);
        } catch (err) {
          appending = false;
          // Evict old buffer if QuotaExceededError
          try {
            if (videoEl && videoEl.currentTime > 4 && !sourceBuffer.updating) {
              sourceBuffer.remove(0, videoEl.currentTime - 2);
            }
          } catch (_) { }
        }
      };

      const maybeStartHdPlayback = () => {
        if (startedPlayback || cancelled || !videoEl || videoEl.readyState < 2 || !(videoEl.videoWidth > 0)) return;
        let bufSpan = 0;
        try {
          if (videoEl.buffered && videoEl.buffered.length > 0) {
            const idxB = videoEl.buffered.length - 1;
            const bStart = videoEl.buffered.start(idxB);
            const bEnd = videoEl.buffered.end(idxB);
            bufSpan = bEnd - bStart;
            // Skip Dahua DVR's historical GOP burst on connect so video starts right at the real live edge!
            if (bufSpan > 0.9) {
              videoEl.currentTime = Math.max(bStart, bEnd - 0.42);
            } else if (videoEl.currentTime < bStart) {
              videoEl.currentTime = bStart;
            }
          }
        } catch (_) { }
        if (bufSpan >= 0.02 || videoEl.readyState >= 2 || Date.now() - sessionStartAt > 650) {
          startedPlayback = true;
          videoEl.play().catch(() => { });
          markVideoPlaying(
            remuxMode === 'copy' ? 'MSE 0-Copy' : 'MSE H.264',
            detectedCodec
          );
        }
      };

      sourceBuffer.addEventListener('updateend', () => {
        appending = false;
        maybeStartHdPlayback();
        // Trim buffered history older than 18 seconds once every ~14s so RAM stays 100% flat without thrashing SourceBuffer
        try {
          if (
            sourceBuffer &&
            !sourceBuffer.updating &&
            videoEl &&
            videoEl.buffered &&
            videoEl.buffered.length > 0
          ) {
            const startB = videoEl.buffered.start(0);
            if (videoEl.currentTime - startB > 18) {
              sourceBuffer.remove(startB, videoEl.currentTime - 4);
              return;
            }
          }
        } catch (_) { }
        pumpSourceBuffer();
      });

      videoEl.addEventListener('canplay', () => {
        maybeStartHdPlayback();
      });

      const reader = resp.body.getReader();
      (async () => {
        try {
          while (!cancelled) {
            const { done, value } = await reader.read();
            if (done || cancelled) break;
            if (value && value.byteLength > 0) {
              bytesCounter += value.byteLength;
              pendingChunks.push(value);
              if (pendingChunks.length > 35) {
                pendingChunks.splice(0, pendingChunks.length - 20);
              }
              pumpSourceBuffer();
            }
          }
          if (!cancelled) {
            scheduleReconnect('انتهى تدفق البث من المصدر');
          }
        } catch (readErr) {
          if (!cancelled) {
            scheduleReconnect((readErr && readErr.message) || 'انقطع اتصال البث');
          }
        }
      })();
    };

    // 3. Low-Latency HLS Fallback (via MediaMTX Gateway)
    const tryHlsFallback = async () => {
      cleanupMediaResources();
      const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
      const baseOrigin = resolveCctvRelayOrigin();
      const streamKind = hd ? 'main' : 'sub';
      const hlsUrl = `${baseOrigin}/api/cctv/hls/${encodeURIComponent(dvrId)}/${channel}/${streamKind}/index.m3u8` + (tok ? `?token=${encodeURIComponent(tok)}` : '');

      if (videoEl && videoEl.canPlayType('application/vnd.apple.mpegurl')) {
        videoEl.src = hlsUrl;
        await videoEl.play();
        markVideoPlaying('HLS', 'Low-Latency');
        return;
      }
      // If native HLS is not supported on desktop Chromium, fall back to MSE H.264 compatibility stream
      await tryFmp4MseStream('h264');
    };

    const startAttempt = async () => {
      if (cancelled) return;
      if (retryAttempt === 0) {
        const cached = cctvFrameVault.get(dvrId + ':' + channel);
        if (cached && cached.src && imgFallbackEl) {
          imgFallbackEl.src = cached.src;
          imgFallbackEl.dataset.lastSrc = '1';
          imgFallbackEl.style.display = 'block';
        } else {
          setStatusOverlay('loading', '⚡ جاري فتح البث الحي المباشر...', hd ? 'Main Stream HD' : 'Sub Stream SD');
        }
      }

      try {
        // Use WebRTC UDP only for Sub-Stream (`!hd`): Analog/Hybrid DVR Main Stream HD (`subtype=0`)
        // frequently uses H.265/HEVC (October/Maadi/Helwan/Talaat) or 4.5s GOPs where Direct fMP4/MSE locks 2x faster without cold-start timeout!
        const curHost = (window.location && window.location.hostname) || '';
        const isCloudflareProxyHost = /trycloudflare\.com$|elkhawaga\.uk$/i.test(curHost);
        const webRtcCooldownExpired = cctvWebRtcAvailableState === 'blocked' && (Date.now() - cctvWebRtcCheckedAt > 180000);
        if (webRtcCooldownExpired) cctvWebRtcAvailableState = 'unknown';
        const canTryWebRtc =
          (cctvEngineMode === 'webrtc' || (!hd && !isCloudflareProxyHost)) &&
          cctvWebRtcAvailableState !== 'blocked' &&
          typeof RTCPeerConnection !== 'undefined';
        if (canTryWebRtc) {
          try {
            await tryWebRtcWhep();
            return;
          } catch (wErr) {
            const wMsg = String((wErr && wErr.message) || '');
            if (wMsg.includes('UDP unreachable') || wMsg.includes('ICE disconnected') || wMsg.includes('track timeout')) {
              cctvWebRtcAvailableState = 'blocked';
              cctvWebRtcCheckedAt = Date.now();
            }
            if (cancelled) return;
          }
        }
        try {
          await tryFmp4MseStream('h264');
          return;
        } catch (mseErr) {
          if (!cancelled && videoEl && videoEl.canPlayType && videoEl.canPlayType('application/vnd.apple.mpegurl')) {
            await tryHlsFallback();
            return;
          }
          throw mseErr;
        }
      } catch (err) {
        if (!cancelled) {
          scheduleReconnect((err && err.message) || 'تعذر الاتصال بالكاميرا');
        }
      }
    };

    const initialDelayMs = Math.max(0, Number(staggerMs || 0));
    if (initialDelayMs > 0) {
      retryTimer = setTimeout(startAttempt, initialDelayMs);
    } else {
      startAttempt();
    }

    return {
      stop: () => {
        cancelled = true;
        if (retryTimer) {
          clearTimeout(retryTimer);
          retryTimer = null;
        }
        cleanupMediaResources();
      },
      kind: cctvEngineMode,
      hd: Boolean(hd),
      videoEl,
    };
  }

  // ==========================================================================
  // Single-Socket Multiplexed Multi-Camera fMP4/MSE Engine (/api/cctv/mse-mux)
  // Streams 4, 6, 9, 16, or 36 cameras over ONE single HTTP connection so the browser
  // NEVER hits the 6-connection-per-origin HTTP/1.1 limit!
  // ==========================================================================
  function startMultiplexedWallMseSession(pageTiles, shouldUseHdFn, boundEpoch) {
    let cancelled = false;
    let abortCtrl = null;
    let telemetryTimer = null;
    const slotStates = [];

    pageTiles.forEach((tileInfo, idx) => {
      const tileKey = tileInfo.dvrId + ':' + tileInfo.channel;
      const tileId = buildCctvTileDomId(tileInfo.dvrId, tileInfo.channel);
      const wantHd = Boolean(shouldUseHdFn(tileKey));
      const vidEl = $(tileId + '_vid');
      const imgEl = $(tileId + '_img');
      const msgEl = $(tileId + '_msg');
      const dotEl = $(tileId + '_dot');
      const fpsEl = $(tileId + '_fps');
      const timeEl = $(tileId + '_time');

      const cached = cctvFrameVault.get(tileKey);
      if (cached && cached.src && imgEl) {
        imgEl.src = cached.src;
        imgEl.dataset.lastSrc = '1';
        imgEl.style.display = 'block';
        if (msgEl) msgEl.style.display = 'none';
      }

      const st = {
        idx,
        tileInfo,
        tileKey,
        dvrId: tileInfo.dvrId,
        channel: tileInfo.channel,
        hd: wantHd,
        videoEl: vidEl,
        imgFallbackEl: imgEl,
        statusOverlayEl: msgEl,
        statusDotEl: dotEl,
        fpsBadgeEl: fpsEl,
        timeBadgeEl: timeEl,
        mediaSource: null,
        sourceBuffer: null,
        msUrl: '',
        pendingChunks: [],
        appending: false,
        startedPlayback: false,
        codec: 'H.264',
        mime: 'video/mp4; codecs="avc1.640020"',
        ttffMs: 0,
        bytesCounter: 0,
        fallbackPlayer: null,
        failed: false,
      };
      slotStates.push(st);

      cctvActiveTilePlayers.set(tileKey, {
        stop: () => {
          if (st.fallbackPlayer && typeof st.fallbackPlayer.stop === 'function') {
            try { st.fallbackPlayer.stop(); } catch (_) { }
            st.fallbackPlayer = null;
          }
          if (st.videoEl) {
            try { st.videoEl.pause(); } catch (_) { }
            try { st.videoEl.srcObject = null; } catch (_) { }
            try { st.videoEl.removeAttribute('src'); } catch (_) { }
          }
          if (st.msUrl) {
            try { URL.revokeObjectURL(st.msUrl); } catch (_) { }
            st.msUrl = '';
          }
          st.mediaSource = null;
          st.sourceBuffer = null;
          st.pendingChunks.length = 0;
        },
        kind: 'mse-mux',
        hd: wantHd,
        videoEl: vidEl,
      });
    });

    const pumpSlot = (st) => {
      if (cancelled || st.failed || !st.sourceBuffer || !st.mediaSource || st.mediaSource.readyState !== 'open') return;
      if (st.appending || st.sourceBuffer.updating || !st.pendingChunks.length) return;
      st.appending = true;
      let nextChunk;
      if (st.pendingChunks.length === 1) {
        nextChunk = st.pendingChunks.shift();
      } else {
        let totalBytes = 0;
        for (let i = 0; i < st.pendingChunks.length; i++) totalBytes += st.pendingChunks[i].byteLength;
        nextChunk = new Uint8Array(totalBytes);
        let off = 0;
        while (st.pendingChunks.length > 0) {
          const part = st.pendingChunks.shift();
          nextChunk.set(part, off);
          off += part.byteLength;
        }
      }
      try {
        st.sourceBuffer.appendBuffer(nextChunk);
      } catch (_) {
        st.appending = false;
        try {
          if (st.videoEl && st.videoEl.currentTime > 4 && !st.sourceBuffer.updating) {
            st.sourceBuffer.remove(0, st.videoEl.currentTime - 2);
          }
        } catch (__) { }
      }
    };

    const initSlotMediaSource = (st, meta) => {
      const MseCtor = getCctvMediaSourceCtor();
      if (cancelled || st.failed || !st.videoEl) return;
      if (!MseCtor) {
        st.failed = true;
        st.pendingChunks.length = 0;
        st.fallbackPlayer = startNextGenVideoStreamSession({
          dvrId: st.dvrId,
          channel: st.channel,
          hd: st.hd,
          staggerMs: st.idx * 80,
          videoEl: st.videoEl,
          imgFallbackEl: st.imgFallbackEl,
          statusOverlayEl: st.statusOverlayEl,
          statusDotEl: st.statusDotEl,
          fpsBadgeEl: st.fpsBadgeEl,
          timeBadgeEl: st.timeBadgeEl,
          codecBadgeEl: null,
        });
        return;
      }
      st.codec = (meta && meta.codec) || 'H.264';
      st.mime = (meta && meta.mime) || 'video/mp4; codecs="avc1.640020"';
      st.ttffMs = Number((meta && meta.ttffMs) || 160);

      // If browser lacks native hardware decoder for this codec (e.g. HEVC without GPU extension),
      // spin up dedicated H.264 compatibility stream for this single slot
      if (!isCctvMseMimeSupported(st.mime)) {
        st.failed = true;
        st.pendingChunks.length = 0;
        st.fallbackPlayer = startNextGenVideoStreamSession({
          dvrId: st.dvrId,
          channel: st.channel,
          hd: st.hd,
          staggerMs: 0,
          videoEl: st.videoEl,
          imgFallbackEl: st.imgFallbackEl,
          statusOverlayEl: st.statusOverlayEl,
          statusDotEl: st.statusDotEl,
          fpsBadgeEl: st.fpsBadgeEl,
          timeBadgeEl: st.timeBadgeEl,
          codecBadgeEl: null,
        });
        return;
      }

      const ms = new MseCtor();
      st.mediaSource = ms;
      st.msUrl = URL.createObjectURL(ms);
      prepareVideoForMse(st.videoEl);
      st.videoEl.src = st.msUrl;

      ms.addEventListener('sourceopen', () => {
        if (cancelled || st.failed || ms.readyState !== 'open') return;
        try {
          const sb = ms.addSourceBuffer(st.mime);
          sb.mode = 'segments';
          st.sourceBuffer = sb;

          const stOpenedAt = Date.now();
          const markSlotPlaying = () => {
            if (st.startedPlayback || cancelled) return;
            st.startedPlayback = true;
            st.videoEl.style.display = 'block';
            st.videoEl.style.objectFit = cctvAspectFitMode === 'contain' ? 'contain' : 'fill';
            if (st.imgFallbackEl) st.imgFallbackEl.style.display = 'none';
            if (st.statusOverlayEl) st.statusOverlayEl.style.display = 'none';
            if (st.statusDotEl) {
              st.statusDotEl.style.background = '#10b981';
              st.statusDotEl.style.boxShadow = '0 0 8px #10b981';
            }
            try {
              if (st.videoEl.buffered && st.videoEl.buffered.length > 0) {
                const idxB = st.videoEl.buffered.length - 1;
                const bStart = st.videoEl.buffered.start(idxB);
                const bEnd = st.videoEl.buffered.end(idxB);
                const initCushion = cctvBufferMode === 'smooth3s' ? 1.6 : 0.85;
                if (bEnd - bStart > initCushion + 0.35) {
                  st.videoEl.currentTime = Math.max(bStart, bEnd - initCushion);
                } else if (st.videoEl.currentTime < bStart) {
                  st.videoEl.currentTime = bStart;
                }
              }
            } catch (_) { }
            st.videoEl.play().catch(() => { });
          };

          sb.addEventListener('updateend', () => {
            st.appending = false;
            if (!st.startedPlayback && st.videoEl && st.videoEl.readyState >= 2 && st.videoEl.videoWidth > 0) {
              let bufSpan = 0;
              try {
                if (st.videoEl.buffered && st.videoEl.buffered.length > 0) {
                  const idxB = st.videoEl.buffered.length - 1;
                  bufSpan = st.videoEl.buffered.end(idxB) - st.videoEl.buffered.start(idxB);
                }
              } catch (_) { }
              if (bufSpan >= 0.02 || st.videoEl.readyState >= 2 || Date.now() - stOpenedAt > 650) {
                markSlotPlaying();
              }
            }
            try {
              if (!sb.updating && st.videoEl && st.videoEl.buffered && st.videoEl.buffered.length > 0) {
                const startB = st.videoEl.buffered.start(0);
                if (st.videoEl.currentTime - startB > 18) {
                  sb.remove(startB, st.videoEl.currentTime - 4);
                  return;
                }
              }
            } catch (_) { }
            pumpSlot(st);
          });

          st.videoEl.addEventListener('canplay', () => {
            if (!st.startedPlayback && st.videoEl && st.videoEl.readyState >= 3) {
              markSlotPlaying();
            }
          });
          pumpSlot(st);
        } catch (_) {
          st.failed = true;
          st.pendingChunks.length = 0;
          if (st.tileInfo && boundEpoch === cctvStreamEpoch) {
            st.fallbackPlayer = startWallBinaryStreamSession([st.tileInfo], shouldUseHdFn, boundEpoch);
          }
        }
      }, { once: true });
    };

    // Single lightweight telemetry timer for all visible tiles combined (zero canvas readbacks!)
    let lastMeasureAt = Date.now();
    telemetryTimer = setInterval(() => {
      if (cancelled || boundEpoch !== cctvStreamEpoch) return;
      const nowMs = Date.now();
      const dtSec = Math.max(0.25, (nowMs - lastMeasureAt) / 1000);
      lastMeasureAt = nowMs;
      const timeTxt = 'LIVE ' + new Date().toLocaleTimeString('en-GB', { hour12: false });

      for (let i = 0; i < slotStates.length; i++) {
        const st = slotStates[i];
        if (!st || st.failed || !st.videoEl) continue;
        if (!st.startedPlayback) {
          if (st.videoEl.readyState >= 2 && st.videoEl.videoWidth > 0 && st.videoEl.buffered && st.videoEl.buffered.length > 0) {
            try {
              const idxB = st.videoEl.buffered.length - 1;
              const bStart = st.videoEl.buffered.start(idxB);
              const bEnd = st.videoEl.buffered.end(idxB);
              if (bEnd - bStart >= 0.15) {
                st.startedPlayback = true;
                st.videoEl.style.display = 'block';
                if (st.imgFallbackEl) st.imgFallbackEl.style.display = 'none';
                if (st.statusOverlayEl) st.statusOverlayEl.style.display = 'none';
                st.videoEl.currentTime = bEnd - bStart > 0.9 ? Math.max(bStart, bEnd - 0.42) : bStart;
                st.videoEl.play().catch(() => { });
              }
            } catch (_) { }
          }
          continue;
        }
        const kbps = st.bytesCounter > 0 ? Math.max(40, Math.round((st.bytesCounter * 8) / (dtSec * 1000))) : (st.hd ? 420 : 135);
        st.bytesCounter = 0;

        if (st.videoEl.buffered && st.videoEl.buffered.length > 0) {
          const bLen = st.videoEl.buffered.length;
          const firstStart = st.videoEl.buffered.start(0);
          const lastStart = st.videoEl.buffered.start(bLen - 1);
          const bufEnd = st.videoEl.buffered.end(bLen - 1);

          // Auto-heal disjoint TimeRanges gaps (e.g. warm hub reconnect) so small tiles NEVER freeze!
          if (st.videoEl.currentTime < firstStart - 0.05) {
            try { st.videoEl.currentTime = firstStart + 0.04; } catch (_) { }
          } else if (bLen > 1 && st.videoEl.currentTime < lastStart - 0.05 && st.videoEl.currentTime >= st.videoEl.buffered.end(0) - 0.15) {
            try { st.videoEl.currentTime = Math.max(lastStart, bufEnd - 0.42); } catch (_) { }
          }

          const steadyTarget = cctvBufferMode === 'smooth3s' ? 2.6 : 1.25;
          const gentleCatchup = cctvBufferMode === 'smooth3s' ? 4.8 : 3.4;

          const curPos = Number(st.videoEl.currentTime || 0);
          if (st._lastPos !== undefined && Math.abs(curPos - st._lastPos) < 0.02) {
            st._stallTicks = (st._stallTicks || 0) + 1;
            if (st._stallTicks >= 2 && bufEnd - curPos > steadyTarget + 0.55) {
              try { st.videoEl.currentTime = Math.max(lastStart, bufEnd - steadyTarget); } catch (_) { }
              try { st.videoEl.play().catch(() => { }); } catch (_) { }
              st._stallTicks = 0;
            }
          } else {
            st._lastPos = curPos;
            st._stallTicks = 0;
          }

          const lagSec = Math.max(0, bufEnd - st.videoEl.currentTime);
          if (lagSec > 9.0) {
            try { st.videoEl.currentTime = Math.max(0, bufEnd - steadyTarget); } catch (_) { }
            try { if (st.videoEl.playbackRate !== 1.0) st.videoEl.playbackRate = 1.0; } catch (_) { }
          } else if (lagSec > gentleCatchup) {
            try { if (st.videoEl.playbackRate !== 1.03) st.videoEl.playbackRate = 1.03; } catch (_) { }
          } else if (lagSec <= steadyTarget + 0.25 && st.videoEl.playbackRate !== 1.0) {
            try { st.videoEl.playbackRate = 1.0; } catch (_) { }
          }
          const latencyMs = Math.round(Math.max(0.08, lagSec) * 1000);
          if (st.fpsBadgeEl) {
            st.fpsBadgeEl.textContent = 'MSE 1-Socket · ' + st.codec + ' · ' + latencyMs + 'ms · ' + kbps + ' kbps';
          }
        }
        if (st.timeBadgeEl) {
          st.timeBadgeEl.textContent = timeTxt;
        }
      }
    }, 1250);

    let muxWorker = null;
    let muxReconnectScheduled = false;
    const scheduleFullMuxReconnect = (isFatalBeforeStart) => {
      if (cancelled || muxReconnectScheduled || boundEpoch !== cctvStreamEpoch) return;
      muxReconnectScheduled = true;
      const anySlotPlayed = slotStates.some((s) => s && s.startedPlayback);
      if (isFatalBeforeStart && !anySlotPlayed) {
        const fb = startWallBinaryStreamSession(pageTiles, shouldUseHdFn, boundEpoch);
        cctvActiveWallMuxSession = fb;
        return;
      }
      setTimeout(() => {
        if (!cancelled && boundEpoch === cctvStreamEpoch && $('view-cameras') && $('view-cameras').classList.contains('active') && cctvActiveSubTab === 'live' && !($('cctvHdModal') && $('cctvHdModal').classList.contains('show'))) {
          renderCctvWall();
        }
      }, 2800);
    };

    const handleSlotError = (st, errObj) => {
      if (!st || cancelled || boundEpoch !== cctvStreamEpoch) return;
      st.failed = true;
      if (errObj && errObj.code === 'no_signal' && !st.startedPlayback) {
        if (markCctvChannelNoSignal(st.dvrId, st.channel, errObj.error || 'لا توجد صورة في هذه الكاميرا حالياً')) {
          return;
        }
      }
      if (errObj && errObj.code === 'bridge_fallback' && st.tileInfo && boundEpoch === cctvStreamEpoch) {
        st.fallbackPlayer = startWallBinaryStreamSession([st.tileInfo], shouldUseHdFn, boundEpoch);
        return;
      }
      if (errObj && errObj.code === 'stream_closed' && st.tileInfo && boundEpoch === cctvStreamEpoch) {
        setTimeout(() => {
          if (!cancelled && boundEpoch === cctvStreamEpoch && !($('cctvHdModal') && $('cctvHdModal').classList.contains('show'))) {
            st.fallbackPlayer = startNextGenVideoStreamSession({
              dvrId: st.dvrId,
              channel: st.channel,
              hd: st.hd,
              staggerMs: 120,
              videoEl: st.videoEl,
              imgFallbackEl: st.imgFallbackEl,
              statusOverlayEl: st.statusOverlayEl,
              statusDotEl: st.statusDotEl,
              fpsBadgeEl: st.fpsBadgeEl,
              timeBadgeEl: st.timeBadgeEl,
              codecBadgeEl: null,
            });
          }
        }, 900);
        return;
      }
      if (st.statusDotEl) st.statusDotEl.style.background = '#ef4444';
      if (st.statusOverlayEl && !st.startedPlayback) {
        st.statusOverlayEl.style.display = 'flex';
        st.statusOverlayEl.innerHTML =
          '<div style="font-size:18px;">📵</div>' +
          '<div style="font-weight:800;font-size:11.5px;color:#fca5a5;">' + esc((errObj && errObj.error) || 'بلا إشارة حالياً') + '</div>';
      }
    };

    (async () => {
      const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
      const baseOrigin = resolveCctvRelayOrigin();
      const absOrigin = baseOrigin || (window.location ? window.location.origin : '');
      const reqItems = slotStates.map((st) => ({
        dvr_id: st.dvrId,
        channel: st.channel,
        hd: st.hd,
        mode: 'copy',
      }));
      const muxQs = new URLSearchParams({ tab_sid: cctvTabSessionId });
      if (tok) muxQs.set('token', tok);
      const muxUrl = `${absOrigin}/api/cctv/mse-mux?${muxQs.toString()}`;

      // Offload all HTTP stream reading, binary framing, and 55ms chunk coalescing to a Dedicated Web Worker Thread!
      muxWorker = spawnCctvMuxWorker();
      if (muxWorker) {
        muxWorker.onmessage = (ev) => {
          if (cancelled || boundEpoch !== cctvStreamEpoch) return;
          const msg = ev.data || {};
          if (msg.type === 'meta') {
            const st = slotStates[msg.slotIdx];
            if (st && !st.failed) initSlotMediaSource(st, msg.meta || {});
          } else if (msg.type === 'chunks' && Array.isArray(msg.batch)) {
            for (let i = 0; i < msg.batch.length; i++) {
              const item = msg.batch[i];
              const st = slotStates[item.slotIdx];
              if (!st || st.failed || !item.buf) continue;
              const u8 = new Uint8Array(item.buf);
              st.bytesCounter += u8.byteLength;
              st.pendingChunks.push(u8);
              pumpSlot(st);
            }
          } else if (msg.type === 'slot_err') {
            handleSlotError(slotStates[msg.slotIdx], msg.err || {});
          } else if (msg.type === 'ended' || msg.type === 'fatal') {
            scheduleFullMuxReconnect(msg.type === 'fatal');
          }
        };
        muxWorker.postMessage({
          cmd: 'start',
          url: muxUrl,
          token: tok,
          body: { exclusive: true, items: reqItems },
        });
        return;
      }

      abortCtrl = new AbortController();
      try {
        const resp = await fetch(muxUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { Authorization: 'Bearer ' + tok } : {}),
          },
          body: JSON.stringify({ exclusive: true, items: reqItems }),
          signal: abortCtrl.signal,
        });
        if (!resp.ok || !resp.body) {
          throw new Error('MSE-MUX HTTP ' + resp.status);
        }

        const reader = resp.body.getReader();
        const textDec = new TextDecoder('utf-8');
        let acc = new Uint8Array(0);

        while (!cancelled && boundEpoch === cctvStreamEpoch) {
          const { done, value } = await reader.read();
          if (done || cancelled) break;
          if (!value || !value.byteLength) continue;

          if (acc.byteLength === 0) {
            acc = value;
          } else {
            const merged = new Uint8Array(acc.byteLength + value.byteLength);
            merged.set(acc, 0);
            merged.set(value, acc.byteLength);
            acc = merged;
          }

          let off = 0;
          while (off + 6 <= acc.byteLength) {
            const slotIdx = acc[off];
            const pktType = acc[off + 1];
            const len =
              ((acc[off + 2] << 24) >>> 0) +
              ((acc[off + 3] << 16) >>> 0) +
              ((acc[off + 4] << 8) >>> 0) +
              (acc[off + 5] >>> 0);
            if (off + 6 + len > acc.byteLength) break;

            const payload = acc.slice(off + 6, off + 6 + len);
            off += 6 + len;

            const st = slotStates[slotIdx];
            if (!st || st.failed) continue;

            if (pktType === 1) {
              let meta = {};
              try { meta = JSON.parse(textDec.decode(payload)); } catch (_) { }
              initSlotMediaSource(st, meta);
            } else if (pktType === 2) {
              st.bytesCounter += payload.byteLength;
              st.pendingChunks.push(payload);
              pumpSlot(st);
            } else if (pktType === 3) {
              let errObj = {};
              try { errObj = JSON.parse(textDec.decode(payload)); } catch (_) { }
              handleSlotError(st, errObj);
            }
          }

          if (off > 0) {
            acc = off === acc.byteLength ? new Uint8Array(0) : acc.slice(off);
          }
        }
      } catch (_) { }
    })();

    return {
      stop: () => {
        cancelled = true;
        if (telemetryTimer) {
          clearInterval(telemetryTimer);
          telemetryTimer = null;
        }
        if (muxWorker) {
          const wRef = muxWorker;
          muxWorker = null;
          try { wRef.postMessage({ cmd: 'stop' }); } catch (_) { }
          // Give the Worker 140ms to execute ctrl.abort() cleanly on the fetch stream before hard-terminating
          setTimeout(() => {
            try { wRef.terminate(); } catch (_) { }
          }, 140);
        }
        if (abortCtrl) {
          try { abortCtrl.abort(); } catch (_) { }
          abortCtrl = null;
        }
      },
    };
  }

  function renderCctvWall() {
    cctvStreamEpoch += 1;
    const myEpoch = cctvStreamEpoch;
    destroyAllActiveTilePlayers();
    const wall = $('cctvWallGrid');
    if (!wall) return;

    // Highlight active grid button (1, 4, 9, 16, 25, 36), active SD/HD quality button, and active Smart Zone button
    document.querySelectorAll('[data-cctv-grid]').forEach((b) => {
      const g = Number(b.getAttribute('data-cctv-grid') || 4);
      b.className = 'btn btn-sm ' + (g === cctvGridPreset ? 'btn-primary' : 'btn-ghost');
    });
    if ($('cctvZoneSelectDropdown')) {
      $('cctvZoneSelectDropdown').value = cctvActiveZone || 'all';
    }
    if ($('cctvSquareModeBtn')) {
      $('cctvSquareModeBtn').className = 'btn btn-sm ' + (cctvSquareTileMode ? 'btn-primary' : 'btn-ghost');
      $('cctvSquareModeBtn').textContent = cctvSquareTileMode ? '⬜ مربّع ✓' : '▭ مستطيل';
    }
    const effectiveBarQMode = cctvStreamQualityMode === 'main' ? 'main' : 'sub';
    document.querySelectorAll('[data-cctv-qmode]').forEach((b) => {
      const qm = b.getAttribute('data-cctv-qmode') || 'sub';
      b.className = 'btn btn-sm ' + (qm === effectiveBarQMode ? 'btn-primary' : 'btn-ghost');
    });
    document.querySelectorAll('[data-cctv-zone]').forEach((b) => {
      const z = b.getAttribute('data-cctv-zone') || 'all';
      b.className = 'btn btn-sm ' + (z === cctvActiveZone ? 'btn-primary' : 'btn-ghost');
    });
    renderCctvBranchPillsBar();
    renderCctvVmsTreeSidebar();
    if ($('cctvFleetMatrixPanel') && $('cctvFleetMatrixPanel').style.display !== 'none') {
      renderCctvFleetMatrixPanel();
    }

    applyCctvRoleVisibility();
    if (cctvSettings.super_only && !hasSuperAdminAccess()) {
      wall.style.gridTemplateColumns = '1fr';
      wall.innerHTML = '<div class="card" style="text-align:center;padding:42px;"><div style="font-size:34px;margin-bottom:8px;">🔒</div><div style="font-weight:800;font-size:16px;">تم حصر مشاهدة كاميرات الفروع والمخازن بحساب السوبر أدمن فقط</div></div>';
      return;
    }

    if (!cctvDvrs.length) {
      wall.style.gridTemplateColumns = '1fr';
      wall.innerHTML =
        '<div class="card" style="text-align:center;padding:44px 24px;">' +
        '<div style="font-size:40px;margin-bottom:10px;">🎥</div>' +
        '<div style="font-weight:800;font-size:17px;margin-bottom:6px;">غرفة المراقبة الحية لأجهزة Dahua DVR جاهزة للتشغيل</div>' +
        '<div class="hint" style="max-width:620px;margin:0 auto 16px;line-height:1.65;">' +
        'أضف أجهزة الـ DVR الخاصة بالمقر الرئيسي أو الفروع والمخازن الخارجية، وتابع جميع الكاميرات في شاشة موحّدة.' +
        '</div>' +
        '<button type="button" class="btn btn-primary" id="cctvEmptyAddBtn">➕ إضافة أول جهاز Dahua DVR الآن</button>' +
        '</div>';
      const emptyBtn = $('cctvEmptyAddBtn');
      if (emptyBtn) {
        emptyBtn.addEventListener('click', () => {
          switchCctvMainSubTab('manage');
          const pnl = $('cctvManagePanel');
          if (pnl) { pnl.style.display = 'block'; refreshCctvBridgeDevicesDropdown(); }
        });
      }
      if ($('cctvPageWrap')) $('cctvPageWrap').style.display = 'none';
      if ($('cctvActiveStatsBadge')) $('cctvActiveStatsBadge').textContent = '';
      return;
    }

    const computed = getVisibleCctvTiles();
    const pageTiles = computed.pageTiles || [];
    const allTiles = computed.allTiles || [];
    const totalPages = computed.totalPages || 1;
    const perPage = Math.max(1, Number(cctvGridPreset || 4));
    cctvRenderedPageTiles = pageTiles.slice();

    if (!pageTiles.length) {
      wall.style.gridTemplateColumns = '1fr';
      wall.innerHTML = '<div class="card" style="text-align:center;padding:32px;"><div class="hint">لا توجد كاميرات معروضة في هذا الفلتر حالياً (يمكنك إلغاء «🙈 إخفاء الفارغ» لإظهار جميع القنوات).</div></div>';
      return;
    }

    const pageWrap = $('cctvPageWrap');
    const pageSel = $('cctvPageSelect');
    if (pageWrap && pageSel) {
      if (totalPages > 1) {
        pageWrap.style.display = 'inline-flex';
        const pOpts = [];
        for (let p = 0; p < totalPages; p++) {
          const fromN = p * perPage + 1;
          const toN = Math.min(allTiles.length, (p + 1) * perPage);
          pOpts.push('<option value="' + p + '">صفحة ' + (p + 1) + '/' + totalPages + ' (' + fromN + '–' + toN + ')</option>');
        }
        pageSel.innerHTML = pOpts.join('');
        pageSel.value = String(cctvChannelPage);
      } else {
        pageWrap.style.display = 'none';
      }
    }

    applyCctvWallGeometry(wall);

    const shouldUseHdForTile = (tileKey) => {
      const ov = cctvTileStreamOverride.get(tileKey);
      if (ov === 'hd') return true;
      if (ov === 'sd') return false;
      if (cctvStreamQualityMode === 'main') {
        // VMS Bandwidth & CPU Guard: auto-cap simultaneous Main HD to <= 4 tiles (1x1 / 2x2)
        // so 9/16/25-camera walls never choke 1Mbps branch VDSL upload or spawn 20+ HD transcoders.
        // Individual tiles can still be forced to HD via their SD/HD badge, and enlarging opens Full HD.
        if (pageTiles.length <= 4) return true;
        if (cctvFocusedTileKey && cctvFocusedTileKey === tileKey) return true;
        return false;
      }
      if (cctvStreamQualityMode === 'sub') return false;
      if (pageTiles.length >= 2) {
        if (cctvFocusedTileKey && cctvFocusedTileKey === tileKey) return true;
        return false;
      }
      return true;
    };

    const qualitySummaryLabel = (cctvStreamQualityMode === 'main' && pageTiles.length <= 4)
      ? 'Main Stream HD'
      : (cctvStreamQualityMode === 'main' ? 'Smart SD (HD ≤4)' : 'Sub Stream SD');

    if ($('cctvActiveStatsBadge')) {
      $('cctvActiveStatsBadge').textContent =
        (cctvLivePlaying ? '● LIVE' : '⏸ متوقف') +
        ' · ' + pageTiles.length + '/' + allTiles.length + ' كاميرا (' + (cctvGridCols * cctvGridCols) + ' Grid)' +
        ' · Binary Push' +
        ' · ' + qualitySummaryLabel;
    }

    const fitCss = cctvAspectFitMode === 'contain' ? 'contain' : 'fill';

    wall.innerHTML = pageTiles.map((t, idx) => {
      const tileId = buildCctvTileDomId(t.dvrId, t.channel);
      const tileKey = t.dvrId + ':' + t.channel;
      const isTileHd = shouldUseHdForTile(tileKey);
      const isFocused = cctvFocusedTileKey === tileKey && pageTiles.length > 1;
      const cachedFrame = cctvFrameVault.get(tileKey);
      const hasCached = Boolean(cachedFrame && (cachedFrame.blob || cachedFrame.src));
      const isRec = cctvActiveRecorders.has(tileKey);
      const fav = isChannelFav(t.dvrId, t.channel);
      const hasMic = hasChannelAudio(t.dvr, t.channel);
      const playingAud = isAudioPlayingFor(t.dvrId, t.channel);
      const scannedNoMic = Boolean(t.dvr && t.dvr.audio_scanned && !hasMic);
      const audBg = playingAud ? 'rgba(16,185,129,0.94)' : 'rgba(15,23,42,0.84)';
      const audClr = playingAud ? '#ffffff' : (hasMic ? '#34d399' : '#94a3b8');
      const audBdr = playingAud ? '#34d399' : (hasMic ? 'rgba(52,211,153,0.45)' : 'rgba(148,163,184,0.24)');
      const audTxt = playingAud ? '🔊' : '🔇';
      const audTitle = playingAud
        ? 'كتم الصوت المباشر لهذه الكاميرا'
        : (hasMic ? 'تشغيل الصوت المباشر (مزوّدة بمايكروفون)' : (scannedNoMic ? 'غير مزوّدة بمايكروفون' : 'تشغيل الصوت المباشر'));
      const bdrStyle = isRec
        ? '2px solid #ef4444'
        : (isFocused
          ? '2px solid #38bdf8'
          : (isTileHd ? '1px solid rgba(52,211,153,0.45)' : '1px solid rgba(148,163,184,0.16)'));
      const streamTagBg = isTileHd ? 'linear-gradient(135deg,#059669,#10b981)' : 'rgba(15,23,42,0.86)';
      const streamTagTxt = isTileHd ? 'HD' : 'SD';
      const minH = '0px';
      const mediaActiveCls = (isRec || playingAud) ? ' cctv-tile-media-active' : '';
      return (
        '<div class="cctv-tile' + mediaActiveCls + '" id="' + tileId + '"' + (isCctvTouchDevice ? '' : ' draggable="true"') + ' data-tile-idx="' + idx + '" data-tile-key="' + esc(tileKey) + '" style="position:relative;background:#000000;border-radius:10px;overflow:hidden;width:100%;height:100%;min-height:' + minH + ';border:' + bdrStyle + ';display:flex;align-items:center;justify-content:center;cursor:pointer;box-shadow:0 4px 16px rgba(0,0,0,0.42);user-select:none;contain:layout paint style;">' +
        '<video id="' + tileId + '_vid" data-tile-key="' + esc(tileKey) + '" muted playsinline autoplay style="position:absolute;inset:0;z-index:2;width:100%;height:100%;object-fit:' + fitCss + ';display:none;background:#000000;transform-origin:center center;transition:transform 0.07s ease-out;will-change:transform;"></video>' +
        '<img id="' + tileId + '_img" data-tile-key="' + esc(tileKey) + '" alt="cam" draggable="false" data-last-src="' + (hasCached ? '1' : '') + '" style="position:absolute;inset:0;z-index:1;width:100%;height:100%;object-fit:' + fitCss + ';display:' + (hasCached ? 'block' : 'none') + ';background:#000000;transform-origin:center center;transition:transform 0.07s ease-out;">' +
        '<div id="' + tileId + '_msg" style="position:absolute;inset:0;z-index:3;background:rgba(2,6,23,0.74);color:#94a3b8;font-size:12px;padding:14px;text-align:center;line-height:1.5;display:' + (hasCached ? 'none' : 'flex') + ';flex-direction:column;align-items:center;justify-content:center;gap:5px;pointer-events:none;">⚡ جاري الاتصال بالكاميرا...</div>' +
        /* شارة الاسم الدائمة الأنيقة أعلى اليمين بدون حجب الصورة */
        '<div class="cctv-tile-hud cctv-tile-title-pill">' +
        '<span id="' + tileId + '_dot" style="width:7px;height:7px;border-radius:50%;background:' + (hasCached ? '#10b981' : '#f59e0b') + ';box-shadow:0 0 7px ' + (hasCached ? '#10b981' : '#f59e0b') + ';flex-shrink:0;"></span>' +
        '<span style="color:#f8fafc;font-weight:800;font-size:11.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">' + esc(t.branchName) + ' · ' + esc(t.camLabel) + (hasMic ? ' <span style="color:#34d399;font-size:10.5px;">🎙️</span>' : '') + '</span>' +
        '</div>' +
        /* معلومات التدفق أعلى اليسار (تظهر فقط عند تمرير الماوس) */
        '<div class="cctv-tile-hud cctv-tile-hover-hud" data-hud-interactive="1" style="position:absolute;top:7px;left:8px;z-index:4;display:flex;align-items:center;gap:4px;">' +
        '<button type="button" id="' + tileId + '_qbadge" data-cctv-toggle-q="' + idx + '" style="padding:1px 7px;border-radius:999px;font-size:10px;font-weight:800;color:#ffffff;background:' + streamTagBg + ';border:1px solid rgba(255,255,255,0.22);cursor:pointer;" title="تبديل SD / HD لهذه الكاميرا">' + streamTagTxt + '</button>' +
        '<span id="' + tileId + '_fps" class="mono cctv-tile-meta-tag" style="padding:1px 6px;border-radius:999px;font-size:9.5px;font-weight:700;color:#38bdf8;background:rgba(2,6,23,0.78);border:1px solid rgba(56,189,248,0.25);">LIVE</span>' +
        '<span id="' + tileId + '_time" class="mono cctv-tile-meta-tag" style="padding:1px 6px;border-radius:999px;color:#cbd5e1;font-size:9.5px;background:rgba(2,6,23,0.72);"></span>' +
        '</div>' +
        /* شريط الأدوات السريع أسفل الكاميرا (يظهر بانسيابية عند تمرير الماوس فقط) */
        '<div class="cctv-tile-hud cctv-tile-hover-hud" data-hud-interactive="1" style="position:absolute;bottom:7px;left:8px;z-index:4;display:flex;gap:4px;padding:3px 5px;border-radius:9px;background:rgba(2,6,23,0.74);backdrop-filter:blur(6px);border:1px solid rgba(148,163,184,0.2);">' +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-hd="' + idx + '" style="height:24px;padding:1px 7px;font-size:10.5px;background:rgba(14,165,233,0.2);color:#38bdf8;border-color:rgba(56,189,248,0.45);font-weight:800;" title="تكبير سينمائي Full HD">⛶' + (cctvGridCols >= 4 ? '' : ' تكبير') + '</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-audio="' + idx + '" style="height:24px;padding:1px 6px;font-size:11px;font-weight:800;background:' + audBg + ';color:' + audClr + ';border-color:' + audBdr + ';opacity:' + (scannedNoMic && !playingAud ? '0.48' : '1') + ';" title="' + audTitle + '">' + audTxt + '</button>' +
        (String(currentAdminRole || '').toLowerCase() !== 'viewer'
          ? ('<button type="button" class="btn ' + (isTalkActiveFor(t.dvrId, t.channel) ? 'cctv-talk-live' : 'btn-ghost') + ' btn-sm" data-cctv-talk="' + idx + '" style="height:24px;padding:1px 6px;font-size:11px;font-weight:800;background:rgba(15,23,42,0.84);color:#fbbf24;border-color:rgba(251,191,36,0.42);" title="التحدث بالمايكروفون مع الموظفين عبر سماعة الكاميرا">' + (isTalkActiveFor(t.dvrId, t.channel) ? '🎙️ حي' : '🎙️') + '</button>')
          : '') +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-snap="' + idx + '" style="height:24px;padding:1px 6px;font-size:11px;background:rgba(15,23,42,0.82);color:#f8fafc;border-color:rgba(148,163,184,0.25);" title="حفظ لقطة صورة فورية">📸</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" id="' + tileId + '_recbtn" data-cctv-rec="' + idx + '" style="height:24px;padding:1px 6px;font-size:10.5px;font-weight:800;background:' + (isRec ? 'rgba(239,68,68,0.92)' : 'rgba(15,23,42,0.82)') + ';color:' + (isRec ? '#ffffff' : '#fca5a5') + ';border-color:' + (isRec ? '#ef4444' : 'rgba(248,113,113,0.3)') + ';" title="تسجيل فيديو مباشر وتنزيله">' + (isRec ? '⏹ حفظ' : '🔴') + '</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-fav="' + idx + '" style="height:24px;padding:1px 6px;font-size:11px;background:rgba(15,23,42,0.82);color:' + (fav ? '#fbbf24' : '#cbd5e1') + ';border-color:rgba(148,163,184,0.25);" title="إضافة/إزالة من المفضلة">' + (fav ? '⭐' : '☆') + '</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-cctv-tag-tile="' + esc(tileKey) + '" style="height:24px;padding:1px 6px;font-size:11px;background:rgba(15,23,42,0.82);color:#EAC089;border-color:rgba(217,160,91,0.35);" title="تصنيف الكاميرا (كاشير · مخزن · مدخل)">🏷️</button>' +
        '</div>' +
        '</div>'
      );
    }).join('');

    pageTiles.forEach((tileInfo, idx) => {
      const tileId = buildCctvTileDomId(tileInfo.dvrId, tileInfo.channel);
      const tileEl = $(tileId);
      const vidEl = $(tileId + '_vid');
      const imgEl = $(tileId + '_img');
      if (imgEl) {
        const cFr = cctvFrameVault.get(tileInfo.dvrId + ':' + tileInfo.channel);
        if (cFr && cFr.blob) {
          const warmObjUrl = URL.createObjectURL(cFr.blob);
          imgEl._cctvObjUrl = warmObjUrl;
          imgEl.src = warmObjUrl;
          imgEl.dataset.lastSrc = '1';
        } else if (cFr && cFr.src) {
          imgEl.src = cFr.src;
          imgEl.dataset.lastSrc = '1';
        }
      }
      if (tileEl) {
        const tk = tileInfo.dvrId + ':' + tileInfo.channel;
        let tileDrag = false;
        let tileDragStart = { x: 0, y: 0 };
        const applyTileZoom = () => {
          const st = cctvTileZoomState.get(tk) || { scale: 1, x: 0, y: 0 };
          if (st.scale <= 1.01) {
            st.scale = 1; st.x = 0; st.y = 0;
          }
          const tf = 'translate(' + st.x + 'px, ' + st.y + 'px) scale(' + st.scale.toFixed(2) + ')';
          if (vidEl) vidEl.style.transform = tf;
          if (imgEl) imgEl.style.transform = tf;
        };
        applyTileZoom();

        // Drag & Drop Camera Swapping across the Multi-View Grid
        tileEl.addEventListener('dragstart', (ev) => {
          const st = cctvTileZoomState.get(tk);
          if (st && st.scale > 1.01) {
            ev.preventDefault();
            return;
          }
          cctvDragSourceKey = tk;
          tileEl.style.opacity = '0.65';
          try { ev.dataTransfer.setData('text/plain', tk); } catch (_) { }
        });
        tileEl.addEventListener('dragend', () => {
          tileEl.style.opacity = '1';
          document.querySelectorAll('.cctv-tile').forEach((el) => {
            el.style.outline = '';
          });
        });
        tileEl.addEventListener('dragover', (ev) => {
          ev.preventDefault();
          tileEl.style.outline = '2px dashed #38bdf8';
        });
        tileEl.addEventListener('dragleave', () => {
          tileEl.style.outline = '';
        });
        tileEl.addEventListener('drop', (ev) => {
          ev.preventDefault();
          tileEl.style.outline = '';
          const srcKey = cctvDragSourceKey || (ev.dataTransfer && ev.dataTransfer.getData('text/plain'));
          if (!srcKey || srcKey === tk) return;
          const currentOrder = allTiles.map((it) => it.dvrId + ':' + it.channel);
          const fromIdx = currentOrder.indexOf(srcKey);
          const toIdx = currentOrder.indexOf(tk);
          if (fromIdx !== -1 && toIdx !== -1) {
            const temp = currentOrder[fromIdx];
            currentOrder[fromIdx] = currentOrder[toIdx];
            currentOrder[toIdx] = temp;
            cctvCustomLayoutOrder = currentOrder;
            renderCctvWall();
            toast('🔄 تم تبديل مكان الكاميرا — اضغط «💾 حفظ Layout» لتثبيت هذا الترتيب');
          }
        });

        // Direct in-tile mouse-wheel digital zoom (1x -> 4.5x)
        tileEl.addEventListener('wheel', (ev) => {
          ev.preventDefault();
          const st = cctvTileZoomState.get(tk) || { scale: 1, x: 0, y: 0 };
          const delta = ev.deltaY < 0 ? 0.3 : -0.3;
          st.scale = Math.max(1, Math.min(4.5, st.scale + delta));
          if (st.scale <= 1.01) { st.scale = 1; st.x = 0; st.y = 0; }
          cctvTileZoomState.set(tk, st);
          applyTileZoom();
        }, { passive: false });

        tileEl.addEventListener('pointerdown', (ev) => {
          if (ev.target.closest('button')) return;
          const st = cctvTileZoomState.get(tk);
          if (st && st.scale > 1.01) {
            tileDrag = true;
            tileDragStart = { x: ev.clientX - st.x, y: ev.clientY - st.y };
            try { tileEl.setPointerCapture(ev.pointerId); } catch (_) { }
          }
        });
        tileEl.addEventListener('pointermove', (ev) => {
          if (!tileDrag) return;
          const st = cctvTileZoomState.get(tk);
          if (st && st.scale > 1.01) {
            st.x = ev.clientX - tileDragStart.x;
            st.y = ev.clientY - tileDragStart.y;
            applyTileZoom();
          }
        });
        tileEl.addEventListener('pointerup', () => { tileDrag = false; });

        tileEl.addEventListener('click', (ev) => {
          if (ev.target.closest('button')) return;
          if (Date.now() - cctvLastWallSwipeAt < 360) return;
          const st = cctvTileZoomState.get(tk);
          if (st && st.scale > 1.01) return;
          const freshAll = getVisibleCctvTiles().allTiles || allTiles;
          const exactIdx = freshAll.findIndex((x) => (x.dvrId + ':' + x.channel) === tk);
          openCctvHdModal(freshAll, exactIdx !== -1 ? exactIdx : (cctvChannelPage * perPage + idx));
        });
      }
    });

    if (!cctvLivePlaying) return;

    // Background 1-time non-blocking WebRTC UDP capability probe (never delays initial wall paint or opens multiple :8787 TCP threads!)
    if (
      cctvEngineMode === 'webrtc' &&
      cctvWebRtcAvailableState === 'unknown' &&
      typeof RTCPeerConnection !== 'undefined' &&
      window.location &&
      window.location.protocol === 'http:' &&
      pageTiles.length === 1
    ) {
      cctvWebRtcAvailableState = 'probing';
      cctvWebRtcCheckedAt = Date.now();
      (async () => {
        let testPc = null;
        try {
          const t0Tile = pageTiles[0];
          testPc = new RTCPeerConnection({ iceServers: [] });
          testPc.addTransceiver('video', { direction: 'recvonly' });
          const connectedP = new Promise((resolve, reject) => {
            const tm = setTimeout(() => reject(new Error('udp_blocked')), 2200);
            testPc.ontrack = () => { clearTimeout(tm); resolve(true); };
            testPc.oniceconnectionstatechange = () => {
              if (!testPc) return;
              if (testPc.iceConnectionState === 'connected' || testPc.iceConnectionState === 'completed') {
                clearTimeout(tm);
                resolve(true);
              } else if (testPc.iceConnectionState === 'failed') {
                clearTimeout(tm);
                reject(new Error('ice_failed'));
              }
            };
          });
          const off = await testPc.createOffer();
          await testPc.setLocalDescription(off);
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'webrtc_whep',
            payload: {
              dvr_id: t0Tile.dvrId,
              channel: t0Tile.channel,
              hd: false,
              offer_sdp: (testPc.localDescription && testPc.localDescription.sdp) || off.sdp,
              host_hint: window.location.hostname || '',
            },
          });
          if (!res || !res.ok || !res.answer_sdp) throw new Error('whep_err');
          await testPc.setRemoteDescription({ type: 'answer', sdp: res.answer_sdp });
          await connectedP;
          cctvWebRtcAvailableState = 'ok';
          cctvWebRtcCheckedAt = Date.now();
          try { testPc.close(); } catch (_) { }
          testPc = null;
        } catch (_) {
          cctvWebRtcAvailableState = 'blocked';
          cctvWebRtcCheckedAt = Date.now();
          if (testPc) { try { testPc.close(); } catch (__) { } }
        }
      })();
    }

    // Smart Engine Dispatch:
    // Keep ALL multi-camera grids (>= 2 tiles) on the 1-Socket Dedicated Worker MSE-MUX engine so the browser
    // NEVER opens 4–9 parallel connections or hits HTTP/1.1 connection limits; use direct single-session only for 1x1!
    if (cctvWebRtcAvailableState === 'ok' && pageTiles.length === 1) {
      pageTiles.forEach((tileInfo, idx) => {
        const tileKey = tileInfo.dvrId + ':' + tileInfo.channel;
        const tileId = buildCctvTileDomId(tileInfo.dvrId, tileInfo.channel);
        const wantHd = Boolean(shouldUseHdForTile(tileKey));
        const p = startNextGenVideoStreamSession({
          dvrId: tileInfo.dvrId,
          channel: tileInfo.channel,
          hd: wantHd,
          staggerMs: idx * 60,
          videoEl: $(tileId + '_vid'),
          imgFallbackEl: $(tileId + '_img'),
          statusOverlayEl: $(tileId + '_msg'),
          statusDotEl: $(tileId + '_dot'),
          fpsBadgeEl: $(tileId + '_fps'),
          timeBadgeEl: $(tileId + '_time'),
          codecBadgeEl: null,
          onOffline: () => {
            if (myEpoch === cctvStreamEpoch) {
              startWallBinaryStreamSession([tileInfo], shouldUseHdForTile, myEpoch);
            }
          },
        });
        cctvActiveTilePlayers.set(tileKey, p);
      });
      return;
    }

    if (!getCctvMediaSourceCtor()) {
      cctvActiveWallMuxSession = startWallBinaryStreamSession(pageTiles, shouldUseHdForTile, myEpoch);
      return;
    }
    cctvActiveWallMuxSession = startMultiplexedWallMseSession(pageTiles, shouldUseHdForTile, myEpoch);
  }

  function paintBlobToImgAsync(imgEl, blob, onPainted) {
    if (!imgEl || !blob) return;
    if (imgEl._cctvDecoding) {
      // Drop intermediate frames if rasterizer is still busy decoding the previous frame — 0ms UI lag!
      imgEl._cctvPendingBlob = { blob, onPainted };
      return;
    }
    imgEl._cctvDecoding = true;
    const nextUrl = URL.createObjectURL(blob);
    const prevUrl = imgEl._cctvObjUrl || '';
    imgEl._cctvObjUrl = nextUrl;
    imgEl.src = nextUrl;
    if (imgEl.dataset.lastSrc !== '1') imgEl.dataset.lastSrc = '1';
    imgEl.style.display = 'block';

    const finishDecode = () => {
      if (prevUrl && prevUrl !== nextUrl) {
        try { URL.revokeObjectURL(prevUrl); } catch (_) { }
      }
      if (typeof onPainted === 'function') {
        try { onPainted(); } catch (_) { }
      }
      imgEl._cctvDecoding = false;
      const pend = imgEl._cctvPendingBlob;
      if (pend) {
        imgEl._cctvPendingBlob = null;
        paintBlobToImgAsync(imgEl, pend.blob, pend.onPainted);
      }
    };

    if (typeof imgEl.decode === 'function') {
      imgEl.decode().then(finishDecode).catch(finishDecode);
    } else {
      setTimeout(finishDecode, 16);
    }
  }

  function startWallBinaryStreamSession(pageTiles, shouldUseHdFn, boundEpoch) {
    if (!Array.isArray(pageTiles) || !pageTiles.length) return null;
    let cancelled = false;
    let abortCtrl = new AbortController();
    let fallbackStarted = false;

    const triggerPollingFallback = () => {
      if (cancelled || fallbackStarted || boundEpoch !== cctvStreamEpoch) return;
      fallbackStarted = true;
      startUnifiedWallStreamLoop(pageTiles, shouldUseHdFn, boundEpoch);
    };

    (async () => {
      const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
      const baseOrigin = resolveCctvRelayOrigin();
      const muxUrl = `${baseOrigin}/api/cctv/mse-mux` + (tok ? `?token=${encodeURIComponent(tok)}` : '');
      const reqItems = pageTiles.map((t) => {
        const key = t.dvrId + ':' + t.channel;
        return {
          dvr_id: t.dvrId,
          channel: t.channel,
          hd: typeof shouldUseHdFn === 'function' ? Boolean(shouldUseHdFn(key)) : false,
        };
      });

      try {
        const resp = await fetch(muxUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { Authorization: 'Bearer ' + tok } : {}),
          },
          body: JSON.stringify({ format: 'mjpeg-mux', exclusive: false, items: reqItems }),
          signal: abortCtrl.signal,
        });
        if (!resp.ok || !resp.body) {
          triggerPollingFallback();
          return;
        }
        const reader = resp.body.getReader();
        const textDec = new TextDecoder('utf-8');
        let acc = new Uint8Array(0);

        while (!cancelled && boundEpoch === cctvStreamEpoch) {
          const { done, value } = await reader.read();
          if (done || cancelled) break;
          if (!value || !value.byteLength) continue;

          if (acc.byteLength === 0) {
            acc = value;
          } else {
            const merged = new Uint8Array(acc.byteLength + value.byteLength);
            merged.set(acc, 0);
            merged.set(value, acc.byteLength);
            acc = merged;
          }

          let off = 0;
          const latestPerSlot = new Map();
          while (off + 6 <= acc.byteLength) {
            const slotIdx = acc[off];
            const pktType = acc[off + 1];
            const len =
              ((acc[off + 2] << 24) >>> 0) +
              ((acc[off + 3] << 16) >>> 0) +
              ((acc[off + 4] << 8) >>> 0) +
              (acc[off + 5] >>> 0);
            if (off + 6 + len > acc.byteLength) break;

            if (pktType === 4 && len > 9 && slotIdx < pageTiles.length) {
              const dv = new DataView(acc.buffer, acc.byteOffset + off + 6, 9);
              const frameAt = dv.getFloat64(0, false);
              const flags = dv.getUint8(8);
              const jpgSlice = acc.slice(off + 15, off + 6 + len);
              // Keep ONLY the newest frame per camera in this TCP read chunk so coalesced frames NEVER play in slow motion!
              latestPerSlot.set(slotIdx, { frameAt, flags, jpgSlice });
            } else if (pktType === 3 && slotIdx < pageTiles.length) {
              const tileInfo = pageTiles[slotIdx];
              let stObj = {};
              try { stObj = JSON.parse(textDec.decode(acc.subarray(off + 6, off + 6 + len))); } catch (_) { }
              if (tileInfo && stObj.dead) {
                if (cctvSettings.auto_hide_empty !== false) {
                  markCctvChannelNoSignal(tileInfo.dvrId, tileInfo.channel, stObj.error);
                } else {
                  const dom = findTileDomByKey(tileInfo.dvrId + ':' + tileInfo.channel);
                  if (dom && dom.dotEl) dom.dotEl.style.background = '#ef4444';
                  if (dom && dom.msgEl && (!dom.imgEl || !dom.imgEl.dataset.lastSrc)) {
                    dom.msgEl.style.display = 'flex';
                    dom.msgEl.textContent = '📵 ' + (stObj.error || 'بلا إشارة');
                  }
                }
              } else if (tileInfo && stObj.offline) {
                const dom = findTileDomByKey(tileInfo.dvrId + ':' + tileInfo.channel);
                if (dom && dom.dotEl) {
                  dom.dotEl.style.background = '#ef4444';
                  dom.dotEl.style.boxShadow = '0 0 7px #ef4444';
                }
                if (dom && dom.msgEl && (!dom.imgEl || !dom.imgEl.dataset.lastSrc)) {
                  dom.msgEl.style.display = 'flex';
                  dom.msgEl.textContent = stObj.error || '🔌 راوتر الفرع غير متصل حالياً';
                }
              }
            }
            off += 6 + len;
          }

          if (latestPerSlot.size > 0) {
            for (const [slotIdx, fr] of latestPerSlot.entries()) {
              const tileInfo = pageTiles[slotIdx];
              if (!tileInfo) continue;
              const isHd = (fr.flags & 1) === 1;
              const isRtsp = (fr.flags & 2) === 2;
              const tileKey = tileInfo.dvrId + ':' + tileInfo.channel;
              const dom = findTileDomByKey(tileKey);
              const byteLen = fr.jpgSlice.byteLength;
              const blob = new Blob([fr.jpgSlice], { type: 'image/jpeg' });
              let trk = cctvTileFpsTracker.get(tileKey);
              const nowSec = Date.now();
              if (!trk) {
                trk = { count: 1, bytes: byteLen, winStart: nowSec, fps: 15, kbps: Math.round((byteLen * 8) / 1000) };
                cctvTileFpsTracker.set(tileKey, trk);
              } else {
                trk.count += 1;
                trk.bytes += byteLen;
                const elapsed = nowSec - trk.winStart;
                if (elapsed >= 1000) {
                  trk.fps = Math.min(25, Math.max(1, Math.round((trk.count * 1000) / elapsed)));
                  trk.kbps = Math.max(32, Math.round((trk.bytes * 8) / elapsed));
                  trk.count = 0;
                  trk.bytes = 0;
                  trk.winStart = nowSec;
                }
              }
              cctvFrameVault.set(tileKey, {
                blob,
                at: fr.frameAt || nowSec,
                transport: isRtsp ? 'rtsp_router' : 'router',
                hd: isHd,
                fps: trk.fps,
                kbps: trk.kbps,
              });
              if (cctvFrameVault.size > 64) {
                const oldestK = cctvFrameVault.keys().next().value;
                cctvFrameVault.delete(oldestK);
              }
              if (dom && dom.imgEl && !document.hidden) {
                paintBlobToImgAsync(dom.imgEl, blob, () => {
                  if (dom.msgEl) dom.msgEl.style.display = 'none';
                  if (dom.dotEl) {
                    dom.dotEl.style.background = '#10b981';
                    dom.dotEl.style.boxShadow = '0 0 7px #10b981';
                  }
                  if (dom.fpsEl) dom.fpsEl.textContent = trk.fps + ' FPS';
                  if (dom.qEl) {
                    dom.qEl.textContent = isHd ? 'HD ⚡' : 'SD';
                    dom.qEl.style.background = isHd ? 'linear-gradient(135deg,#059669,#10b981)' : 'rgba(15,23,42,0.86)';
                  }
                  if (dom.timeEl) {
                    dom.timeEl.textContent = new Date(Number(fr.frameAt || nowSec)).toLocaleTimeString('en-GB', { hour12: false });
                  }
                  const activeRec = cctvActiveRecorders.get(tileKey);
                  if (activeRec && activeRec.ctx && activeRec.canvas) {
                    try { activeRec.ctx.drawImage(dom.imgEl, 0, 0, activeRec.canvas.width, activeRec.canvas.height); } catch (_) { }
                  }
                });
              }
            }
          }

          if (off > 0) {
            acc = off === acc.byteLength ? new Uint8Array(0) : acc.slice(off);
          }
        }
        if (!cancelled && boundEpoch === cctvStreamEpoch) {
          triggerPollingFallback();
        }
      } catch (_) {
        if (!cancelled && boundEpoch === cctvStreamEpoch) {
          triggerPollingFallback();
        }
      }
    })();

    return {
      stop: () => {
        cancelled = true;
        try { abortCtrl.abort(); } catch (_) { }
      },
    };
  }

  function findTileDomByKey(tileKey) {
    const tiles = document.querySelectorAll('#cctvWallGrid .cctv-tile');
    for (let i = 0; i < tiles.length; i++) {
      const el = tiles[i];
      if (el.getAttribute('data-tile-key') === tileKey) {
        const pfx = el.id;
        return {
          tileEl: el,
          vidEl: $(pfx + '_vid'),
          imgEl: $(pfx + '_img'),
          msgEl: $(pfx + '_msg'),
          dotEl: $(pfx + '_dot'),
          fpsEl: $(pfx + '_fps'),
          timeEl: $(pfx + '_time'),
          qEl: $(pfx + '_qbadge'),
        };
      }
    }
    return null;
  }

  // Unified Single-Request Batch Streaming Engine (poll_wall_frames) + 3-Second Smooth Jitter Buffer:
  // Strictly resolves each tile by its unique `data-tile-key` (`dvrId:channel`) so two cameras can NEVER cross over!
  function startUnifiedWallStreamLoop(pageTiles, shouldUseHdFn, boundEpoch) {
    if (!Array.isArray(pageTiles) || !pageTiles.length) return;
    const sinceMap = new Map();    // tileKey -> lastAt timestamp
    const sinceSeqMap = new Map(); // tileKey -> last RTSP sequence number
    const playoutQueues = new Map(); // tileKey -> { ready: boolean, prebuffering: boolean, frames: Array<{ b64, at, seq }>, mime, transport, hd }
    const isLargeGrid = pageTiles.length > 6;
    const paceMs = isLargeGrid
      ? (pageTiles.length > 16 ? 210 : 145)
      : (cctvBufferMode === 'smooth3s' ? 160 : (cctvGridCols === 1 ? 80 : 105));

    const renderFrameToTile = (tileInfo, _unusedIdx, b64Str, frameAt, mime, transport, isHd, bufSecText) => {
      const tileKey = tileInfo.dvrId + ':' + tileInfo.channel;
      const dom = findTileDomByKey(tileKey);
      if (!dom || !dom.imgEl || !b64Str) return;
      // Never draw an <img> snapshot over an actively playing hardware <video> element!
      if (dom.vidEl && dom.vidEl.style.display !== 'none' && dom.vidEl.readyState >= 2) {
        dom.imgEl.style.display = 'none';
        return;
      }
      const imgEl = dom.imgEl;
      const msgEl = dom.msgEl;
      const dotEl = dom.dotEl;
      const timeEl = dom.timeEl;
      const qEl = dom.qEl;
      const fpsEl = dom.fpsEl;

      const dUrl = 'data:' + (mime || 'image/jpeg') + ';base64,' + b64Str;
      const byteApprox = Math.round((b64Str.length * 3) / 4);
      let trk = cctvTileFpsTracker.get(tileKey);
      const nowSec = Date.now();
      if (!trk) {
        trk = { count: 1, bytes: byteApprox, winStart: nowSec, fps: 15, kbps: Math.round((byteApprox * 8) / 1000) };
        cctvTileFpsTracker.set(tileKey, trk);
      } else {
        trk.count += 1;
        trk.bytes += byteApprox;
        const elapsed = nowSec - trk.winStart;
        if (elapsed >= 1000) {
          trk.fps = Math.min(25, Math.max(1, Math.round((trk.count * 1000) / elapsed)));
          trk.kbps = Math.max(32, Math.round((trk.bytes * 8) / elapsed));
          trk.count = 0;
          trk.bytes = 0;
          trk.winStart = nowSec;
        }
      }
      cctvFrameVault.set(tileKey, { src: dUrl, at: frameAt, transport: transport || 'router', hd: Boolean(isHd), fps: trk.fps, kbps: trk.kbps });
      if (cctvFrameVault.size > 64) {
        const oldestK = cctvFrameVault.keys().next().value;
        cctvFrameVault.delete(oldestK);
      }
      imgEl.src = dUrl;
      if (imgEl.dataset.lastSrc !== '1') imgEl.dataset.lastSrc = '1';
      imgEl.style.display = 'block';
      if (msgEl) msgEl.style.display = 'none';
      if (dotEl) dotEl.style.background = '#10b981';

      const activeRec = cctvActiveRecorders.get(tileKey);
      if (activeRec && activeRec.ctx && activeRec.canvas) {
        try { activeRec.ctx.drawImage(imgEl, 0, 0, activeRec.canvas.width, activeRec.canvas.height); } catch (_) { }
      }

      const isRtsp = String(transport || '').includes('rtsp');
      if (fpsEl) {
        fpsEl.textContent = (bufSecText ? (bufSecText + ' · ') : '') + trk.fps + ' FPS · ' + trk.kbps + ' kbps';
      }
      if (qEl) {
        qEl.textContent = isHd ? 'HD 1080p ⚡' : 'SD · Sub';
        qEl.style.background = isHd ? 'linear-gradient(135deg,#059669,#10b981)' : 'rgba(30,41,59,0.88)';
      }
      if (timeEl) {
        timeEl.textContent = (isRtsp ? 'RTSP ' : 'LIVE ') + new Date(Number(frameAt || Date.now())).toLocaleTimeString('en-GB', { hour12: false });
      }
    };

    // Dedicated smooth 66ms playout ticker for the 3-second buffer mode
    const playoutTick = () => {
      if (boundEpoch !== cctvStreamEpoch) return;
      const camViewOpen = $('view-cameras') && $('view-cameras').classList.contains('active');
      if (!camViewOpen) return;
      if (cctvBufferMode === 'smooth3s' && cctvLivePlaying && !document.hidden) {
        pageTiles.forEach((tileInfo, idx) => {
          const tileKey = tileInfo.dvrId + ':' + tileInfo.channel;
          const q = playoutQueues.get(tileKey);
          if (!q || !q.frames.length) return;
          // Target ~2.5-3.0s cushion (~32-40 frames at 15fps). Start playing once cushion reaches 16 frames (or immediately if HTTP fallback)
          const isRtsp = String(q.transport || '').includes('rtsp');
          if (!q.ready) {
            if (!isRtsp || q.frames.length >= 16 || (Date.now() - q.createdAt >= 2800)) {
              q.ready = true;
            } else {
              const dom = findTileDomByKey(tileKey);
              const fpsEl = dom && dom.fpsEl;
              const pct = Math.min(99, Math.round((q.frames.length / 16) * 100));
              if (fpsEl) fpsEl.textContent = '🌊 بفرنج ' + pct + '%';
              return;
            }
          }
          const nextFrame = q.frames.shift();
          // If buffer grew > 44 frames (>3s), drop 1 extra old frame to stay locked at ~3s delay
          if (q.frames.length > 44) q.frames.shift();
          const bufSec = (q.frames.length / 14).toFixed(1) + 's';
          renderFrameToTile(tileInfo, idx, nextFrame.b64, nextFrame.at, q.mime, q.transport, q.hd, '🌊 ' + bufSec);
        });
      }
      setTimeout(playoutTick, 68);
    };
    playoutTick();

    const tickWall = async () => {
      if (boundEpoch !== cctvStreamEpoch) return;
      const camViewOpen = $('view-cameras') && $('view-cameras').classList.contains('active');
      if (!camViewOpen) return;
      const hdOpen = $('cctvHdModal') && $('cctvHdModal').classList.contains('show');
      if (document.hidden || !cctvLivePlaying || hdOpen) {
        setTimeout(tickWall, 450);
        return;
      }

      const useBuffered = cctvBufferMode === 'smooth3s';
      // Smart Layer-1 Cooperative Polling:
      // Only fetch frames for tiles whose Layer-2 hardware <video> is not yet actively playing (`readyState < 2`),
      // so once <video> locks on, Layer 1 consumes 0% extra bandwidth!
      const activeLayer1Tiles = pageTiles.filter((t) => {
        const key = t.dvrId + ':' + t.channel;
        const dom = findTileDomByKey(key);
        if (!dom) return false;
        if (dom.vidEl && dom.vidEl.style.display !== 'none' && dom.vidEl.readyState >= 2 && !dom.vidEl.paused) {
          return false;
        }
        return true;
      });

      if (!activeLayer1Tiles.length) {
        if (boundEpoch === cctvStreamEpoch) {
          setTimeout(tickWall, 750);
        }
        return;
      }

      const reqItems = activeLayer1Tiles.map((t) => {
        const key = t.dvrId + ':' + t.channel;
        const wantHd = typeof shouldUseHdFn === 'function' ? Boolean(shouldUseHdFn(key)) : false;
        return {
          dvr_id: t.dvrId,
          channel: t.channel,
          hd: wantHd,
          buffered: useBuffered,
          since_at: sinceMap.get(key) || 0,
          since_seq: sinceSeqMap.get(key) || 0,
        };
      });

      try {
        const res = await callCctvApi('cctvAction', 'cctv_action', {
          action: 'poll_wall_frames',
          payload: { items: reqItems },
        });
        if (boundEpoch !== cctvStreamEpoch) return;
        const frames = (res && res.frames) || {};

        pageTiles.forEach((tileInfo, idx) => {
          const tileKey = tileInfo.dvrId + ':' + tileInfo.channel;
          const f = frames[tileKey];
          if (!f) return;
          const dom = findTileDomByKey(tileKey);
          if (!dom || !dom.imgEl) return;
          const imgEl = dom.imgEl;
          const msgEl = dom.msgEl;
          const dotEl = dom.dotEl;

          if (f.ok) {
            if (f.latest_seq) sinceSeqMap.set(tileKey, Number(f.latest_seq));
            if (f.at) sinceMap.set(tileKey, Number(f.at));

            if (useBuffered && Array.isArray(f.batch) && f.batch.length > 0) {
              let q = playoutQueues.get(tileKey);
              if (!q) {
                q = { ready: false, createdAt: Date.now(), frames: [], mime: f.mime || 'image/jpeg', transport: f.transport || 'router', hd: Boolean(f.hd) };
                playoutQueues.set(tileKey, q);
                // Paint the very first frame immediately at 0ms so the user sees the camera right away while 3s buffer fills!
                const firstFr = f.batch[0];
                renderFrameToTile(tileInfo, idx, firstFr.b64, firstFr.at, q.mime, q.transport, q.hd, '🌊 بفرنج...');
              }
              q.mime = f.mime || q.mime;
              q.transport = f.transport || q.transport;
              q.hd = Boolean(f.hd);
              for (const fr of f.batch) {
                if (fr && fr.b64) q.frames.push(fr);
              }
              if (q.frames.length > 52) {
                q.frames.splice(0, q.frames.length - 52);
              }
            } else if (f.changed && f.image) {
              renderFrameToTile(tileInfo, idx, f.image, Number(f.at || Date.now()), f.mime, f.transport, f.hd, '');
            }
          } else if (f.dead) {
            if (dotEl) dotEl.style.background = '#ef4444';
            if (cctvSettings.auto_hide_empty !== false) {
              markCctvChannelNoSignal(tileInfo.dvrId, tileInfo.channel, f.error);
              return;
            }
            if (!imgEl.dataset.lastSrc && msgEl) {
              msgEl.style.display = 'block';
              msgEl.textContent = '📵 ' + (f.error || ('القناة ' + tileInfo.channel + ' غير موصلة'));
            }
          } else {
            const vidAlreadyLive = Boolean(dom.vidEl && dom.vidEl.style.display !== 'none' && dom.vidEl.readyState >= 2);
            if (vidAlreadyLive) {
              if (msgEl) msgEl.style.display = 'none';
              if (dotEl) dotEl.style.background = '#10b981';
            } else if (!imgEl.dataset.lastSrc) {
              if (dotEl) dotEl.style.background = '#f59e0b';
              if (msgEl) {
                msgEl.style.display = 'flex';
                msgEl.textContent = f.error || '⚡ جاري استلام البث المباشر من راوتر الفرع...';
              }
            }
          }
        });
      } catch (_) { }

      if (boundEpoch === cctvStreamEpoch) {
        setTimeout(tickWall, paceMs);
      }
    };

    tickWall();
  }

  function applyHdZoomTransform() {
    const img = $('cctvHdImg');
    const vid = $('cctvHdVideo');
    const rst = $('cctvHdZoomResetBtn');
    if (cctvZoomScale <= 1.01) {
      cctvZoomScale = 1;
      cctvPanX = 0;
      cctvPanY = 0;
    }
    const tf = 'translate(' + cctvPanX + 'px, ' + cctvPanY + 'px) scale(' + cctvZoomScale.toFixed(2) + ')';
    const cur = cctvZoomScale > 1 ? (cctvDragging ? 'grabbing' : 'grab') : 'zoom-in';
    if (img) {
      img.style.transform = tf;
      img.style.cursor = cur;
    }
    if (vid) {
      vid.style.transform = tf;
      vid.style.cursor = cur;
    }
    if (rst) rst.textContent = cctvZoomScale.toFixed(1).replace(/\.0$/, '') + 'x';
  }

  let cctvHdOpenedAt = 0;

  function openCctvHdModal(tilesList, index, forceHdOverride) {
    if (!Array.isArray(tilesList) || !tilesList.length) return;
    const safeIdx = ((index % tilesList.length) + tilesList.length) % tilesList.length;
    const item = tilesList[safeIdx];
    const wasAudioActive = Boolean(cctvAudioTarget);
    // Automatically open in High-Definition Main Stream HD (`wantHd = true` by default when enlarged: "وعند التكبير يبقي HD")!
    // Simultaneously preserves the instant 0ms frame/stream from the small tile while go2rtc locks onto 1080p Main Stream HD,
    // and automatically falls back to Sub Stream SD if a legacy channel does not support subtype=0.
    const wantHd = forceHdOverride !== undefined ? Boolean(forceHdOverride) : true;
    cctvHdOpenedAt = Date.now();
    // Capture a fresh 0ms thumbnail on-demand from the clicked tile right before stopping background players!
    const clickedKey = item.dvrId + ':' + item.channel;
    const activeTilePlayer = cctvActiveTilePlayers.get(clickedKey);
    if (activeTilePlayer && activeTilePlayer.videoEl && activeTilePlayer.videoEl.readyState >= 2) {
      const snap = captureVideoElementDataUrl(activeTilePlayer.videoEl, null);
      if (snap) {
        cctvFrameVault.set(clickedKey, {
          src: snap,
          at: Date.now(),
          transport: 'go2rtc 0-Copy',
          hd: Boolean(activeTilePlayer.hd),
          fps: 25,
        });
      }
    }
    destroyHdActivePlayer();
    // Pause frontend tile polling while modal is open, but keep server RTSP stream warm so enlarging has 0ms freeze!
    destroyAllActiveTilePlayers();

    cctvHdTarget = { tilesList, index: safeIdx, item, hd: wantHd };
    cctvHdEpoch += 1;
    const myHdEpoch = cctvHdEpoch;
    cctvHdLastDataUrl = '';
    cctvZoomScale = 1;
    cctvPanX = 0;
    cctvPanY = 0;
    applyHdZoomTransform();

    if (wasAudioActive && !isAudioPlayingFor(item.dvrId, item.channel)) {
      if (!item.dvr.audio_scanned || hasChannelAudio(item.dvr, item.channel)) {
        toggleCctvAudio(item.dvr, item.channel, item.branchName + ' · ' + item.camLabel);
      } else {
        stopCctvAudio(true);
      }
    }

    const modal = $('cctvHdModal');
    const title = $('cctvHdTitle');
    const sub = $('cctvHdSub');
    const vid = $('cctvHdVideo');
    const img = $('cctvHdImg');
    const empty = $('cctvHdEmpty');
    const badge = $('cctvHdLiveBadge');
    const codecBadge = $('cctvHdCodecBadge');
    const streamSwitchBtn = $('cctvHdStreamSwitchBtn');
    const starBtn = $('cctvHdStarBtn');
    if (!modal || !img) return;

    if (streamSwitchBtn) {
      streamSwitchBtn.textContent = wantHd ? '✨ HD 1080p نشط (اضغط لـ SD)' : '⚡ SD سريع نشط (اضغط لـ HD 1080p)';
      streamSwitchBtn.style.color = wantHd ? '#10b981' : '#38bdf8';
    }

    if (title) title.textContent = '🎥 ' + item.branchName + ' — ' + item.camLabel;
    if (sub) {
      sub.textContent =
        (wantHd ? '✨ البث الرئيسي فائق الدقة (Main Stream Full HD 1080p · go2rtc)' : '⚡ البث الفرعي فائق السرعة (Sub Stream SD · go2rtc)') +
        ' · عجلة الماوس للـ Zoom · الأسهم للتنقل · Esc للرجوع للشبكة';
    }
    if (starBtn) {
      const fav = isChannelFav(item.dvrId, item.channel);
      starBtn.textContent = fav ? '⭐ في المفضلة' : '☆ مفضلة';
    }
    const tileKey = item.dvrId + ':' + item.channel;
    const warmCached = cctvFrameVault.get(tileKey);
    const fitCss = cctvAspectFitMode === 'contain' ? 'contain' : 'fill';
    img.style.objectFit = fitCss;
    if (vid) {
      vid.style.objectFit = fitCss;
      vid.style.display = 'none';
    }
    if (warmCached && (warmCached.blob || warmCached.src)) {
      if (warmCached.blob) {
        const wUrl = URL.createObjectURL(warmCached.blob);
        img._cctvObjUrl = wUrl;
        img.src = wUrl;
      } else {
        cctvHdLastDataUrl = warmCached.src;
        img.src = warmCached.src;
      }
      img.style.display = 'block';
      if (empty) empty.style.display = 'none';
      if (badge) { badge.className = 'badge green'; badge.textContent = '● LIVE · ترقية تلقائية إلى HD...'; }
    } else {
      img.style.display = 'none';
      if (empty) {
        empty.style.display = 'block';
        empty.textContent = '⚡ جاري فتح البث المباشر للكاميرا...';
      }
    }

    // Populate Quick Camera Filmstrip Bar (`#cctvHdQuickStrip`) for 1-click camera switching inside HD Theater Mode!
    const quickStrip = $('cctvHdQuickStrip');
    if (quickStrip) {
      quickStrip.innerHTML = tilesList.map((tl, tIdx) => {
        const isCur = tIdx === safeIdx;
        const shortLbl = (cctvSelectedBranch === 'all' || tilesList.length > 10)
          ? (tl.branchName + ' · ' + tl.camLabel)
          : tl.camLabel;
        return (
          '<button type="button" class="cctv-quick-pill' + (isCur ? ' active' : '') + '" data-hd-strip-idx="' + tIdx + '">' +
          (isCur ? '● ' : '🎥 ') + esc(shortLbl) +
          '</button>'
        );
      }).join('');
      setTimeout(() => {
        const actPill = quickStrip.querySelector('.cctv-quick-pill.active');
        if (actPill && typeof actPill.scrollIntoView === 'function') {
          try { actPill.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' }); } catch (_) { }
        }
      }, 30);
    }

    modal.classList.add('show');
    const isFsNow = Boolean(document.fullscreenElement);
    modal.style.display = 'flex';
    modal.style.height = isFsNow ? 'calc(100vh - 12px)' : 'calc(100vh - 108px)';
    if ($('cctvSubTabLive')) $('cctvSubTabLive').style.display = 'none';
    if ($('cctvSubTabPlayback')) $('cctvSubTabPlayback').style.display = 'none';
    if ($('cctvSubTabManage')) $('cctvSubTabManage').style.display = 'none';
    if ($('cctvSubTabDvrAdmin')) $('cctvSubTabDvrAdmin').style.display = 'none';
    if ($('cctvStudioTabsCard')) $('cctvStudioTabsCard').style.display = 'none';
    try {
      const mainContainer = document.querySelector('.main');
      if (mainContainer) mainContainer.scrollTop = 0;
    } catch (_) {}
    syncCctvAudioButtonsUi();
    setCctvHdHudVisible(true);
    wakeCctvHdHud();

    let hdSinceAt = 0;
    let hdSinceSeq = 0;
    let hdFrameCounter = 0;
    let hdFpsWinStart = Date.now();
    let hdMeasuredFps = 15;
    let hdMime = 'image/jpeg';
    let hdTransport = 'rtsp_router';
    let hdFallbackStarted = false;

    const startHdPollingFallback = () => {
      if (hdFallbackStarted || myHdEpoch !== cctvHdEpoch) return;
      hdFallbackStarted = true;
      const loopHd = async () => {
        if (myHdEpoch !== cctvHdEpoch || !modal.classList.contains('show')) return;
        if (document.hidden) {
          setTimeout(loopHd, 350);
          return;
        }
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'poll_wall_frames',
            payload: {
              exclusive: true,
              items: [{ dvr_id: item.dvrId, channel: item.channel, hd: wantHd, buffered: false, since_at: hdSinceAt, since_seq: hdSinceSeq }],
            },
          });
          if (myHdEpoch !== cctvHdEpoch) return;
          const f = res && res.frames && res.frames[tileKey];
          if (f && f.ok && f.changed && f.image) {
            hdMime = f.mime || hdMime;
            hdTransport = f.transport || hdTransport;
            if (f.latest_seq) hdSinceSeq = Number(f.latest_seq);
            if (f.at) hdSinceAt = Number(f.at);
            const dUrl = 'data:' + hdMime + ';base64,' + f.image;
            cctvHdLastDataUrl = dUrl;
            img.src = dUrl;
            img.style.display = 'block';
            if (vid) vid.style.display = 'none';
            if (empty) empty.style.display = 'none';
            hdFrameCounter += 1;
            const nowT = Date.now();
            if (nowT - hdFpsWinStart >= 1000) {
              hdMeasuredFps = Math.min(25, Math.max(1, Math.round((hdFrameCounter * 1000) / (nowT - hdFpsWinStart))));
              hdFrameCounter = 0;
              hdFpsWinStart = nowT;
            }
            if (badge) {
              badge.className = 'badge green';
              badge.textContent = '● LIVE · ' + hdMeasuredFps + ' FPS · ' + new Date(Number(f.at || nowT)).toLocaleTimeString('en-GB', { hour12: false });
            }
          } else if (!img.src && empty) {
            empty.textContent = (f && f.error) || '⏳ جاري جلب البث المباشر...';
          }
          setTimeout(loopHd, 75);
        } catch (_) {
          if (myHdEpoch === cctvHdEpoch) setTimeout(loopHd, 500);
        }
      };
      loopHd();
    };

    // Primary HD Theater Hardware <video> Streamer (`Main Stream 2K / 1080p` via `startNextGenVideoStreamSession`):
    // Pulls TRUE Main Stream (`subtype=0` — 2304x1296 2K on October/Nozha, 1080N on Doki, 720p HD on Maadi/Talaat)
    // while keeping the grid's Sub-Stream hubs warm for 35s so returning to the Grid is instant!
    if (codecBadge) {
      codecBadge.textContent = wantHd ? '✨ Main Stream Full HD / 2K' : '⚡ Sub Stream H.264';
    }
    cctvHdActivePlayer = startNextGenVideoStreamSession({
      dvrId: item.dvrId,
      channel: item.channel,
      hd: wantHd,
      staggerMs: 0,
      videoEl: vid,
      imgFallbackEl: img,
      statusOverlayEl: empty,
      statusDotEl: null,
      fpsBadgeEl: badge,
      timeBadgeEl: null,
      codecBadgeEl: codecBadge,
      onReady: (info) => {
        if (badge) {
          badge.className = 'badge green';
          const resStr = (vid && vid.videoWidth) ? (' · ' + vid.videoWidth + '×' + vid.videoHeight) : '';
          badge.textContent = '● LIVE ' + (wantHd ? 'HD ' : '') + (info && info.codec ? info.codec : 'H.264') + resStr;
        }
      },
      onOffline: () => {
        if (myHdEpoch === cctvHdEpoch && modal.classList.contains('show')) {
          startHdPollingFallback();
        }
      },
    });
  }

  function closeCctvHdModal() {
    const wasOpen = Boolean($('cctvHdModal') && $('cctvHdModal').classList.contains('show'));
    if (cctvTalkTarget) stopCctvTalk(true);
    cctvHdEpoch += 1;
    cctvHdTarget = null;
    destroyHdActivePlayer();
    if (cctvHudIdleTimer) {
      clearTimeout(cctvHudIdleTimer);
      cctvHudIdleTimer = null;
    }
    setCctvHdHudVisible(true);
    if ($('cctvPtzPad')) $('cctvPtzPad').style.display = 'none';
    const modal = $('cctvHdModal');
    const card = $('cctvHdModalCard');
    const curFsEl = getNativeFullscreenEl();
    if (curFsEl && (curFsEl === modal || curFsEl === card)) {
      exitAnyCctvFullscreen().catch(() => {});
    }
    if (modal) {
      modal.classList.remove('show');
      modal.style.display = 'none';
    }
    if ($('cctvStudioTabsCard')) $('cctvStudioTabsCard').style.display = '';
    if ($('cctvSubTabLive')) $('cctvSubTabLive').style.display = cctvActiveSubTab === 'live' ? 'flex' : 'none';
    if ($('cctvSubTabPlayback')) $('cctvSubTabPlayback').style.display = cctvActiveSubTab === 'playback' ? 'flex' : 'none';
    if ($('cctvSubTabManage')) $('cctvSubTabManage').style.display = cctvActiveSubTab === 'manage' ? 'flex' : 'none';
    if ($('cctvSubTabDvrAdmin')) $('cctvSubTabDvrAdmin').style.display = cctvActiveSubTab === 'dvr-admin' ? 'flex' : 'none';
    syncCctvAudioButtonsUi();
    // Resume multi-camera wall streams when closing the enlarged camera modal
    if (wasOpen && $('view-cameras') && $('view-cameras').classList.contains('active') && cctvActiveSubTab === 'live') {
      renderCctvWall();
    }
  }

  function toLocalDatetimeInputVal(dt) {
    const pad = (n) => String(n).padStart(2, '0');
    return dt.getFullYear() + '-' + pad(dt.getMonth() + 1) + '-' + pad(dt.getDate()) + 'T' + pad(dt.getHours()) + ':' + pad(dt.getMinutes());
  }

  function toDahuaDateTimeStr(inputVal) {
    const s = String(inputVal || '').trim().replace('T', ' ');
    if (!s) return '';
    return s.length === 16 ? (s + ':00') : s;
  }

  let cctvActiveSubTab = 'live';
  let cctvSmartPbFoundItems = [];
  let cctvSmartPbCurrentClip = null;

  function toDateInputVal(dt) {
    const pad = (n) => String(n).padStart(2, '0');
    return dt.getFullYear() + '-' + pad(dt.getMonth() + 1) + '-' + pad(dt.getDate());
  }

  function toTimeInputVal(dt) {
    const pad = (n) => String(n).padStart(2, '0');
    return pad(dt.getHours()) + ':' + pad(dt.getMinutes());
  }

  let dvrAdminCurrentState = null;

  function syncDvrAdmBranchSelector(prefDvrId) {
    const sel = $('dvrAdmBranchSelect');
    if (!sel) return;
    if (!cctvDvrs.length) {
      sel.innerHTML = '<option value="">— لا توجد أجهزة DVR مسجلة —</option>';
      return;
    }
    const curVal = prefDvrId || sel.value || ((cctvSelectedBranch !== 'all' && cctvSelectedBranch !== 'vip') ? cctvSelectedBranch : cctvDvrs[0].id);
    sel.innerHTML = cctvDvrs.map((d) => '<option value="' + esc(d.id) + '">🏢 ' + esc(d.name) + ' (' + esc(d.router_host || d.host || '') + ')</option>').join('');
    if (cctvDvrs.some((d) => d.id === curVal)) sel.value = curVal;
    else sel.value = cctvDvrs[0].id;
  }

  async function loadDvrFleetTimeBox() {
    const box = $('dvrAdmFleetTimeBox');
    if (!box) return;
    box.innerHTML = '<div class="hint" style="grid-column:1/-1;">⏳ جاري قراءة ومقارنة ساعات جميع أجهزة الـ DVR في الفروع...</div>';
    try {
      const res = await callCctvApi('cctvAction', 'cctv_action', { action: 'dvr_fleet_time_check', payload: {} });
      if (!res || !res.ok || !Array.isArray(res.items)) {
        box.innerHTML = '<div class="hint" style="color:var(--danger);grid-column:1/-1;">⚠ ' + esc((res && res.error) || 'تعذر قراءة توقيت الفروع') + '</div>';
        return;
      }
      box.innerHTML = res.items.map((it) => {
        const absDrift = Math.abs(Number(it.drift_sec || 0));
        const okSync = it.ok && absDrift <= 30;
        const borderCol = !it.ok ? 'rgba(239,68,68,0.35)' : (okSync ? 'rgba(16,185,129,0.38)' : 'rgba(245,158,11,0.48)');
        const badgeHtml = !it.ok
          ? '<span style="color:#f87171;font-weight:800;">📵 ' + esc(it.error || 'غير متاح') + '</span>'
          : (okSync
            ? '<span style="color:#34d399;font-weight:800;">✓ مضبوط (' + (absDrift === 0 ? '0ث' : (it.drift_sec + 'ث')) + ')</span>'
            : '<span style="color:#fbbf24;font-weight:800;">⚠ فرق ' + Math.round(absDrift / 60) + ' د (' + it.drift_sec + 'ث)</span>');
        return (
          '<div style="padding:8px 10px;border-radius:9px;background:rgba(15,23,42,0.68);border:1px solid ' + borderCol + ';font-size:11.5px;display:flex;flex-direction:column;gap:3px;">' +
            '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">' +
              '<strong style="color:#f8fafc;">🏢 ' + esc(it.name) + '</strong>' +
              badgeHtml +
            '</div>' +
            '<div class="mono" dir="ltr" style="color:#94a3b8;font-size:11px;">' + esc(it.dvr_time || '—') + (it.ntp_enable ? ' · NTP✓' : '') + '</div>' +
          '</div>'
        );
      }).join('');
    } catch (err) {
      box.innerHTML = '<div class="hint" style="color:var(--danger);grid-column:1/-1;">⚠ ' + esc(err.message || err) + '</div>';
    }
  }

  function renderDvrAdminChannelsTable(st) {
    const wrap = $('dvrAdmChannelsTableWrap');
    if (!wrap) return;
    const channels = (st && Array.isArray(st.channels)) ? st.channels : [];
    if (!channels.length) {
      wrap.innerHTML = '<div class="hint" style="padding:14px;text-align:center;">لا توجد بيانات قنوات متاحة لهذا الجهاز.</div>';
      return;
    }
    const rowsHtml = channels.map((chObj) => {
      const ch = chObj.channel;
      const rem = chObj.remote || null;
      const enc = chObj.encode || {};
      const isIpActive = Boolean(rem && rem.enable && rem.address && rem.address !== '192.168.0.0');
      const isPureIpSlot = chObj.slot_kind === 'ip_slot' || isIpActive;
      const typeBadge = isIpActive
        ? '<span style="padding:2px 7px;border-radius:999px;background:rgba(16,185,129,0.16);color:#34d399;font-weight:800;font-size:11px;display:inline-block;" dir="ltr">🌐 IP ' + esc(rem.address) + ' (' + esc(rem.protocol || 'Private') + ':' + (rem.port || 37777) + ')</span>'
        : (chObj.slot_kind === 'ip_slot'
          ? '<span style="padding:2px 7px;border-radius:999px;background:rgba(148,163,184,0.14);color:#94a3b8;font-size:11px;">➕ خانة IP متاحة للإضافة</span>'
          : '<span style="padding:2px 7px;border-radius:999px;background:rgba(56,189,248,0.15);color:#38bdf8;font-weight:700;font-size:11px;">🔌 كابل BNC / Coax</span>');
      const mCodec = (enc && enc.main_codec) === 'H.265' ? 'H.265' : 'H.264';
      const mFps = (enc && enc.main_fps) || 25;
      const mBit = (enc && enc.main_bitrate) || 1024;
      const audOn = Boolean(enc && (enc.main_audio || enc.sub_audio));
      const recMode = Number(chObj.record_mode ?? 0);
      return (
        '<tr style="border-bottom:1px solid rgba(148,163,184,0.14);">' +
          '<td class="mono" style="padding:7px 8px;font-weight:900;color:#fbbf24;">CH ' + ch + '</td>' +
          '<td style="padding:7px 8px;">' + typeBadge + '</td>' +
          '<td style="padding:7px 8px;min-width:155px;">' +
            '<input type="text" class="input" data-dadm-osd="' + ch + '" value="' + esc(chObj.osd_name || '') + '" style="height:31px;font-size:12px;padding:4px 8px;">' +
          '</td>' +
          '<td style="padding:7px 8px;">' +
            '<select class="input mono" data-dadm-mcodec="' + ch + '" dir="ltr" style="height:31px;font-size:11.5px;padding:2px 6px;">' +
              '<option value="H.264"' + (mCodec === 'H.264' ? ' selected' : '') + '>H.264</option>' +
              '<option value="H.265"' + (mCodec === 'H.265' ? ' selected' : '') + '>H.265</option>' +
            '</select>' +
          '</td>' +
          '<td style="padding:7px 8px;width:76px;">' +
            '<input type="number" class="input mono" data-dadm-mfps="' + ch + '" dir="ltr" min="1" max="30" value="' + mFps + '" style="height:31px;font-size:11.5px;padding:2px 6px;">' +
          '</td>' +
          '<td style="padding:7px 8px;width:94px;">' +
            '<input type="number" class="input mono" data-dadm-mbit="' + ch + '" dir="ltr" min="128" max="8192" step="128" value="' + mBit + '" style="height:31px;font-size:11.5px;padding:2px 6px;">' +
          '</td>' +
          '<td style="padding:7px 8px;text-align:center;">' +
            '<input type="checkbox" data-dadm-mic="' + ch + '"' + (audOn ? ' checked' : '') + ' title="تفعيل أو إيقاف مايك الصوت لهذه القناة داخل الـ DVR">' +
          '</td>' +
          '<td style="padding:7px 8px;min-width:125px;">' +
            '<select class="input" data-dadm-recmode="' + ch + '" style="height:31px;font-size:11.5px;padding:2px 6px;">' +
              '<option value="0"' + (recMode === 0 ? ' selected' : '') + '>جدول تلقائي</option>' +
              '<option value="1"' + (recMode === 1 ? ' selected' : '') + '>يدوي مستمر 24/7</option>' +
              '<option value="2"' + (recMode === 2 ? ' selected' : '') + '>إيقاف التسجيل</option>' +
            '</select>' +
          '</td>' +
          '<td style="padding:7px 8px;white-space:nowrap;">' +
            '<div style="display:flex;gap:5px;align-items:center;">' +
              '<button type="button" class="btn btn-primary btn-sm" data-dadm-save-ch="' + ch + '" style="height:29px;padding:0 9px;font-size:11.5px;">💾 حفظ</button>' +
              (isPureIpSlot
                ? '<button type="button" class="btn btn-ghost btn-sm" data-dadm-edit-ip="' + ch + '" style="height:29px;padding:0 8px;font-size:11.5px;" title="تعديل أو ربط كاميرا IP على هذه القناة">✏ IP</button>'
                : '') +
              (isIpActive
                ? '<button type="button" class="btn btn-ghost btn-sm" data-dadm-del-ip="' + ch + '" style="height:29px;padding:0 8px;font-size:11.5px;color:#f87171;" title="فصل وإلغاء كاميرا الـ IP من هذه القناة">🗑</button>'
                : '') +
            '</div>' +
          '</td>' +
        '</tr>'
      );
    }).join('');

    wrap.innerHTML =
      '<table style="width:100%;border-collapse:collapse;font-size:12px;">' +
        '<thead>' +
          '<tr style="border-bottom:1px solid rgba(148,163,184,0.28);color:#94a3b8;text-align:right;">' +
            '<th style="padding:7px 8px;">القناة</th>' +
            '<th style="padding:7px 8px;">نوع التوصيل بالـ DVR</th>' +
            '<th style="padding:7px 8px;">اسم الشاشة داخل الـ DVR (OSD)</th>' +
            '<th style="padding:7px 8px;">الترميز</th>' +
            '<th style="padding:7px 8px;">FPS</th>' +
            '<th style="padding:7px 8px;">Bitrate</th>' +
            '<th style="padding:7px 8px;text-align:center;">🎙️ المايك</th>' +
            '<th style="padding:7px 8px;">وضع التسجيل بالهارد</th>' +
            '<th style="padding:7px 8px;">إجراءات</th>' +
          '</tr>' +
        '</thead>' +
        '<tbody>' + rowsHtml + '</tbody>' +
      '</table>';
  }

  async function loadDvrFullAdminState(prefDvrId) {
    syncDvrAdmBranchSelector(prefDvrId);
    const sel = $('dvrAdmBranchSelect');
    const dvrId = (sel && sel.value) || '';
    const banner = $('dvrAdmHwBanner');
    if (!dvrId) {
      if (banner) banner.innerHTML = '<span style="color:var(--danger);">⚠ لا توجد أجهزة DVR مسجلة بعد.</span>';
      return;
    }
    if (banner) {
      banner.innerHTML = '<span>⏳ جاري الاتصال المباشر بجهاز الـ DVR وقراءة إعدادات الوقت، الشبكة، الترميز، وقائمة الكاميرات...</span>';
    }
    const reloadBtn = $('dvrAdmReloadBtn');
    const origBtn = reloadBtn ? reloadBtn.innerHTML : '';
    if (reloadBtn) {
      reloadBtn.disabled = true;
      reloadBtn.innerHTML = '⏳ جاري القراءة...';
    }
    try {
      const res = await callCctvApi('cctvAction', 'cctv_action', {
        action: 'dvr_get_admin_state',
        payload: { dvr_id: dvrId },
      });
      if (!res || !res.ok) {
        throw new Error((res && res.error) || 'تعذر قراءة إعدادات جهاز الـ DVR');
      }
      dvrAdminCurrentState = res;
      const sys = res.system || {};
      const net = res.network || {};
      const tm = res.time || {};
      if (banner) {
        banner.innerHTML =
          '<span style="color:#34d399;font-weight:800;">🟢 متصل بالـ DVR: ' + esc(res.dvr_name) + '</span>' +
          '<span>📟 الموديل: <strong class="mono" dir="ltr">' + esc(sys.device_model || 'Dahua XVR') + '</strong></span>' +
          (sys.firmware ? '<span>💿 السوفتوير: <strong class="mono" dir="ltr">' + esc(sys.firmware) + '</strong></span>' : '') +
          (sys.serial_no ? '<span>🔢 السيريال: <strong class="mono" dir="ltr">' + esc(sys.serial_no) + '</strong></span>' : '') +
          '<span>🌐 IP داخلي: <strong class="mono" dir="ltr">' + esc(net.ip || '—') + '</strong> (Gateway <span class="mono" dir="ltr">' + esc(net.gateway || '—') + '</span>)</span>' +
          (net.mac ? '<span>🪪 MAC: <strong class="mono" dir="ltr">' + esc(net.mac) + '</strong></span>' : '') +
          '<span>🎥 السعة القصوى: <strong>' + (sys.max_channels || 16) + ' قناة</strong> (' + (sys.analog_ports || 8) + ' BNC + قنوات IP)</span>';
      }
      if ($('dvrAdmCurrentTimeDisplay')) {
        const drift = Number(tm.drift_sec || 0);
        $('dvrAdmCurrentTimeDisplay').value = (tm.dvr_time || '—') + (Math.abs(drift) > 5 ? ('  [' + (drift > 0 ? '+' : '') + drift + 's]') : '  [✓ متطابق]');
      }
      if ($('dvrAdmNtpServerInp')) $('dvrAdmNtpServerInp').value = tm.ntp_server || 'time.google.com';
      if ($('dvrAdmNtpEnableChk')) $('dvrAdmNtpEnableChk').checked = Boolean(tm.ntp_enable);
      if ($('dvrAdmDstEnableChk')) $('dvrAdmDstEnableChk').checked = Boolean(tm.dst_enable);
      if ($('dvrAdmMachineNameInp')) $('dvrAdmMachineNameInp').value = sys.machine_name || res.dvr_name || '';
      if ($('dvrAdmHoldDaysInp')) $('dvrAdmHoldDaysInp').value = String(sys.file_hold_days ?? 0);
      if ($('dvrAdmRebootDaySel')) {
        $('dvrAdmRebootDaySel').value = sys.auto_reboot_enable ? String(Math.max(0, Number(sys.auto_reboot_day ?? 0))) : '-1';
      }
      if ($('dvrAdmRebootHourSel')) {
        const hrStr = String(sys.auto_reboot_hour ?? 4);
        if (Array.from($('dvrAdmRebootHourSel').options).some((o) => o.value === hrStr)) {
          $('dvrAdmRebootHourSel').value = hrStr;
        }
      }
      const chSel = $('dvrAdmCamChInp');
      if (chSel && Array.isArray(res.channels)) {
        const firstFreeIp = res.channels.find((c) => c.slot_kind === 'ip_slot' && (!c.remote || !c.remote.enable));
        chSel.innerHTML = res.channels.map((c) => {
          const rem = c.remote;
          const tag = (rem && rem.enable && rem.address && rem.address !== '192.168.0.0')
            ? ('IP مفعلة: ' + rem.address)
            : (c.slot_kind === 'ip_slot' ? 'خانة IP متاحة (فارغة)' : ('قناة ' + c.channel + ' · ' + (c.osd_name || '')));
          return '<option value="' + c.channel + '">قناة ' + c.channel + ' — ' + esc(tag) + '</option>';
        }).join('');
        if (firstFreeIp) chSel.value = String(firstFreeIp.channel);
      }
      renderDvrAdminChannelsTable(res);
    } catch (err) {
      if (banner) {
        banner.innerHTML = '<span style="color:#f87171;font-weight:700;">⚠ تعذر قراءة إعدادات الـ DVR مباشرةً: ' + esc(err.message || err) + ' (تأكد من اتصال راوتر الفرع أو كمبيوتر الفرع)</span>';
      }
      if ($('dvrAdmChannelsTableWrap')) {
        $('dvrAdmChannelsTableWrap').innerHTML = '<div class="hint" style="padding:14px;text-align:center;color:#f87171;">⚠ ' + esc(err.message || err) + '</div>';
      }
    } finally {
      if (reloadBtn) {
        reloadBtn.disabled = false;
        reloadBtn.innerHTML = origBtn || '🔄 قراءة إعدادات الـ DVR الآن';
      }
    }
  }

  function switchCctvMainSubTab(tabName) {
    const roleLower = String(currentAdminRole || '').toLowerCase();
    const canAdminDvr = !isScopedBranchRole(roleLower) && roleLower !== 'viewer';
    let nextTab = ['playback', 'manage', 'dvr-admin'].includes(tabName) ? tabName : 'live';
    if ((nextTab === 'manage' || nextTab === 'dvr-admin') && !canAdminDvr) {
      nextTab = 'live';
    }
    cctvActiveSubTab = nextTab;
    if ($('cctvHdModal') && $('cctvHdModal').classList.contains('show')) {
      cctvHdEpoch += 1;
      cctvHdTarget = null;
      destroyHdActivePlayer();
      $('cctvHdModal').classList.remove('show');
      $('cctvHdModal').style.display = 'none';
      if ($('cctvStudioTabsCard')) $('cctvStudioTabsCard').style.display = '';
    }

    document.querySelectorAll('[data-cctv-subtab]').forEach((btn) => {
      const t = btn.getAttribute('data-cctv-subtab');
      btn.className = 'btn btn-sm ' + (t === nextTab ? 'btn-primary' : 'btn-ghost');
    });

    if ($('cctvSubTabLive')) $('cctvSubTabLive').style.display = nextTab === 'live' ? 'flex' : 'none';
    if ($('cctvSubTabPlayback')) $('cctvSubTabPlayback').style.display = nextTab === 'playback' ? 'flex' : 'none';
    if ($('cctvSubTabManage')) $('cctvSubTabManage').style.display = nextTab === 'manage' ? 'flex' : 'none';
    if ($('cctvSubTabDvrAdmin')) $('cctvSubTabDvrAdmin').style.display = nextTab === 'dvr-admin' ? 'flex' : 'none';

    if (nextTab === 'live') {
      const pbVid = $('cctvSmartPbVideo');
      if (pbVid) {
        try { pbVid.pause(); } catch (_) { }
      }
      renderCctvWall();
    } else if (nextTab === 'playback') {
      // Pause background live wall streams so 100% of DVR bandwidth goes to video playback!
      cctvStreamEpoch += 1;
      destroyAllActiveTilePlayers();
      callCctvApi('cctvAction', 'cctv_action', { action: 'stop_wall_streams', payload: {} }).catch(() => { });
      syncCctvSmartPlaybackDropdowns();
      if (!cctvSmartPbFoundItems.length && cctvDvrs.length > 0) {
        runSmartTimelinePlaybackSearch();
      }
    } else if (nextTab === 'manage') {
      cctvStreamEpoch += 1;
      destroyAllActiveTilePlayers();
      renderCctvFleetMatrixPanel();
      syncCctvNamingBranchDropdown();
      renderCctvBulkNamingTable();
      renderCctvSavedList();
      refreshCctvBridgeDevicesDropdown();
    } else if (nextTab === 'dvr-admin') {
      cctvStreamEpoch += 1;
      destroyAllActiveTilePlayers();
      syncDvrAdmBranchSelector();
      loadDvrFullAdminState();
      loadDvrFleetTimeBox();
    }
  }

  function syncCctvSmartPlaybackDropdowns(prefDvrId, prefChannel) {
    const bSel = $('cctvSmartPbBranch');
    const cSel = $('cctvSmartPbChannel');
    if (!bSel || !cSel) return;
    if (!cctvDvrs.length) {
      bSel.innerHTML = '<option value="">— لا توجد أجهزة DVR —</option>';
      cSel.innerHTML = '<option value="1">كاميرا 1</option>';
      return;
    }
    const curBranch = prefDvrId || bSel.value || ((cctvSelectedBranch !== 'all' && cctvSelectedBranch !== 'vip') ? cctvSelectedBranch : cctvDvrs[0].id);
    bSel.innerHTML = cctvDvrs.map((d) => '<option value="' + esc(d.id) + '">🏢 ' + esc(d.name) + ' (' + (d.channels_count || 8) + ' كاميرات)</option>').join('');
    const chosenDvr = cctvDvrs.find((d) => d.id === curBranch) || cctvDvrs[0];
    bSel.value = chosenDvr.id;

    const fillPbChannels = (dvrObj, selCh) => {
      const cnt = Math.max(1, Number((dvrObj && dvrObj.channels_count) || 8));
      const opts = [];
      for (let i = 1; i <= cnt; i++) {
        const nm = (dvrObj && dvrObj.channel_names && dvrObj.channel_names[String(i)]) || '';
        const skipped = isChannelSkipped(dvrObj, i);
        opts.push(
          '<option value="' + i + '">' +
          '🎥 كاميرا ' + i + (nm ? (' · ' + esc(nm)) : '') + (skipped ? ' (بلا إشارة حالياً)' : '') +
          '</option>'
        );
      }
      cSel.innerHTML = opts.join('');
      if (selCh && Number(selCh) >= 1 && Number(selCh) <= cnt) {
        cSel.value = String(selCh);
      }
    };
    fillPbChannels(chosenDvr, prefChannel || cSel.value || 1);

    if ($('cctvSmartPbDate') && !$('cctvSmartPbDate').value) {
      const now = new Date();
      $('cctvSmartPbDate').value = toDateInputVal(now);
      const hourAgo = new Date(now.getTime() - 60 * 60 * 1000);
      if ($('cctvSmartPbFromTime')) $('cctvSmartPbFromTime').value = toTimeInputVal(hourAgo);
      if ($('cctvSmartPbToTime')) $('cctvSmartPbToTime').value = toTimeInputVal(now);
    }
  }

  function applySmartPbPreset(presetKey) {
    const now = new Date();
    const dateEl = $('cctvSmartPbDate');
    const fromEl = $('cctvSmartPbFromTime');
    const toEl = $('cctvSmartPbToTime');
    if (!dateEl || !fromEl || !toEl) return;

    document.querySelectorAll('[data-pb-preset]').forEach((b) => {
      b.className = 'btn btn-sm ' + (b.getAttribute('data-pb-preset') === presetKey ? 'btn-primary' : 'btn-ghost');
    });

    if (presetKey === '15m') {
      const st = new Date(now.getTime() - 15 * 60 * 1000);
      dateEl.value = toDateInputVal(st);
      fromEl.value = toTimeInputVal(st);
      toEl.value = toTimeInputVal(now);
    } else if (presetKey === '1h') {
      const st = new Date(now.getTime() - 60 * 60 * 1000);
      dateEl.value = toDateInputVal(st);
      fromEl.value = toTimeInputVal(st);
      toEl.value = toTimeInputVal(now);
    } else if (presetKey === 'morning') {
      dateEl.value = toDateInputVal(now);
      fromEl.value = '08:00';
      toEl.value = '16:00';
    } else if (presetKey === 'evening') {
      dateEl.value = toDateInputVal(now);
      fromEl.value = '16:00';
      toEl.value = '23:59';
    } else if (presetKey === 'yesterday') {
      const y = new Date(now.getTime() - 24 * 60 * 60 * 1000);
      dateEl.value = toDateInputVal(y);
      fromEl.value = '00:00';
      toEl.value = '23:59';
    }
    runSmartTimelinePlaybackSearch();
  }

  function parseDahuaTimeSecondsOfDay(dtStr) {
    const m = String(dtStr || '').match(/(\d{2}):(\d{2})(?::(\d{2}))?/);
    if (!m) return 0;
    return (Number(m[1]) * 3600) + (Number(m[2]) * 60) + Number(m[3] || 0);
  }

  function renderSmartTimelineBar(items, dvrId, ch, dateStr) {
    const bar = $('cctvSmartPbTimelineBar');
    if (!bar) return;
    const hourGridHtml = [];
    for (let h = 1; h < 24; h++) {
      const pct = ((h / 24) * 100).toFixed(2);
      hourGridHtml.push('<div style="position:absolute;top:0;bottom:0;left:' + pct + '%;width:1px;background:rgba(148,163,184,0.16);pointer-events:none;"></div>');
    }

    const blocksHtml = (items || []).map((it, idx) => {
      const stSec = Math.max(0, Math.min(86399, parseDahuaTimeSecondsOfDay(it.start_time)));
      let etSec = Math.max(stSec + 60, Math.min(86400, parseDahuaTimeSecondsOfDay(it.end_time)));
      if (etSec <= stSec) etSec = Math.min(86400, stSec + 900);
      const leftPct = ((stSec / 86400) * 100).toFixed(2);
      const widthPct = Math.max(0.65, ((etSec - stSec) / 86400) * 100).toFixed(2);
      return (
        '<div data-smart-pb-seg-idx="' + idx + '" ' +
        'style="position:absolute;top:3px;bottom:3px;left:' + leftPct + '%;width:' + widthPct + '%;' +
        'background:linear-gradient(180deg,#10b981,#059669);border-radius:3px;border:1px solid rgba(167,243,208,0.45);' +
        'box-shadow:0 0 8px rgba(16,185,129,0.35);cursor:pointer;transition:filter 0.15s;" ' +
        'title="🟩 مقطع مسجل: ' + esc(it.start_time) + ' ⬅ ' + esc(it.end_time) + ' (اضغط للتشغيل فوراً)"></div>'
      );
    }).join('');

    bar.innerHTML = hourGridHtml.join('') + blocksHtml;

    bar.onclick = (ev) => {
      const segEl = ev.target.closest('[data-smart-pb-seg-idx]');
      if (segEl) {
        const idx = Number(segEl.getAttribute('data-smart-pb-seg-idx') || 0);
        const seg = cctvSmartPbFoundItems[idx];
        if (seg) {
          playSmartTimelineClip(dvrId, ch, seg.start_time, seg.end_time, idx);
          return;
        }
      }
      // Clicked anywhere on the 24h ruler -> calculate exact HH:MM:SS and play a 60s clip from that timestamp!
      const rect = bar.getBoundingClientRect();
      if (!rect.width) return;
      const ratio = Math.max(0, Math.min(0.999, (ev.clientX - rect.left) / rect.width));
      const clickSec = Math.floor(ratio * 86400);
      const pad = (n) => String(n).padStart(2, '0');
      const hh = pad(Math.floor(clickSec / 3600));
      const mm = pad(Math.floor((clickSec % 3600) / 60));
      const ss = pad(clickSec % 60);
      const endSec = Math.min(86399, clickSec + 60);
      const ehh = pad(Math.floor(endSec / 3600));
      const emm = pad(Math.floor((endSec % 3600) / 60));
      const ess = pad(endSec % 60);
      const day = dateStr || (($('cctvSmartPbDate') && $('cctvSmartPbDate').value) || toDateInputVal(new Date()));
      playSmartTimelineClip(dvrId, ch, `${day} ${hh}:${mm}:${ss}`, `${day} ${ehh}:${emm}:${ess}`, -1);
    };
  }

  function playSmartTimelineClip(dvrId, ch, startTimeStr, endTimeStr, activeIdx) {
    if (!dvrId || !startTimeStr) return;
    const dvr = cctvDvrs.find((d) => d.id === dvrId);
    const branchName = (dvr && dvr.name) || dvrId;
    const customName = (dvr && dvr.channel_names && dvr.channel_names[String(ch)]) || '';
    const camTitle = 'كاميرا ' + ch + (customName ? (' · ' + customName) : '');

    // Cap single streamed segment to 60 seconds so it transcodes & starts playing in 2-3 seconds
    const stDate = new Date(String(startTimeStr).replace(' ', 'T'));
    const etDate = new Date(String(endTimeStr || startTimeStr).replace(' ', 'T'));
    let safeEt = endTimeStr;
    if (!isNaN(stDate.getTime()) && (isNaN(etDate.getTime()) || (etDate.getTime() - stDate.getTime()) > 60000 || etDate.getTime() <= stDate.getTime())) {
      const capped = new Date(stDate.getTime() + 60000);
      safeEt = toDahuaDateTimeStr(toLocalDatetimeInputVal(capped));
    }

    const clipUrl = buildCctvClipUrl(dvrId, ch, startTimeStr, safeEt) + '&_t=' + Date.now();
    cctvSmartPbCurrentClip = { dvrId, ch, startTime: startTimeStr, endTime: safeEt, url: clipUrl, branchName, camTitle };

    const vid = $('cctvSmartPbVideo');
    const empty = $('cctvSmartPbEmptyState');
    const titleEl = $('cctvSmartPbPlayerTitle');
    const badgeEl = $('cctvSmartPbPlayerBadge');
    const dlBtn = $('cctvSmartPbDownloadBtn');

    if (titleEl) {
      titleEl.textContent = '🎬 ' + branchName + ' · ' + camTitle + ' (' + startTimeStr + ')';
    }
    if (badgeEl) {
      badgeEl.className = 'badge amber';
      badgeEl.textContent = '⏳ جاري سحب وتحويل المقطع من هارد الـ DVR...';
    }
    if (dlBtn) {
      dlBtn.disabled = false;
    }

    document.querySelectorAll('[data-smart-pb-row]').forEach((el) => {
      const rowIdx = Number(el.getAttribute('data-smart-pb-row'));
      el.style.borderColor = rowIdx === activeIdx ? '#38bdf8' : 'var(--border)';
      el.style.background = rowIdx === activeIdx ? 'rgba(56,189,248,0.12)' : 'var(--surface-2)';
    });

    if (vid) {
      if (empty) {
        empty.style.display = 'block';
        empty.innerHTML =
          '<div style="font-size:34px;margin-bottom:8px;">⏳</div>' +
          '<div style="font-weight:800;font-size:14.5px;color:#38bdf8;margin-bottom:6px;">جاري سحب الفيديو المسجل من هارد «' + esc(branchName) + '»...</div>' +
          '<div class="mono" dir="ltr" style="font-size:12px;color:#cbd5e1;">' + esc(startTimeStr) + ' ⬅ ' + esc(safeEt) + '</div>' +
          '<div style="font-size:11.5px;color:#94a3b8;margin-top:6px;">يتم الآن تحويل كوديك الـ DVR (H.265 / DAV / RTSP) إلى MP4 قياسي ليعمل داخل المتصفح...</div>';
      }
      vid.style.display = 'none';
      try { vid.pause(); } catch (_) { }
      vid.src = clipUrl;
      vid.load();

      vid.onloadeddata = () => {
        if (empty) empty.style.display = 'none';
        vid.style.display = 'block';
        if (badgeEl) {
          badgeEl.className = 'badge green';
          badgeEl.textContent = '▶ يعمل الآن (MP4 H.264)';
        }
        vid.play().catch(() => { });
      };

      vid.onerror = () => {
        if (badgeEl) {
          badgeEl.className = 'badge red';
          badgeEl.textContent = '⚠ تعذر تشغيل هذه الدقيقة';
        }
        if (empty) {
          empty.style.display = 'block';
          empty.innerHTML =
            '<div style="font-size:32px;margin-bottom:8px;">⚠️</div>' +
            '<div style="font-weight:800;font-size:14px;color:#fca5a5;margin-bottom:6px;">لم يتم العثور على بيانات فيديو مسجلة في هذه الدقيقة أو أن الـ DVR مشغول</div>' +
            '<div style="font-size:12px;color:#94a3b8;">جرّب اختيار مقطع آخر من القائمة الجانبية أو تقليل الفترة الزمنية.</div>';
        }
      };
    }
  }

  async function runSmartTimelinePlaybackSearch() {
    const bSel = $('cctvSmartPbBranch');
    const cSel = $('cctvSmartPbChannel');
    const dateEl = $('cctvSmartPbDate');
    const fromEl = $('cctvSmartPbFromTime');
    const toEl = $('cctvSmartPbToTime');
    const btn = $('cctvSmartPbSearchBtn');
    const listBox = $('cctvSmartPbSegmentsList');
    const statusBadge = $('cctvSmartPbTimelineStatus');
    const countBadge = $('cctvSmartPbCountBadge');

    if (!bSel || !cSel || !listBox) return;
    const dvrId = bSel.value;
    const ch = Number(cSel.value || 1);
    const dayStr = (dateEl && dateEl.value) || toDateInputVal(new Date());
    const fromTime = ((fromEl && fromEl.value) || '00:00').slice(0, 5) + ':00';
    const toTime = ((toEl && toEl.value) || '23:59').slice(0, 5) + ':59';
    const st = `${dayStr} ${fromTime}`;
    const et = `${dayStr} ${toTime}`;

    if (!dvrId) {
      toast('اختر الفرع أولاً', 'error');
      return;
    }

    const orig = btn ? btn.innerHTML : '';
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> جاري فحص الهارد...';
    }
    if (statusBadge) {
      statusBadge.className = 'badge amber';
      statusBadge.textContent = '⏳ جاري قراءة جدول التسجيلات من هارد الـ DVR...';
    }
    listBox.innerHTML = '<div class="hint" style="padding:18px;text-align:center;">⏳ جاري الاستعلام من هارد الـ DVR في الفرع...</div>';

    try {
      const res = await callCctvApi('cctvAction', 'cctv_action', {
        action: 'search_recordings',
        payload: { dvr_id: dvrId, channel: ch, start_time: st, end_time: et },
      });
      if (res && res.ok && Array.isArray(res.items)) {
        cctvSmartPbFoundItems = res.items;
        renderSmartTimelineBar(res.items, dvrId, ch, dayStr);
        if (countBadge) countBadge.textContent = res.items.length + ' مقطع';

        if (!res.items.length) {
          if (statusBadge) {
            statusBadge.className = 'badge amber';
            statusBadge.textContent = '⚠ لا توجد تسجيلات في هذه الفترة';
          }
          listBox.innerHTML = '<div class="hint" style="padding:18px;text-align:center;">⚠ لم يتم العثور على ملفات تسجيل في هذه الفترة الزمنية على هارد الـ DVR.</div>';
        } else {
          if (statusBadge) {
            statusBadge.className = 'badge green';
            statusBadge.textContent = '✓ تم العثور على ' + res.items.length + ' مقطع مسجل — اضغط على أي مقطع للتشغيل';
          }
          listBox.innerHTML = res.items.map((it, idx) => {
            const stTimeOnly = String(it.start_time || '').split(' ')[1] || it.start_time;
            const etTimeOnly = String(it.end_time || '').split(' ')[1] || it.end_time;
            const badgeLbl = it.synthetic_rtsp
              ? 'RTSP 554 Direct'
              : (it.size_bytes > 0 ? ((it.size_bytes / (1024 * 1024)).toFixed(1) + ' MB') : 'تسجيل مستمر');
            return (
              '<div data-smart-pb-row="' + idx + '" style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;padding:8px 10px;border-radius:8px;background:var(--surface-2);border:1px solid var(--border);">' +
              '<div style="min-width:0;">' +
              '<div class="mono" dir="ltr" style="font-weight:800;font-size:12px;color:#e2e8f0;">🕒 ' + esc(stTimeOnly) + ' ⬅ ' + esc(etTimeOnly) + '</div>' +
              '<div style="font-size:10.5px;color:#34d399;margin-top:2px;">🟩 ' + esc(badgeLbl) + '</div>' +
              '</div>' +
              '<div style="display:flex;gap:4px;">' +
              '<button type="button" class="btn btn-primary btn-sm" data-smart-pb-play="' + idx + '" style="padding:3px 9px;font-size:11px;font-weight:800;">▶ تشغيل</button>' +
              '<button type="button" class="btn btn-ghost btn-sm" data-pb-clip="1" data-pb-dvr="' + esc(dvrId) + '" data-pb-ch="' + ch + '" data-pb-st="' + esc(it.start_time) + '" data-pb-et="' + esc(it.end_time) + '" style="padding:3px 7px;font-size:11px;" title="تحميل المقطع كملف MP4">⬇</button>' +
              '</div>' +
              '</div>'
            );
          }).join('');
        }
      } else {
        if (statusBadge) {
          statusBadge.className = 'badge red';
          statusBadge.textContent = '⚠ ' + ((res && res.error) || 'تعذر البحث');
        }
        listBox.innerHTML = '<div style="padding:14px;color:var(--danger);font-size:12.5px;">⚠ ' + esc((res && res.error) || 'تعذر الاتصال بهارد الـ DVR') + '</div>';
      }
    } catch (err) {
      if (listBox) listBox.innerHTML = '<div style="padding:14px;color:var(--danger);font-size:12.5px;">⚠ ' + esc(err.message || err) + '</div>';
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = orig;
      }
    }
  }

  function syncCctvNamingBranchDropdown(prefDvrId) {
    const sel = $('cctvNamingBranchSelect');
    if (!sel) return;
    if (!cctvDvrs.length) {
      sel.innerHTML = '<option value="">— أضف جهاز DVR أولاً —</option>';
      return;
    }
    const cur = prefDvrId || sel.value || ((cctvSelectedBranch !== 'all' && cctvSelectedBranch !== 'vip') ? cctvSelectedBranch : cctvDvrs[0].id);
    sel.innerHTML = cctvDvrs.map((d) => '<option value="' + esc(d.id) + '">🏢 ' + esc(d.name) + ' (' + (d.channels_count || 8) + ' قنوات)</option>').join('');
    const chosen = cctvDvrs.find((d) => d.id === cur) || cctvDvrs[0];
    sel.value = chosen.id;
  }

  function renderCctvBulkNamingTable(prefDvrId) {
    const wrap = $('cctvBulkNamingTableWrap');
    const sel = $('cctvNamingBranchSelect');
    if (!wrap || !sel) return;
    if (prefDvrId) sel.value = prefDvrId;
    const dvr = cctvDvrs.find((d) => d.id === sel.value) || cctvDvrs[0];
    if (!dvr) {
      wrap.innerHTML = '<div class="hint" style="padding:12px;">لا توجد أجهزة DVR مضافة بعد.</div>';
      return;
    }
    const cnt = Math.max(1, Number(dvr.channels_count || 8));
    const names = dvr.channel_names || {};
    const hiddenSet = new Set(Array.isArray(dvr.hidden_channels) ? dvr.hidden_channels.map(Number) : []);
    const deadSet = new Set(Array.isArray(dvr.dead_channels) ? dvr.dead_channels.map(Number) : []);

    const rows = [];
    for (let ch = 1; ch <= cnt; ch++) {
      const curTitle = names[String(ch)] || '';
      const isHidden = hiddenSet.has(ch);
      const isDead = deadSet.has(ch);
      const hasMic = hasChannelAudio(dvr, ch);
      const statusBadge = isHidden
        ? '<span class="badge gray">🙈 مخفية يدوياً</span>'
        : (isDead
          ? '<span class="badge amber">📵 بلا إشارة حالياً</span>'
          : '<span class="badge green">🟢 نشطة' + (hasMic ? ' · 🎙️ بصوت' : '') + '</span>');

      rows.push(
        '<tr style="border-bottom:1px solid var(--border);font-size:12.5px;">' +
        '<td style="padding:7px 10px;font-weight:800;white-space:nowrap;">🎥 كاميرا ' + ch + '</td>' +
        '<td style="padding:7px 10px;">' + statusBadge + '</td>' +
        '<td style="padding:7px 10px;min-width:230px;">' +
        '<input type="text" class="input" data-bulk-cam-name="' + ch + '" value="' + esc(curTitle) + '" placeholder="مثال: كاشير 1 · مدخل الفرع · مخزن · IP Imou" style="height:32px;font-size:12.5px;font-weight:700;">' +
        '</td>' +
        '<td style="padding:7px 10px;">' +
        '<div style="display:flex;gap:4px;flex-wrap:wrap;">' +
        '<button type="button" class="btn btn-ghost btn-sm" data-bulk-tag-ch="' + ch + '" data-bulk-tag-val="💰 كاشير" style="padding:2px 7px;font-size:11px;">💰 كاشير</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-bulk-tag-ch="' + ch + '" data-bulk-tag-val="🚪 مدخل الفرع" style="padding:2px 7px;font-size:11px;">🚪 مدخل</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-bulk-tag-ch="' + ch + '" data-bulk-tag-val="📦 مخزن" style="padding:2px 7px;font-size:11px;">📦 مخزن</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-bulk-tag-ch="' + ch + '" data-bulk-tag-val="🛒 صالة المبيعات" style="padding:2px 7px;font-size:11px;">🛒 صالة</button>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-bulk-tag-ch="' + ch + '" data-bulk-tag-val="🎥 IP Imou" style="padding:2px 7px;font-size:11px;color:#38bdf8;">🎥 IP Imou</button>' +
        '</div>' +
        '</td>' +
        '<td style="padding:7px 10px;text-align:center;">' +
        '<label style="display:inline-flex;align-items:center;gap:4px;cursor:pointer;font-size:11.5px;">' +
        '<input type="checkbox" data-bulk-cam-hide="' + ch + '"' + (isHidden ? ' checked' : '') + '>' +
        '<span>إخفاء</span>' +
        '</label>' +
        '</td>' +
        '</tr>'
      );
    }

    wrap.innerHTML =
      '<table style="width:100%;border-collapse:collapse;text-align:right;">' +
      '<thead>' +
      '<tr style="border-bottom:2px solid var(--border);font-size:12px;color:var(--muted);">' +
      '<th style="padding:7px 10px;">رقم القناة بالـ DVR</th>' +
      '<th style="padding:7px 10px;">حالة الإشارة</th>' +
      '<th style="padding:7px 10px;">اسم ومكان الكاميرا</th>' +
      '<th style="padding:7px 10px;">تسمية سريعة بضغطة واحدة (تُفعل الفلاتر الذكية)</th>' +
      '<th style="padding:7px 10px;text-align:center;">إخفاء القناة</th>' +
      '</tr>' +
      '</thead>' +
      '<tbody>' + rows.join('') + '</tbody>' +
      '</table>';
  }

  async function saveCctvBulkChannelNames() {
    const sel = $('cctvNamingBranchSelect');
    const btn = $('cctvSaveBulkNamesBtn');
    if (!sel || !sel.value) return;
    const dvrId = sel.value;
    const channelNames = {};
    const hiddenChannels = [];

    document.querySelectorAll('[data-bulk-cam-name]').forEach((inp) => {
      const ch = Number(inp.getAttribute('data-bulk-cam-name') || 0);
      if (ch >= 1) {
        channelNames[String(ch)] = String(inp.value || '').trim();
      }
    });
    document.querySelectorAll('[data-bulk-cam-hide]').forEach((chk) => {
      const ch = Number(chk.getAttribute('data-bulk-cam-hide') || 0);
      if (ch >= 1 && chk.checked) {
        hiddenChannels.push(ch);
      }
    });

    const orig = btn ? btn.innerHTML : '';
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> جاري الحفظ...';
    }
    try {
      const res = await callCctvApi('cctvAction', 'cctv_action', {
        action: 'save_bulk_channel_meta',
        payload: {
          dvr_id: dvrId,
          channel_names: channelNames,
          hidden_channels: hiddenChannels,
        },
      });
      if (res && res.ok) {
        if (Array.isArray(res.dvrs)) cctvDvrs = res.dvrs;
        renderCctvBulkNamingTable(dvrId);
        renderCctvFleetMatrixPanel();
        renderCctvSavedList();
        syncCctvBranchAndPageSelectors();
        toast('✅ تم حفظ جميع أسماء وتصنيفات كاميرات الفرع بنجاح');
      } else {
        toast((res && res.error) || 'تعذر حفظ الأسماء', 'error');
      }
    } catch (err) {
      toast('خطأ: ' + (err.message || err), 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = orig;
      }
    }
  }

  function openCctvPlaybackModal(prefDvrId, prefChannel) {
    if (!cctvDvrs.length) {
      toast('أضف جهاز DVR أولاً لاسترجاع التسجيلات', 'error');
      return;
    }
    // Redirect to the new in-page Smart 24h Timeline Playback Studio tab!
    syncCctvSmartPlaybackDropdowns(prefDvrId, prefChannel || 1);
    switchCctvMainSubTab('playback');
    runSmartTimelinePlaybackSearch();
  }

  function buildCctvClipUrl(dvrId, channel, startTime, endTime) {
    const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
    const qs = new URLSearchParams({
      dvr_id: String(dvrId || ''),
      channel: String(channel || 1),
      start_time: startTime,
      end_time: endTime,
    });
    if (tok) qs.set('token', tok);
    return '/api/cctv/clip?' + qs.toString();
  }

  async function downloadCctvSnapshotUrl(srcUrl, fileName) {
    if (!srcUrl) {
      toast('انتظر ظهور صورة الكاميرا أولاً', 'error');
      return;
    }
    try {
      if (srcUrl.startsWith('data:') && api && typeof api.saveBase64Image === 'function') {
        const res = await api.saveBase64Image(srcUrl, fileName);
        if (res && res.success) toast('✓ تم حفظ لقطة الكاميرا في التنزيلات');
        return;
      }
      const resp = await fetch(srcUrl);
      const blob = await resp.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = fileName;
      document.body.appendChild(a);
      a.click();
      setTimeout(() => {
        URL.revokeObjectURL(a.href);
        a.remove();
      }, 1500);
      toast('📸 تم تنزيل لقطة الكاميرا');
    } catch (e) {
      toast('تعذر حفظ اللقطة: ' + (e.message || e), 'error');
    }
  }

  async function refreshCctvBridgeDevicesDropdown(selectedId) {
    const sel = $('cctvBridgeDeviceSelect');
    if (!sel) return;
    try {
      const rDevs = await api.getRelayDevices();
      cctvBridgeDevicesCache = Array.isArray(rDevs) ? rDevs : ((rDevs && rDevs.devices) || []);
    } catch (_) { }
    const curVal = selectedId !== undefined ? selectedId : sel.value;
    const opts = ['<option value="">— اختر جهاز الكمبيوتر الموجود في نفس الفرع / المخزن —</option>'];
    cctvBridgeDevicesCache.forEach((d) => {
      const online = Boolean(d.online);
      const name = d.label || d.hostname || d.device_id;
      const ver = d.app_version || '1.0.0';
      const dot = online ? '🟢 متصل' : '⚪ غير متصل';
      opts.push(
        '<option value="' + esc(d.device_id) + '">' +
        dot + ' — ' + esc(name) + ' (v' + esc(ver) + (d.ip ? ' · ' + esc(d.ip) : '') + ')' +
        '</option>'
      );
    });
    sel.innerHTML = opts.join('');
    if (curVal) sel.value = curVal;
    checkSelectedBridgeDeviceVersion();
  }

  function isClientVerReadyForCctv(verStr) {
    const p = String(verStr || '0.0.0').trim().replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
    if ((p[0] || 0) !== 1) return (p[0] || 0) > 1;
    if ((p[1] || 0) !== 1) return (p[1] || 0) > 1;
    return (p[2] || 0) >= 0;
  }

  function checkSelectedBridgeDeviceVersion() {
    const box = $('cctvBridgeUpgradeBox');
    const txt = $('cctvBridgeUpgradeText');
    const sel = $('cctvBridgeDeviceSelect');
    const mode = ($('cctvModeSelect') && $('cctvModeSelect').value) || 'bridge';
    if (!box || !sel || mode !== 'bridge' || !sel.value) {
      if (box) box.style.display = 'none';
      return;
    }
    const dev = cctvBridgeDevicesCache.find((d) => d.device_id === sel.value);
    if (!dev || isClientVerReadyForCctv(dev.app_version)) {
      box.style.display = 'none';
      return;
    }
    const name = dev.label || dev.hostname || dev.device_id;
    if (txt) {
      txt.textContent =
        '⚠ جهاز «' + name + '» يعمل بالإصدار v' + (dev.app_version || '1.0.0') +
        ' — اضغط الزر لترقيته صامتاً بالخلفية إلى v1.1.0 لتفعيل فحص الهارد واسترجاع التسجيلات.';
    }
    box.style.display = 'flex';
  }

  function syncCctvModeRowsUi(modeVal) {
    const mode = modeVal || (($('cctvModeSelect') && $('cctvModeSelect').value) || 'router');
    if ($('cctvRouterRow')) $('cctvRouterRow').style.display = mode === 'router' ? '' : 'none';
    if ($('cctvBridgeDeviceRow')) $('cctvBridgeDeviceRow').style.display = (mode === 'router' || mode === 'bridge') ? '' : 'none';
    if ($('cctvAutoDetectRouterIpBtn')) $('cctvAutoDetectRouterIpBtn').style.display = mode === 'router' ? '' : 'none';
    if ($('cctvBridgeDeviceLabel')) {
      $('cctvBridgeDeviceLabel').textContent = mode === 'router'
        ? '💻 اختر أي كمبيوتر بالفرع على نفس الراوتر (لسحب ومزامنة الـ Public IP تلقائياً بدون جسر كاميرات)'
        : '💻 اختر كمبيوتر الفرع المتصل على نفس راوتر الـ DVR';
    }
    if ($('cctvBridgeDeviceHint')) {
      $('cctvBridgeDeviceHint').innerHTML = mode === 'router'
        ? '💡 <b>في وضع راوتر الفرع المباشر (Auto-DDNS):</b> اختيار أي كمبيوتر في الفرع يملأ خانة الـ <b>Public IP</b> فوراً ويحدّثها تلقائياً كلما تغيّر IP الراوتر، مع <b>0% استهلاك</b> من جهاز الموظف (البث يمر 100% من الراوتر مباشرةً).'
        : 'يعمل برنامج <b>IT ELKHAWGA Client v1.1.0</b> على جهاز الفرع كجسر محلي آمن لجلب البث وفحص الهارد واسترجاع المقاطع لحظة الطلب فقط دون الحاجة لـ Static IP.';
    }
  }

  function resetCctvForm() {
    cctvDetectedChannelNames = null;
    if ($('cctvEditIdInput')) $('cctvEditIdInput').value = '';
    if ($('cctvFormTitle')) $('cctvFormTitle').textContent = '➕ إضافة جهاز Dahua DVR / XVR جديد (فرع أو مخزن)';
    if ($('cctvNameInput')) $('cctvNameInput').value = '';
    if ($('cctvModeSelect')) $('cctvModeSelect').value = 'router';
    syncCctvModeRowsUi('router');
    if ($('cctvRouterHostInput')) $('cctvRouterHostInput').value = '';
    if ($('cctvRouterHttpPortInput')) $('cctvRouterHttpPortInput').value = '8085';
    if ($('cctvRouterRtspPortInput')) $('cctvRouterRtspPortInput').value = '554';
    if ($('cctvBridgeDeviceSelect')) $('cctvBridgeDeviceSelect').value = '';
    if ($('cctvHostInput')) $('cctvHostInput').value = '10.10.1.108';
    if ($('cctvHttpPortInput')) $('cctvHttpPortInput').value = '80';
    if ($('cctvChannelsInput')) $('cctvChannelsInput').value = '8';
    if ($('cctvUserInput')) $('cctvUserInput').value = 'admin';
    if ($('cctvPassInput')) {
      $('cctvPassInput').value = '';
      $('cctvPassInput').placeholder = 'أدخل كلمة مرور جهاز Dahua DVR';
    }
    if ($('cctvAllowedAdminsInput')) $('cctvAllowedAdminsInput').value = '';
    if ($('cctvTestResultBanner')) $('cctvTestResultBanner').style.display = 'none';
    if ($('cctvScanResultsBox')) $('cctvScanResultsBox').style.display = 'none';
  }

  function collectCctvFormPayload() {
    const rawMode = ($('cctvModeSelect') && $('cctvModeSelect').value) || 'router';
    const mode = rawMode === 'router' ? 'router' : (rawMode === 'direct' ? 'direct' : 'bridge');
    const out = {
      id: (($('cctvEditIdInput') && $('cctvEditIdInput').value) || '').trim(),
      name: (($('cctvNameInput') && $('cctvNameInput').value) || '').trim(),
      connection_mode: mode,
      router_host: mode === 'router' ? (($('cctvRouterHostInput') && $('cctvRouterHostInput').value) || '').trim() : '',
      router_http_port: Number(($('cctvRouterHttpPortInput') && $('cctvRouterHttpPortInput') || {}).value || 8085) || 8085,
      router_rtsp_port: Number(($('cctvRouterRtspPortInput') && $('cctvRouterRtspPortInput') || {}).value || 554) || 554,
      bridge_device_id: (mode === 'bridge' || mode === 'router') ? (($('cctvBridgeDeviceSelect') && $('cctvBridgeDeviceSelect').value) || '').trim() : '',
      backup_bridge_device_id: '',
      host: (($('cctvHostInput') && $('cctvHostInput').value) || '10.10.1.108').trim(),
      http_port: Number(($('cctvHttpPortInput') && $('cctvHttpPortInput').value) || 80) || 80,
      channels_count: Number(($('cctvChannelsInput') && $('cctvChannelsInput').value) || 8) || 8,
      username: (($('cctvUserInput') && $('cctvUserInput').value) || 'admin').trim() || 'admin',
      password: ($('cctvPassInput') && $('cctvPassInput').value) || '',
      allowed_admins: (($('cctvAllowedAdminsInput') && $('cctvAllowedAdminsInput').value) || '').trim(),
    };
    if (cctvDetectedChannelNames && Object.keys(cctvDetectedChannelNames).length) {
      out.channel_names = cctvDetectedChannelNames;
    }
    return out;
  }

  async function loadCctvDvrs(reRenderWall) {
    try {
      const prevSig = JSON.stringify(cctvDvrs.map((d) => d.id + ':' + d.channels_count + ':' + (d.enabled !== false ? 1 : 0)));
      const res = await callCctvApi('cctvListDvrs', 'cctv_list_dvrs', {});
      if (res && res.settings) {
        cctvSettings = res.settings;
      }
      if (res && Array.isArray(res.dvrs)) {
        cctvDvrs = res.dvrs;
        try { localStorage.setItem('ibp_cctv_dvrs_cache_v2', JSON.stringify(cctvDvrs)); } catch (_) {}
      }
      const nextSig = JSON.stringify(cctvDvrs.map((d) => d.id + ':' + d.channels_count + ':' + (d.enabled !== false ? 1 : 0)));
      applyCctvRoleVisibility();
      syncCctvBranchAndPageSelectors();
      renderCctvSavedList();
      if ((reRenderWall || prevSig !== nextSig) && $('view-cameras') && $('view-cameras').classList.contains('active')) {
        renderCctvWall();
      }
    } catch (_) { }
  }

  async function openCamerasView() {
    cctvLivePlaying = true;
    if ($('cctvPlayPauseBtn')) {
      $('cctvPlayPauseBtn').textContent = '⏸ إيقاف';
      $('cctvPlayPauseBtn').className = 'btn btn-success btn-sm';
    }
    if (cctvDvrs.length > 0) {
      syncCctvBranchAndPageSelectors();
      renderCctvWall();
      loadCctvDvrs(false);
    } else {
      await loadCctvDvrs(false);
      renderCctvWall();
    }
    ensureCctvAutoSignalLoop();
    // Auto-discover microphone-enabled channels once in the background so `🎙️` badges appear automatically
    for (const d of cctvDvrs) {
      if (d && d.enabled !== false && !d.audio_scanned && !cctvAudioScanAttempted.has(d.id)) {
        cctvAudioScanAttempted.add(d.id);
        callCctvApi('cctvAction', 'cctv_action', {
          action: 'detect_audio',
          payload: { dvr_id: d.id },
        })
          .then((r) => {
            if (r && r.ok && Array.isArray(r.dvrs)) {
              cctvDvrs = r.dvrs;
              if ($('view-cameras') && $('view-cameras').classList.contains('active')) {
                syncCctvAudioButtonsUi();
              }
            }
          })
          .catch(() => { });
      }
    }
  }

  (function initCctvUi() {
    if (!document.getElementById('cctvModernVmsCss')) {
      const stEl = document.createElement('style');
      stEl.id = 'cctvModernVmsCss';
      stEl.textContent = [
        '#view-cameras .cctv-cmd-bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding:7px 12px;border-radius:12px;background:linear-gradient(135deg,rgba(15,23,42,0.97),rgba(2,6,23,0.99));border:1px solid rgba(56,189,248,0.24);box-shadow:0 8px 24px rgba(0,0,0,0.28);}',
        '#view-cameras .cctv-filter-strip{display:flex;flex-direction:column;gap:6px;padding:7px 11px;border-radius:12px;background:var(--surface-1);border:1px solid var(--border);}',
        '#view-cameras .cctv-seg-group{display:inline-flex;align-items:center;gap:2px;padding:2px;border-radius:9px;background:rgba(15,23,42,0.72);border:1px solid rgba(148,163,184,0.2);}',
        '#view-cameras .cctv-tile{transition:border-color 0.18s ease,box-shadow 0.18s ease;}',
        '#view-cameras .cctv-tile:hover{border-color:rgba(56,189,248,0.68)!important;box-shadow:0 8px 26px rgba(2,132,199,0.22)!important;}',
        '#view-cameras .cctv-tile-title-pill{position:absolute;top:7px;right:8px;z-index:4;max-width:calc(100% - 16px);display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:999px;background:rgba(2,6,23,0.72);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px);border:1px solid rgba(148,163,184,0.2);pointer-events:none;transition:opacity 0.22s ease;}',
        '#view-cameras .cctv-tile-hover-hud{opacity:0;pointer-events:none;transition:opacity 0.18s ease,transform 0.18s ease;}',
        '#view-cameras .cctv-tile:hover .cctv-tile-hover-hud,#view-cameras .cctv-tile.cctv-tile-media-active .cctv-tile-hover-hud,html.itk-touch-device #view-cameras .cctv-tile-hover-hud{opacity:0.96!important;pointer-events:auto!important;}',
        '@media (hover:none),(pointer:coarse),(any-pointer:coarse){#view-cameras .cctv-tile-hover-hud{opacity:0.96!important;pointer-events:auto!important;}#view-cameras .cctv-tile-hover-hud .btn{min-height:28px!important;min-width:28px!important;padding:2px 7px!important;touch-action:manipulation;}}',
        '#cctvTheaterStage.itk-pseudo-fs{position:fixed!important;inset:0!important;z-index:99980!important;width:100vw!important;height:100dvh!important;max-height:none!important;margin:0!important;padding:max(8px,env(safe-area-inset-top)) 8px max(8px,env(safe-area-inset-bottom))!important;background:#020617!important;overflow:hidden!important;display:flex!important;flex-direction:column!important;}',
        '#cctvTheaterStage.itk-pseudo-fs #cctvHdModal{top:0!important;left:0!important;right:0!important;bottom:0!important;height:100dvh!important;border-radius:0!important;border:none!important;}',
        '#cctvWallGrid.cctv-scroll-square{align-content:start!important;overflow-y:auto!important;scrollbar-width:thin;}',
        '#cctvWallGrid.cctv-scroll-square .cctv-tile{height:auto!important;aspect-ratio:1/1!important;min-height:0!important;}',
        '#cctvWallGrid[data-grid-cols="4"] .cctv-tile-meta-tag,#cctvWallGrid[data-grid-cols="5"] .cctv-tile-meta-tag,#cctvWallGrid[data-grid-cols="6"] .cctv-tile-meta-tag,#cctvWallGrid[data-grid-cols="8"] .cctv-tile-meta-tag{display:none!important;}',
        '#cctvWallGrid[data-grid-cols="5"] .cctv-tile-title-pill,#cctvWallGrid[data-grid-cols="6"] .cctv-tile-title-pill,#cctvWallGrid[data-grid-cols="8"] .cctv-tile-title-pill{top:4px!important;right:4px!important;padding:1.5px 5px!important;gap:3px!important;max-width:calc(100% - 34px)!important;background:rgba(2,6,23,0.64)!important;}',
        '#cctvWallGrid[data-grid-cols="5"] .cctv-tile-title-pill span,#cctvWallGrid[data-grid-cols="6"] .cctv-tile-title-pill span,#cctvWallGrid[data-grid-cols="8"] .cctv-tile-title-pill span{font-size:9.5px!important;}',
        '#cctvWallGrid[data-grid-cols="6"] .cctv-tile-hover-hud,#cctvWallGrid[data-grid-cols="8"] .cctv-tile-hover-hud{gap:2px!important;padding:2px 3px!important;bottom:3px!important;left:3px!important;}',
        '#cctvWallGrid[data-grid-cols="6"] .cctv-tile-hover-hud .btn,#cctvWallGrid[data-grid-cols="8"] .cctv-tile-hover-hud .btn{height:20px!important;min-height:20px!important;min-width:20px!important;padding:0 3px!important;font-size:9px!important;}',
        '#view-cameras .cctv-quick-strip{display:flex;align-items:center;gap:6px;overflow-x:auto;padding:4px 2px 6px;}',
        '#view-cameras .cctv-quick-pill{flex-shrink:0;padding:4px 10px;border-radius:999px;font-size:11.5px;font-weight:700;cursor:pointer;border:1px solid rgba(148,163,184,0.28);background:rgba(15,23,42,0.85);color:#cbd5e1;transition:all 0.15s ease;white-space:nowrap;}',
        '#view-cameras .cctv-quick-pill:hover{border-color:#38bdf8;color:#ffffff;}',
        '#view-cameras .cctv-quick-pill.active{background:linear-gradient(135deg,#0284c7,#2563eb);border-color:#38bdf8;color:#ffffff;box-shadow:0 0 12px rgba(56,189,248,0.4);}',
      ].join('\n');
      document.head.appendChild(stEl);
    }
    if ($('cctvBranchSelect')) {
      $('cctvBranchSelect').addEventListener('change', (e) => {
        cctvSelectedBranch = e.target.value || 'all';
        localStorage.setItem('ibp_cctv_selected_branch', cctvSelectedBranch);
        cctvChannelPage = 0;
        renderCctvWall();
      });
    }
    if ($('cctvPageSelect')) {
      $('cctvPageSelect').addEventListener('change', (e) => {
        cctvChannelPage = Number(e.target.value || 0) || 0;
        renderCctvWall();
      });
    }
    document.querySelectorAll('[data-cctv-grid]').forEach((btn) => {
      btn.addEventListener('click', () => {
        cctvGridPreset = normalizeSavedGridPreset(btn.getAttribute('data-cctv-grid') || 4);
        try {
          localStorage.setItem('ibp_cctv_grid_preset', String(cctvGridPreset));
          localStorage.setItem('ibp_cctv_grid_cols', String(cctvGridPreset));
        } catch (_) {}
        cctvChannelPage = 0;
        cctvFocusedTileKey = '';
        renderCctvWall();
      });
    });

    if ($('cctvSquareModeBtn')) {
      $('cctvSquareModeBtn').addEventListener('click', () => {
        cctvSquareTileMode = !cctvSquareTileMode;
        try { localStorage.setItem('ibp_cctv_square_mode', cctvSquareTileMode ? '1' : '0'); } catch (_) {}
        if ($('cctvSquareModeBtn')) {
          $('cctvSquareModeBtn').className = 'btn btn-sm ' + (cctvSquareTileMode ? 'btn-primary' : 'btn-ghost');
          $('cctvSquareModeBtn').textContent = cctvSquareTileMode ? '⬜ مربّع ✓' : '▭ مستطيل';
        }
        applyCctvWallGeometry($('cctvWallGrid'));
        toast(cctvSquareTileMode
          ? '⬜ تم تفعيل التقسيم المربّع الذكي — استغلال أقصى لمساحة الشاشة'
          : '▭ تم التحويل للتقسيم المستطيل الكلاسيكي');
      });
    }

    if ($('cctvZoneSelectDropdown')) {
      $('cctvZoneSelectDropdown').addEventListener('change', (e) => {
        cctvActiveZone = e.target.value || 'all';
        cctvChannelPage = 0;
        renderCctvWall();
      });
    }

    const stepSelectedDvrBranch = (dir) => {
      const enabledDvrs = cctvDvrs.filter((d) => d.enabled !== false);
      if (!enabledDvrs.length) return;
      const order = ['all', ...enabledDvrs.map((d) => d.id)];
      let curIdx = order.indexOf(cctvSelectedBranch);
      if (curIdx === -1) curIdx = 0;
      const nextIdx = (curIdx + dir + order.length) % order.length;
      cctvSelectedBranch = order[nextIdx];
      cctvTreeSidebarOpen = false;
      localStorage.setItem('ibp_cctv_selected_branch', cctvSelectedBranch);
      cctvChannelPage = 0;
      if ($('cctvBranchSelect')) $('cctvBranchSelect').value = cctvSelectedBranch;
      renderCctvWall();
    };
    if ($('cctvPrevBranchBtn')) {
      $('cctvPrevBranchBtn').addEventListener('click', () => stepSelectedDvrBranch(-1));
    }
    if ($('cctvNextBranchBtn')) {
      $('cctvNextBranchBtn').addEventListener('click', () => stepSelectedDvrBranch(1));
    }
    if ($('cctvFleetDrawerSearch')) {
      $('cctvFleetDrawerSearch').addEventListener('input', (e) => {
        cctvFleetDrawerQuery = String(e.target.value || '');
        renderCctvVmsTreeSidebar();
      });
    }

    if ($('cctvEngineModeSelect')) {
      $('cctvEngineModeSelect').value = cctvEngineMode;
      $('cctvEngineModeSelect').addEventListener('change', (e) => {
        cctvEngineMode = e.target.value || 'nextgen';
        localStorage.setItem('ibp_cctv_engine_mode', cctvEngineMode);
        renderCctvWall();
        const lbls = {
          nextgen: '🚀 تم تفعيل مشغل الجيل الجديد (WebRTC + Direct fMP4/MSE Zero-Transcode)',
          webrtc: '⚡ تم تفعيل وضع WebRTC WHEP منخفض التأخير',
          mse: '🎬 تم تفعيل البث المباشر fMP4/MSE بدون إعادة ترميز (H.264 / H.265)',
          hls: '📡 تم تفعيل وضع HLS Low-Latency',
          legacy: '🛡️ تم تفعيل المشغل الاحتياطي (Legacy MJPEG Buffer)',
        };
        toast(lbls[cctvEngineMode] || lbls.nextgen);
      });
    }

    if ($('cctvSaveLayoutBtn')) {
      $('cctvSaveLayoutBtn').addEventListener('click', () => {
        const computed = getVisibleCctvTiles();
        const order = (computed.allTiles || []).map((t) => t.dvrId + ':' + t.channel);
        cctvCustomLayoutOrder = order;
        localStorage.setItem('ibp_cctv_custom_layout', JSON.stringify({
          gridCols: cctvGridCols,
          branch: cctvSelectedBranch,
          order,
          savedAt: Date.now(),
        }));
        localStorage.setItem('ibp_cctv_grid_cols', String(cctvGridCols));
        localStorage.setItem('ibp_cctv_selected_branch', cctvSelectedBranch);
        toast('💾 تم حفظ تخطيط وترتيب الكاميرات بنجاح (Layout Saved)');
      });
    }

    if ($('cctvResetLayoutBtn')) {
      $('cctvResetLayoutBtn').addEventListener('click', () => {
        cctvCustomLayoutOrder = [];
        localStorage.removeItem('ibp_cctv_custom_layout');
        renderCctvWall();
        toast('↺ تمت استعادة الترتيب الافتراضي للكاميرات');
      });
    }

    if ($('cctvStreamQualitySelect')) {
      $('cctvStreamQualitySelect').value = cctvStreamQualityMode;
      $('cctvStreamQualitySelect').addEventListener('change', (e) => {
        cctvStreamQualityMode = e.target.value || 'auto';
        localStorage.setItem('ibp_cctv_quality_mode', cctvStreamQualityMode);
        renderCctvWall();
        const msg = cctvStreamQualityMode === 'main'
          ? '✨ تم تفعيل البث الرئيسي عالي الدقة (Main Stream HD) لجميع الكاميرات'
          : (cctvStreamQualityMode === 'sub'
            ? '⚡ تم تفعيل البث الفرعي فائق السرعة (Sub Stream SD)'
            : '🧠 تم تفعيل التبديل الذكي (Auto Main/Sub حسب عدد الكاميرات والتركيز)');
        toast(msg);
      });
    }

    const syncBufferToggleBtnUi = () => {
      const bBtn = $('cctvBufferToggleBtn');
      if (!bBtn) return;
      const isSmooth = cctvBufferMode === 'smooth3s';
      bBtn.textContent = isSmooth ? '🌊 مانع تقطيع: مفعّل ✓' : '⚡ وضع لحظي';
      bBtn.className = 'btn btn-sm ' + (isSmooth ? 'btn-primary' : 'btn-ghost');
      bBtn.style.background = isSmooth ? 'linear-gradient(135deg,#0284c7,#059669)' : '';
      bBtn.style.color = isSmooth ? '#ffffff' : '#38bdf8';
    };
    syncBufferToggleBtnUi();
    if ($('cctvBufferToggleBtn')) {
      $('cctvBufferToggleBtn').addEventListener('click', () => {
        cctvBufferMode = cctvBufferMode === 'smooth3s' ? 'realtime' : 'smooth3s';
        try { localStorage.setItem('ibp_cctv_buffer_mode', cctvBufferMode); } catch (_) {}
        if ($('cctvBufferModeSelect')) $('cctvBufferModeSelect').value = cctvBufferMode;
        syncBufferToggleBtnUi();
        renderCctvWall();
        toast(cctvBufferMode === 'smooth3s'
          ? '🌊 تم تفعيل «مانع التقطيع» — وسادة استقرار 2.5 ثانية لبث فائق السلاسة على الواي فاي والآيباد'
          : '⚡ تم التحويل إلى «الوضع اللحظي» منخفض التأخير');
      });
    }
    if ($('cctvBufferModeSelect')) {
      $('cctvBufferModeSelect').value = cctvBufferMode;
      $('cctvBufferModeSelect').addEventListener('change', (e) => {
        cctvBufferMode = e.target.value || 'realtime';
        localStorage.setItem('ibp_cctv_buffer_mode', cctvBufferMode);
        syncBufferToggleBtnUi();
        renderCctvWall();
        toast(cctvBufferMode === 'smooth3s'
          ? '🌊 تم تفعيل وضع السلاسة الفائقة (مانع التقطيع)'
          : '⚡ تم تفعيل وضع البث اللحظي منخفض التأخير');
      });
    }

    const syncAspectFitButtons = () => {
      const fitCss = cctvAspectFitMode === 'contain' ? 'contain' : 'fill';
      const lbl = cctvAspectFitMode === 'contain' ? '📐 Fit to Screen' : '🖼️ Fill Screen';
      if ($('cctvAspectFitBtn')) $('cctvAspectFitBtn').textContent = lbl;
      if ($('cctvHdFitToggleBtn')) $('cctvHdFitToggleBtn').textContent = lbl;
      document.querySelectorAll('#cctvWallGrid img, #cctvWallGrid video').forEach((el) => {
        el.style.objectFit = fitCss;
      });
      if ($('cctvHdImg')) $('cctvHdImg').style.objectFit = fitCss;
      if ($('cctvHdVideo')) $('cctvHdVideo').style.objectFit = fitCss;
    };
    syncAspectFitButtons();

    const toggleAspectFitMode = () => {
      cctvAspectFitMode = cctvAspectFitMode === 'contain' ? 'fill' : 'contain';
      localStorage.setItem('ibp_cctv_aspect_fit', cctvAspectFitMode);
      syncAspectFitButtons();
      toast(cctvAspectFitMode === 'contain'
        ? '📐 تم تفعيل Fit to Screen (المحافظة على الأبعاد الأصلية بدون تمدد)'
        : '🖼️ تم تفعيل Fill Screen (ملء شاشة المشغل بالكامل 100% بدون حواف)');
    };

    if ($('cctvHdStreamSwitchBtn')) {
      $('cctvHdStreamSwitchBtn').addEventListener('click', () => {
        if (!cctvHdTarget) return;
        const nextHd = !cctvHdTarget.hd;
        openCctvHdModal(cctvHdTarget.tilesList, cctvHdTarget.index, nextHd);
        toast(nextHd ? '✨ تم التحويل إلى البث الرئيسي Main Stream HD' : '⚡ تم التحويل إلى البث الفرعي Sub Stream SD');
      });
    }

    if ($('cctvHdPipBtn')) {
      $('cctvHdPipBtn').addEventListener('click', async () => {
        const vid = $('cctvHdVideo');
        if (!vid || vid.style.display === 'none' || vid.readyState < 2) {
          toast('نافذة PiP تتطلب تشغيل البث عبر محرك الفيديو المباشر أولاً', 'error');
          return;
        }
        try {
          if (document.pictureInPictureElement) {
            await document.exitPictureInPicture();
          } else if (typeof vid.requestPictureInPicture === 'function') {
            await vid.requestPictureInPicture();
            toast('⧉ تم فتح الكاميرا في نافذة عائمة (Picture-in-Picture)');
          } else if (typeof vid.webkitSupportsPresentationMode === 'function' && vid.webkitSupportsPresentationMode('picture-in-picture')) {
            vid.webkitSetPresentationMode(vid.webkitPresentationMode === 'picture-in-picture' ? 'inline' : 'picture-in-picture');
            toast('⧉ تم فتح الكاميرا في نافذة عائمة للآيباد (Picture-in-Picture)');
          } else {
            toast('متصفحك الحالي لا يدعم Picture-in-Picture', 'error');
          }
        } catch (err) {
          toast('تعذر فتح نافذة PiP: ' + (err.message || err), 'error');
        }
      });
    }

    if ($('cctvHdCloseBtnTop')) {
      $('cctvHdCloseBtnTop').addEventListener('click', closeCctvHdModal);
    }

    const toggleHdTrueFullscreen = async () => {
      const stage = $('cctvTheaterStage') || $('cctvHdModalCard') || $('cctvHdModal');
      if (!stage) return;
      await toggleCrossPlatformCctvFullscreen(stage);
    };

    if ($('cctvHdTrueFullscreenBtn')) {
      $('cctvHdTrueFullscreenBtn').addEventListener('click', toggleHdTrueFullscreen);
    }
    if ($('cctvHdViewport')) {
      $('cctvHdViewport').addEventListener('dblclick', (ev) => {
        if (ev.target.closest('button') || ev.target.closest('#cctvPtzPad')) return;
        // Ignore the 2nd click of the user's double-click that just opened the modal (<650ms ago)!
        if (Date.now() - cctvHdOpenedAt < 650) return;
        // Just like Dahua SmartPSS: double-clicking the enlarged camera returns cleanly to the multi-camera grid!
        closeCctvHdModal();
      });
    }

    // Auto-hide HUD controls after 2.5s of mouse/touch inactivity in Enlarged Camera & Fullscreen Wall,
    // and immediately restore them on any mouse movement, wheel scroll, key press, or touch!
    const hdModalEl = $('cctvHdModal');
    if (hdModalEl) {
      ['mousemove', 'pointermove', 'mousedown', 'pointerdown', 'wheel', 'touchstart', 'touchmove'].forEach((evtName) => {
        hdModalEl.addEventListener(evtName, () => {
          wakeCctvHdHud();
        }, { passive: true });
      });
    }
    const theaterStageEl = $('cctvTheaterStage');
    if (theaterStageEl) {
      ['mousemove', 'pointermove', 'mousedown', 'pointerdown', 'wheel', 'touchstart', 'touchmove'].forEach((evtName) => {
        theaterStageEl.addEventListener(evtName, () => {
          wakeCctvWallFsHud();
        }, { passive: true });
      });
    }
    window.addEventListener('keydown', () => {
      wakeCctvHdHud();
      wakeCctvWallFsHud();
    }, { passive: true });

    if ($('cctvAspectFitBtn')) {
      $('cctvAspectFitBtn').addEventListener('click', toggleAspectFitMode);
    }
    if ($('cctvHdFitToggleBtn')) {
      $('cctvHdFitToggleBtn').addEventListener('click', toggleAspectFitMode);
    }

    if ($('cctvFullscreenWallBtn')) {
      $('cctvFullscreenWallBtn').addEventListener('click', async () => {
        const stage = $('cctvTheaterStage') || $('view-cameras');
        if (!stage) return;
        await toggleCrossPlatformCctvFullscreen(stage);
      });
    }

    const syncCctvFullscreenUiState = () => {
      const isFs = isCctvAnyFullscreen();
      const stage = $('cctvTheaterStage');
      if (stage) {
        stage.style.background = isFs ? '#020617' : '';
        stage.style.padding = isFs ? '6px' : '';
      }
      if ($('cctvFullscreenWallBtn')) {
        $('cctvFullscreenWallBtn').textContent = isFs ? '🗗 إنهاء ملء الشاشة' : '⛶ ملء الشاشة';
      }
      if ($('cctvStreamStatusHint')) {
        $('cctvStreamStatusHint').style.display = isFs ? 'none' : 'flex';
      }
      if (!isFs) {
        if (cctvWallFsIdleTimer) {
          clearTimeout(cctvWallFsIdleTimer);
          cctvWallFsIdleTimer = null;
        }
        setCctvWallFsHudVisible(true);
      } else {
        wakeCctvWallFsHud();
      }
      const hdModal = $('cctvHdModal');
      const isHdOpen = Boolean(hdModal && hdModal.classList.contains('show'));
      if (isHdOpen && hdModal) {
        hdModal.style.height = isFs ? 'calc(100vh - 12px)' : 'calc(100vh - 108px)';
      }
      wakeCctvHdHud();
      if ($('cctvHdTrueFullscreenBtn')) {
        $('cctvHdTrueFullscreenBtn').textContent = isFs ? '🗗 إنهاء الشاشة الكاملة' : '⛶ شاشة كاملة';
      }
      // Update wall container height smoothly in-place on fullscreen enter/exit WITHOUT destroying & rebuilding <video> players!
      const wall = $('cctvWallGrid');
      if (wall && cctvRenderedPageTiles && cctvRenderedPageTiles.length > 0) {
        applyCctvWallGeometry(wall);
      }
    };
    ['fullscreenchange', 'webkitfullscreenchange', 'itkfullscreenchange'].forEach((fsEvt) => {
      document.addEventListener(fsEvt, syncCctvFullscreenUiState);
    });

    if ($('cctvAutoHideSwitch')) {
      $('cctvAutoHideSwitch').addEventListener('change', async (e) => {
        const val = Boolean(e.target.checked);
        cctvSettings.auto_hide_empty = val;
        cctvChannelPage = 0;
        renderCctvWall();
        await callCctvApi('cctvAction', 'cctv_action', {
          action: 'save_settings',
          payload: { auto_hide_empty: val },
        }).catch(() => { });
      });
    }

    // Enterprise VMS Controls: Tree Sidebar, Smart Functional Zones, Instant Search, Paging & Fleet Matrix
    if ($('cctvTreeToggleBtn')) {
      $('cctvTreeToggleBtn').addEventListener('click', () => {
        cctvTreeSidebarOpen = !cctvTreeSidebarOpen;
        localStorage.setItem('ibp_cctv_tree_open', cctvTreeSidebarOpen ? '1' : '0');
        renderCctvVmsTreeSidebar();
      });
    }
    if ($('cctvTreeCloseBtn')) {
      $('cctvTreeCloseBtn').addEventListener('click', () => {
        cctvTreeSidebarOpen = false;
        localStorage.setItem('ibp_cctv_tree_open', '0');
        renderCctvVmsTreeSidebar();
      });
    }
    if ($('cctvTreeExpandAllBtn')) {
      $('cctvTreeExpandAllBtn').addEventListener('click', () => {
        cctvTreeShowChannels = !cctvTreeShowChannels;
        if (!cctvTreeShowChannels) cctvTreeExpandedBranches.clear();
        renderCctvVmsTreeSidebar();
      });
    }
    if ($('cctvPrevPageBtn')) {
      $('cctvPrevPageBtn').addEventListener('click', () => {
        const computed = getVisibleCctvTiles();
        const total = computed.totalPages || 1;
        if (total > 1) {
          cctvChannelPage = (cctvChannelPage - 1 + total) % total;
          renderCctvWall();
        }
      });
    }
    if ($('cctvNextPageBtn')) {
      $('cctvNextPageBtn').addEventListener('click', () => {
        const computed = getVisibleCctvTiles();
        const total = computed.totalPages || 1;
        if (total > 1) {
          cctvChannelPage = (cctvChannelPage + 1) % total;
          renderCctvWall();
        }
      });
    }
    if ($('cctvQuickSearchInput')) {
      let searchDebounce = null;
      $('cctvQuickSearchInput').addEventListener('input', (e) => {
        cctvQuickSearchQuery = String(e.target.value || '');
        if ($('cctvQuickSearchClearBtn')) {
          $('cctvQuickSearchClearBtn').style.display = cctvQuickSearchQuery.trim() ? 'block' : 'none';
        }
        if (searchDebounce) clearTimeout(searchDebounce);
        searchDebounce = setTimeout(() => {
          cctvChannelPage = 0;
          renderCctvWall();
        }, 220);
      });
    }
    if ($('cctvQuickSearchClearBtn')) {
      $('cctvQuickSearchClearBtn').addEventListener('click', () => {
        cctvQuickSearchQuery = '';
        if ($('cctvQuickSearchInput')) $('cctvQuickSearchInput').value = '';
        $('cctvQuickSearchClearBtn').style.display = 'none';
        cctvChannelPage = 0;
        renderCctvWall();
      });
    }
    if ($('cctvMatrixToggleBtn')) {
      $('cctvMatrixToggleBtn').addEventListener('click', () => {
        const pnl = $('cctvFleetMatrixPanel');
        if (!pnl) return;
        const showing = pnl.style.display !== 'none';
        pnl.style.display = showing ? 'none' : 'block';
        if (!showing) renderCctvFleetMatrixPanel();
      });
    }
    if ($('cctvMatrixCloseBtn')) {
      $('cctvMatrixCloseBtn').addEventListener('click', () => {
        if ($('cctvFleetMatrixPanel')) $('cctvFleetMatrixPanel').style.display = 'none';
      });
    }
    if ($('cctvMatrixCheckAllHddBtn')) {
      $('cctvMatrixCheckAllHddBtn').addEventListener('click', () => {
        if ($('cctvCheckHealthBtn')) $('cctvCheckHealthBtn').click();
      });
    }

    if ($('cctvAutoTourBtn')) {
      $('cctvAutoTourBtn').addEventListener('click', toggleCctvAutoTour);
    }

    if ($('cctvOpenPlaybackBtn')) {
      $('cctvOpenPlaybackBtn').addEventListener('click', () => {
        const prefId = (cctvSelectedBranch !== 'all' && cctvSelectedBranch !== 'vip') ? cctvSelectedBranch : '';
        openCctvPlaybackModal(prefId, 1);
      });
    }

    const syncFilterStripCollapsedUi = () => {
      const topCard = $('cctvTopControlCard');
      const cBtn = $('cctvCollapseBarsBtn');
      if (topCard && !isCctvAnyFullscreen()) {
        topCard.style.display = cctvFilterStripCollapsed ? 'none' : '';
      }
      if (cBtn) {
        cBtn.textContent = cctvFilterStripCollapsed ? '🔽 إظهار الفلاتر' : '🔼 طي الفلاتر';
        cBtn.style.background = cctvFilterStripCollapsed ? 'rgba(245,158,11,0.22)' : '';
      }
    };
    syncFilterStripCollapsedUi();
    if ($('cctvCollapseBarsBtn')) {
      $('cctvCollapseBarsBtn').addEventListener('click', () => {
        cctvFilterStripCollapsed = !cctvFilterStripCollapsed;
        try { localStorage.setItem('ibp_cctv_filters_collapsed', cctvFilterStripCollapsed ? '1' : '0'); } catch (_) {}
        syncFilterStripCollapsedUi();
        if (cctvRenderedPageTiles.length > 0) {
          applyCctvWallGeometry($('cctvWallGrid'));
        }
      });
    }

    let cctvResizeDebounceTimer = null;
    window.addEventListener('resize', () => {
      if (cctvResizeDebounceTimer) clearTimeout(cctvResizeDebounceTimer);
      cctvResizeDebounceTimer = setTimeout(() => {
        if (cctvRenderedPageTiles.length > 0) {
          applyCctvWallGeometry($('cctvWallGrid'));
        }
      }, 150);
    });

    if ($('cctvCheckHealthBtn')) {
      $('cctvCheckHealthBtn').addEventListener('click', async () => {
        const bar = $('cctvHealthSummaryBar');
        // If already checked and currently expanded, clicking again collapses the HDD strip cleanly!
        const allChecked = cctvDvrs.length > 0 && cctvDvrs.every((d) => d.health && d.health.checked_at);
        if (allChecked && cctvHealthBarExpanded && bar && bar.style.display !== 'none') {
          cctvHealthBarExpanded = false;
          renderCctvHealthBar();
          return;
        }
        cctvHealthBarExpanded = true;
        if (cctvFilterStripCollapsed) {
          cctvFilterStripCollapsed = false;
          syncFilterStripCollapsedUi();
        }
        const btn = $('cctvCheckHealthBtn');
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري الفحص...';
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', { action: 'check_all_health', payload: {} });
          if (res && res.ok) {
            if (Array.isArray(res.dvrs)) cctvDvrs = res.dvrs;
            toast('🛡️ اكتمل فحص صحة هاردات التسجيل — اضغط الزر مرة أخرى لإخفاء الشريط');
          } else {
            toast((res && res.error) || 'تعذر الفحص', 'error');
          }
        } catch (e) {
          toast('خطأ: ' + (e.message || e), 'error');
        } finally {
          btn.disabled = false;
          renderCctvHealthBar();
        }
      });
    }

    if ($('cctvPlayPauseBtn')) {
      $('cctvPlayPauseBtn').addEventListener('click', () => {
        cctvLivePlaying = !cctvLivePlaying;
        if (!cctvLivePlaying) stopCctvAudio(true);
        const btn = $('cctvPlayPauseBtn');
        btn.textContent = cctvLivePlaying ? '⏸ إيقاف' : '▶ تشغيل';
        btn.className = 'btn btn-sm ' + (cctvLivePlaying ? 'btn-success' : 'btn-primary');
        renderCctvWall();
      });
    }

    if ($('cctvMuteTopBtn')) {
      $('cctvMuteTopBtn').addEventListener('click', () => {
        if (cctvTalkTarget) {
          stopCctvTalk(true);
          toast('🔇 تم إيقاف التحدث المباشر');
          return;
        }
        stopCctvAudio(true);
        toast('🔇 تم كتم الصوت المباشر');
      });
    }
    if ($('cctvWallVolumeSlider')) {
      $('cctvWallVolumeSlider').addEventListener('input', (e) => setCctvAudioVolumePercent(e.target.value));
    }
    if ($('cctvHdVolumeSlider')) {
      $('cctvHdVolumeSlider').addEventListener('input', (e) => setCctvAudioVolumePercent(e.target.value));
    }
    if ($('cctvHdAudioBtn')) {
      $('cctvHdAudioBtn').addEventListener('click', () => {
        if (!cctvHdTarget || !cctvHdTarget.item) return;
        if (cctvTalkTarget) stopCctvTalk(true);
        const it = cctvHdTarget.item;
        toggleCctvAudio(it.dvr, it.channel, it.branchName + ' · ' + it.camLabel);
      });
    }
    if ($('cctvHdTalkBtn')) {
      $('cctvHdTalkBtn').addEventListener('click', () => {
        if (!cctvHdTarget || !cctvHdTarget.item) return;
        const it = cctvHdTarget.item;
        toggleCctvTalk(it.dvr, it.channel, it.branchName + ' · ' + it.camLabel);
      });
    }

    if ($('cctvOpenLogsBtn')) {
      $('cctvOpenLogsBtn').addEventListener('click', async () => {
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'get_cctv_logs',
            payload: { limit: 200 },
          });
          const modal = $('kpiModal');
          const title = $('kpiModalTitle');
          const body = $('kpiModalBody');
          if (!modal || !title || !body) return;
          title.textContent = '📋 سجل تشخيص الكاميرات (cctv-cameras.log)';
          const lines = (res && Array.isArray(res.lines)) ? res.lines : [];
          const logPath = (res && res.log_path) || 'C:\\Users\\IT APP\\Desktop\\blockwebsite\\cctv-cameras.log';
          body.innerHTML =
            '<div style="margin-bottom:8px;font-size:12px;color:var(--muted);">مسار ملف اللوج والنسخة الاحتياطية على السيرفر: <code class="mono" dir="ltr">' + esc(logPath) + '</code></div>' +
            '<pre class="mono" dir="ltr" style="background:#090d16;color:#e2e8f0;padding:12px;border-radius:10px;border:1px solid var(--border);font-size:11.5px;max-height:46vh;overflow:auto;white-space:pre-wrap;line-height:1.55;">' +
            (lines.length ? esc(lines.slice().reverse().join('\n')) : 'لا توجد أحداث مسجلة بعد.') +
            '</pre>';
          modal.classList.add('show');
        } catch (err) {
          toast('تعذر قراءة سجل الكاميرات: ' + (err.message || err), 'error');
        }
      });
    }

    if ($('cctvRefreshNowBtn')) {
      $('cctvRefreshNowBtn').addEventListener('click', () => {
        cctvLivePlaying = true;
        if ($('cctvPlayPauseBtn')) {
          $('cctvPlayPauseBtn').textContent = '⏸ إيقاف';
          $('cctvPlayPauseBtn').className = 'btn btn-success btn-sm';
        }
        loadCctvDvrs(true);
      });
    }

    if ($('cctvSuperOnlySwitch')) {
      $('cctvSuperOnlySwitch').addEventListener('change', async (e) => {
        const val = Boolean(e.target.checked);
        const res = await callCctvApi('cctvSetSettings', 'cctv_set_settings', { superOnly: val });
        if (res && res.ok) {
          cctvSettings = res.settings || { ...cctvSettings, super_only: val };
          toast(val ? '🔒 تم حصر الكاميرات بحساب السوبر أدمن فقط' : '🔓 تم السماح للمديرين بمشاهدة الكاميرات');
        } else {
          e.target.checked = !val;
          toast((res && res.error) || 'تعذر تحديث الإعداد', 'error');
        }
      });
    }

    if ($('cctvManageToggleBtn')) {
      $('cctvManageToggleBtn').addEventListener('click', () => {
        const pnl = $('cctvManagePanel');
        if (!pnl) return;
        const show = pnl.style.display === 'none';
        pnl.style.display = show ? 'block' : 'none';
        if (show) refreshCctvBridgeDevicesDropdown();
      });
    }
    if ($('cctvCloseManageBtn')) {
      $('cctvCloseManageBtn').addEventListener('click', () => {
        if ($('cctvManagePanel')) $('cctvManagePanel').style.display = 'none';
      });
    }
    if ($('cctvModeSelect')) {
      $('cctvModeSelect').addEventListener('change', (e) => {
        const val = e.target.value;
        syncCctvModeRowsUi(val);
        if (val === 'bridge' || val === 'router') refreshCctvBridgeDevicesDropdown();
      });
    }
    if ($('cctvReloadDevicesBtn')) {
      $('cctvReloadDevicesBtn').addEventListener('click', () => refreshCctvBridgeDevicesDropdown());
    }
    if ($('cctvBridgeDeviceSelect')) {
      $('cctvBridgeDeviceSelect').addEventListener('change', () => {
        checkSelectedBridgeDeviceVersion();
        const selId = ($('cctvBridgeDeviceSelect') && $('cctvBridgeDeviceSelect').value) || '';
        const mode = ($('cctvModeSelect') && $('cctvModeSelect').value) || 'router';
        if (selId && mode === 'router') {
          const dev = cctvBridgeDevicesCache.find((d) => d.device_id === selId);
          if (dev && dev.ip && !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.)/.test(String(dev.ip))) {
            if ($('cctvRouterHostInput')) $('cctvRouterHostInput').value = String(dev.ip).trim();
            toast('⚡ تم سحب الـ Public IP لراوتر الفرع تلقائياً (' + dev.ip + ') وتفعيله كمزامن DDNS');
          }
        }
      });
    }
    if ($('cctvAutoDetectRouterIpBtn')) {
      $('cctvAutoDetectRouterIpBtn').addEventListener('click', async () => {
        const btn = $('cctvAutoDetectRouterIpBtn');
        const banner = $('cctvTestResultBanner');
        const payload = collectCctvFormPayload();
        if (!payload.bridge_device_id && !payload.router_host) {
          toast('اختر أي كمبيوتر متصل في الفرع أولاً أو اكتب الـ Public IP للراوتر', 'error');
          return;
        }
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري سحب الـ IP وفحص الراوتر...';
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'detect_router_ip',
            payload: {
              dvr_id: payload.id || '',
              bridge_device_id: payload.bridge_device_id,
              router_host: payload.router_host,
              router_http_port: payload.router_http_port,
              host: payload.host,
              http_port: payload.http_port,
              username: payload.username,
              password: payload.password,
            },
          });
          if (res && res.router_host && $('cctvRouterHostInput')) {
            $('cctvRouterHostInput').value = res.router_host;
          }
          if (res && res.detected_channels && $('cctvChannelsInput')) {
            const std = [4, 8, 16, 24, 32, 64].find((n) => n >= res.detected_channels) || 16;
            $('cctvChannelsInput').value = String(std);
          }
          if (res && res.channel_names) {
            cctvDetectedChannelNames = res.channel_names;
          }
          if (banner) {
            banner.style.display = 'block';
            const isOk = Boolean(res && res.ok && res.port_open);
            banner.style.background = isOk ? 'rgba(16,185,129,0.12)' : 'rgba(245,158,11,0.14)';
            banner.style.color = isOk ? '#10b981' : '#f59e0b';
            banner.style.border = isOk ? '1px solid rgba(16,185,129,0.3)' : '1px solid rgba(245,158,11,0.35)';
            banner.textContent = (res && (res.message || res.error)) || 'تم فحص راوتر الفرع';
          }
          if (res && res.router_host) {
            toast('🌍 تم سحب الـ Public IP للراوتر: ' + res.router_host);
          } else {
            toast((res && res.error) || 'تعذر سحب الـ IP', 'error');
          }
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }
    if ($('cctvUpgradeBridgeBtn')) {
      $('cctvUpgradeBridgeBtn').addEventListener('click', async () => {
        const sel = $('cctvBridgeDeviceSelect');
        const devId = sel && sel.value;
        if (!devId) return;
        const btn = $('cctvUpgradeBridgeBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري الترقية الصامتة بالخلفية...';
        try {
          const r = await api.sendRelayCommand(devId, 'update_client', currentAdminUser, currentAdminRole);
          if (r && (r.success || r.ok)) {
            toast('⬆️ تم إرسال الترقية الصامتة لجهاز الفرع — جاري الانتظار حتى يتصل بـ v1.1.0...');
            const started = Date.now();
            while (Date.now() - started < 55000) {
              await new Promise((res) => setTimeout(res, 3500));
              await refreshCctvBridgeDevicesDropdown(devId);
              const updated = cctvBridgeDevicesCache.find((d) => d.device_id === devId);
              if (updated && isClientVerReadyForCctv(updated.app_version)) {
                toast('✅ اكتملت ترقية جهاز الفرع إلى v' + updated.app_version + ' بنجاح!');
                break;
              }
            }
          } else {
            toast((r && r.error) || 'تعذر إرسال أمر الترقية', 'error');
          }
        } catch (e) {
          toast('خطأ: ' + (e.message || e), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
          checkSelectedBridgeDeviceVersion();
        }
      });
    }
    if ($('cctvResetFormBtn')) {
      $('cctvResetFormBtn').addEventListener('click', resetCctvForm);
    }

    if ($('cctvAutoScanBtn')) {
      $('cctvAutoScanBtn').addEventListener('click', async () => {
        const btn = $('cctvAutoScanBtn');
        const box = $('cctvScanResultsBox');
        const mode = ($('cctvModeSelect') && $('cctvModeSelect').value) === 'direct' ? 'direct' : 'bridge';
        const bridgeId = mode === 'bridge' ? (($('cctvBridgeDeviceSelect') && $('cctvBridgeDeviceSelect').value) || '').trim() : '';
        if (mode === 'bridge' && !bridgeId) {
          toast('اختر كمبيوتر الفرع أولاً ليقوم بفحص شبكته الداخلية عن أجهزة Dahua', 'error');
          return;
        }
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري الفحص...';
        if (box) {
          box.style.display = 'block';
          box.innerHTML = '⏳ جاري مسح الشبكة المحلية بحثاً عن أجهزة Dahua DVR (منفذ 37777)... قد يستغرق 5–10 ثوانٍ.';
        }
        try {
          const res = await callCctvApi('cctvScanLan', 'cctv_scan_lan', { bridgeDeviceId: bridgeId || null });
          if (res && res.ok && Array.isArray(res.found)) {
            if (!res.found.length) {
              box.innerHTML = '⚠ لم يتم العثور تلقائياً على منفذ Dahua 37777 على نفس الشبكة — يمكنك كتابة الـ IP يدوياً.';
            } else {
              box.innerHTML =
                '<div style="font-weight:700;margin-bottom:5px;color:#10b981;">✓ تم اكتشاف ' + res.found.length + ' جهاز Dahua (اضغط للاختيار):</div>' +
                '<div style="display:flex;gap:6px;flex-wrap:wrap;">' +
                res.found.map((f) =>
                  '<button type="button" class="btn btn-ghost btn-sm" data-pick-dvr-ip="' + esc(f.host) + '" data-pick-dvr-port="' + (f.http_port || 80) + '">' +
                  '📹 <span class="mono" dir="ltr">' + esc(f.host) + ':' + (f.http_port || 80) + '</span>' +
                  '</button>'
                ).join('') +
                '</div>';
            }
          } else {
            box.innerHTML = '<span style="color:var(--danger);">⚠ ' + esc((res && res.error) || 'تعذر الفحص') + '</span>';
          }
        } catch (e) {
          if (box) box.innerHTML = '<span style="color:var(--danger);">⚠ ' + esc(e.message || e) + '</span>';
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    if ($('cctvTestBtn')) {
      $('cctvTestBtn').addEventListener('click', async () => {
        const btn = $('cctvTestBtn');
        const banner = $('cctvTestResultBanner');
        const payload = collectCctvFormPayload();
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري الفحص...';
        try {
          const res = await callCctvApi('cctvTestDvr', 'cctv_test_dvr', { dvr: payload });
          if (res && res.ok) {
            if (res.detected_channels && $('cctvChannelsInput')) {
              const std = [4, 8, 16, 24, 32, 64].find((n) => n >= res.detected_channels) || 16;
              $('cctvChannelsInput').value = String(std);
            }
            if (res.channel_names) {
              cctvDetectedChannelNames = res.channel_names;
            }
            if (banner) {
              banner.style.display = 'block';
              banner.style.background = 'rgba(16,185,129,0.12)';
              banner.style.color = '#10b981';
              banner.style.border = '1px solid rgba(16,185,129,0.3)';
              banner.textContent = res.message || '✓ نجح الاتصال بجهاز الـ DVR';
            }
            toast('✓ نجح فحص الاتصال بجهاز الـ DVR');
          } else {
            if (banner) {
              banner.style.display = 'block';
              banner.style.background = 'rgba(239,68,68,0.12)';
              banner.style.color = '#ef4444';
              banner.style.border = '1px solid rgba(239,68,68,0.3)';
              banner.textContent = '⚠ ' + ((res && res.error) || 'فشل الاتصال بجهاز الـ DVR');
            }
          }
        } catch (e) {
          if (banner) {
            banner.style.display = 'block';
            banner.style.background = 'rgba(239,68,68,0.12)';
            banner.style.color = '#ef4444';
            banner.textContent = '⚠ ' + (e.message || e);
          }
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    if ($('cctvSaveBtn')) {
      $('cctvSaveBtn').addEventListener('click', async () => {
        const btn = $('cctvSaveBtn');
        const payload = collectCctvFormPayload();
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري الحفظ...';
        try {
          const res = await callCctvApi('cctvSaveDvr', 'cctv_save_dvr', { dvr: payload });
          if (res && res.ok) {
            cctvDvrs = res.dvrs || [];
            if (res.settings) cctvSettings = res.settings;
            syncCctvBranchAndPageSelectors();
            renderCctvSavedList();
            resetCctvForm();
            renderCctvWall();
            toast('✓ تم حفظ جهاز الـ DVR وتشغيل البث المباشر');
          } else {
            toast((res && res.error) || 'تعذر حفظ بيانات الـ DVR', 'error');
          }
        } catch (e) {
          toast('خطأ: ' + (e.message || e), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    document.addEventListener('click', async (e) => {
      const pickBtn = e.target.closest('[data-pick-dvr-ip]');
      if (pickBtn) {
        if ($('cctvHostInput')) $('cctvHostInput').value = pickBtn.getAttribute('data-pick-dvr-ip') || '';
        if ($('cctvHttpPortInput')) $('cctvHttpPortInput').value = pickBtn.getAttribute('data-pick-dvr-port') || '80';
        toast('✓ تم تعبئة عنوان IP والمنفذ تلقائياً');
        return;
      }

      const hideHbarBtn = e.target.closest('[data-cctv-hide-hbar]');
      if (hideHbarBtn) {
        cctvHealthBarExpanded = false;
        renderCctvHealthBar();
        return;
      }

      const subTabBtn = e.target.closest('[data-cctv-subtab]');
      if (subTabBtn) {
        const t = subTabBtn.getAttribute('data-cctv-subtab') || 'live';
        switchCctvMainSubTab(t);
        return;
      }

      const qModeBtn = e.target.closest('[data-cctv-qmode]');
      if (qModeBtn) {
        const nextQ = qModeBtn.getAttribute('data-cctv-qmode') === 'main' ? 'main' : 'sub';
        cctvStreamQualityMode = nextQ;
        cctvTileStreamOverride.clear();
        localStorage.setItem('ibp_cctv_quality_mode', cctvStreamQualityMode);
        if ($('cctvStreamQualitySelect')) $('cctvStreamQualitySelect').value = cctvStreamQualityMode;
        renderCctvWall();
        toast(nextQ === 'main'
          ? '✨ تم تحويل عرض الشبكة إلى الجودة العالية (Main Stream HD) لجميع الكاميرات'
          : '⚡ تم تفعيل العرض السريع السلس (Sub Stream SD) للشبكة — وعند تكبير أي كاميرا تتحول تلقائياً إلى HD 1080p');
        return;
      }

      const hdStripBtn = e.target.closest('[data-hd-strip-idx]');
      if (hdStripBtn && cctvHdTarget && Array.isArray(cctvHdTarget.tilesList)) {
        const jumpIdx = Number(hdStripBtn.getAttribute('data-hd-strip-idx') || 0);
        openCctvHdModal(cctvHdTarget.tilesList, jumpIdx, cctvHdTarget.hd);
        return;
      }

      if (cctvTreeSidebarOpen && !e.target.closest('#cctvVmsTreeSidebar') && !e.target.closest('#cctvTreeToggleBtn')) {
        cctvTreeSidebarOpen = false;
        renderCctvVmsTreeSidebar();
      }

      const branchPillBtn = e.target.closest('[data-cctv-branch-pill]');
      if (branchPillBtn) {
        const bId = branchPillBtn.getAttribute('data-cctv-branch-pill') || 'all';
        cctvSelectedBranch = bId;
        cctvTreeSidebarOpen = false;
        localStorage.setItem('ibp_cctv_selected_branch', cctvSelectedBranch);
        cctvChannelPage = 0;
        if ($('cctvBranchSelect')) $('cctvBranchSelect').value = cctvSelectedBranch;
        renderCctvWall();
        return;
      }

      const pbPresetBtn = e.target.closest('[data-pb-preset]');
      if (pbPresetBtn) {
        applySmartPbPreset(pbPresetBtn.getAttribute('data-pb-preset') || '1h');
        return;
      }

      const pbPlayBtn = e.target.closest('[data-smart-pb-play]');
      if (pbPlayBtn) {
        const idx = Number(pbPlayBtn.getAttribute('data-smart-pb-play') || 0);
        const seg = cctvSmartPbFoundItems[idx];
        const dvrId = ($('cctvSmartPbBranch') && $('cctvSmartPbBranch').value) || '';
        const ch = Number(($('cctvSmartPbChannel') && $('cctvSmartPbChannel').value) || 1);
        if (seg && dvrId) {
          playSmartTimelineClip(dvrId, ch, seg.start_time, seg.end_time, idx);
        }
        return;
      }

      const pbSpeedBtn = e.target.closest('[data-pb-speed]');
      if (pbSpeedBtn) {
        const spd = Number(pbSpeedBtn.getAttribute('data-pb-speed') || 1) || 1;
        const pbVid = $('cctvSmartPbVideo');
        if (pbVid) {
          try { pbVid.playbackRate = spd; } catch (_) { }
        }
        document.querySelectorAll('[data-pb-speed]').forEach((b) => {
          b.className = 'btn btn-sm ' + (b === pbSpeedBtn ? 'btn-primary' : 'btn-ghost');
        });
        toast('⏩ سرعة تشغيل التسجيل: ' + spd + 'x');
        return;
      }

      const bulkTagBtn = e.target.closest('[data-bulk-tag-ch]');
      if (bulkTagBtn) {
        const ch = bulkTagBtn.getAttribute('data-bulk-tag-ch');
        const val = bulkTagBtn.getAttribute('data-bulk-tag-val') || '';
        const inp = document.querySelector('[data-bulk-cam-name="' + ch + '"]');
        if (inp) {
          const cur = String(inp.value || '').trim();
          if (!cur) inp.value = val;
          else if (!cur.includes(val)) inp.value = cur + ' · ' + val;
          inp.focus();
        }
        return;
      }

      const watchBtn = e.target.closest('[data-cctv-watch]');
      if (watchBtn) {
        cctvSelectedBranch = watchBtn.getAttribute('data-cctv-watch') || 'all';
        cctvChannelPage = 0;
        if ($('cctvBranchSelect')) $('cctvBranchSelect').value = cctvSelectedBranch;
        switchCctvMainSubTab('live');
        renderCctvWall();
        return;
      }

      const zoneBtn = e.target.closest('[data-cctv-zone]');
      if (zoneBtn) {
        const z = zoneBtn.getAttribute('data-cctv-zone') || 'all';
        cctvActiveZone = z;
        cctvChannelPage = 0;
        if (z === 'vip') {
          const favs = Array.isArray(cctvSettings.favorites) ? cctvSettings.favorites : [];
          if (!favs.length) {
            toast('اضغط على علامة النجمة ☆ فوق أي كاميرا لإضافتها إلى شاشة المفضلة VIP');
          }
        }
        renderCctvWall();
        return;
      }

      const treeBranchEl = e.target.closest('[data-tree-branch]');
      if (treeBranchEl) {
        const bId = treeBranchEl.getAttribute('data-tree-branch');
        if (bId) {
          if (cctvTreeExpandedBranches.has(bId)) cctvTreeExpandedBranches.delete(bId);
          else cctvTreeExpandedBranches.add(bId);
          renderCctvVmsTreeSidebar();
        }
        return;
      }

      const treeWatchBtn = e.target.closest('[data-tree-watch]');
      if (treeWatchBtn) {
        const bId = treeWatchBtn.getAttribute('data-tree-watch') || 'all';
        cctvSelectedBranch = bId;
        cctvTreeSidebarOpen = false;
        localStorage.setItem('ibp_cctv_selected_branch', cctvSelectedBranch);
        cctvChannelPage = 0;
        if ($('cctvBranchSelect')) $('cctvBranchSelect').value = cctvSelectedBranch;
        if (cctvActiveSubTab !== 'live') switchCctvMainSubTab('live');
        else renderCctvWall();
        return;
      }

      const treeCamFav = e.target.closest('[data-tree-cam-fav]');
      if (treeCamFav) {
        e.stopPropagation();
        const raw = treeCamFav.getAttribute('data-tree-cam-fav') || '';
        const sep = raw.lastIndexOf(':');
        if (sep > 0) {
          await toggleChannelFav(raw.slice(0, sep), Number(raw.slice(sep + 1) || 1));
        }
        return;
      }

      const treeCamOpen = e.target.closest('[data-tree-cam-open]');
      if (treeCamOpen) {
        const raw = treeCamOpen.getAttribute('data-tree-cam-open') || '';
        const sep = raw.lastIndexOf(':');
        if (sep > 0) {
          const dvrId = raw.slice(0, sep);
          const ch = Number(raw.slice(sep + 1) || 1);
          const dvr = cctvDvrs.find((x) => x.id === dvrId);
          if (dvr) {
            cctvTreeSidebarOpen = false;
            renderCctvVmsTreeSidebar();
            const totalCh = Math.max(1, Number(dvr.channels_count || 8));
            const branchTiles = [];
            for (let c = 1; c <= totalCh; c++) {
              if (c !== ch && isChannelSkipped(dvr, c)) continue;
              const cTitle = (dvr.channel_names && dvr.channel_names[String(c)]) || '';
              branchTiles.push({
                dvr,
                dvrId: dvr.id,
                channel: c,
                branchName: dvr.name,
                camLabel: cTitle ? ('كاميرا ' + c + ' · ' + cTitle) : ('كاميرا ' + c),
              });
            }
            const idx = branchTiles.findIndex((x) => Number(x.channel) === ch);
            openCctvHdModal(branchTiles, idx !== -1 ? idx : 0);
          }
        }
        return;
      }

      const treeCamTag = e.target.closest('[data-tree-cam-tag]');
      if (treeCamTag) {
        e.stopPropagation();
        const raw = treeCamTag.getAttribute('data-tree-cam-tag') || '';
        openQuickZoneClassifier(raw);
        return;
      }

      const tileTagBtn = e.target.closest('[data-cctv-tag-tile]');
      if (tileTagBtn) {
        e.stopPropagation();
        const raw = tileTagBtn.getAttribute('data-cctv-tag-tile') || '';
        openQuickZoneClassifier(raw);
        return;
      }

      const pullBtn = e.target.closest('[data-cctv-pullnames]');
      if (pullBtn) {
        const id = pullBtn.getAttribute('data-cctv-pullnames');
        const orig = pullBtn.innerHTML;
        pullBtn.disabled = true;
        pullBtn.innerHTML = '⏳...';
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', { action: 'pull_names', payload: { dvr_id: id } });
          if (res && res.ok) {
            if (Array.isArray(res.dvrs)) cctvDvrs = res.dvrs;
            renderCctvSavedList();
            renderCctvWall();
            toast(res.message || '✓ تم سحب أسماء الكاميرات');
          } else {
            toast((res && res.error) || 'تعذر سحب الأسماء', 'error');
          }
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          pullBtn.disabled = false;
          pullBtn.innerHTML = orig;
        }
        return;
      }

      const unhideBtn = e.target.closest('[data-cctv-unhideall]');
      if (unhideBtn) {
        const id = unhideBtn.getAttribute('data-cctv-unhideall');
        const dvr = cctvDvrs.find((x) => x.id === id);
        if (!dvr) return;
        const res = await callCctvApi('cctvSaveDvr', 'cctv_save_dvr', {
          dvr: { ...dvr, hidden_channels: [] },
        });
        if (res && res.ok) {
          cctvDvrs = res.dvrs || [];
          renderCctvSavedList();
          renderCctvWall();
          toast('✓ تمت استعادة إظهار جميع القنوات المخفية');
        }
        return;
      }

      const editBtn = e.target.closest('[data-cctv-edit]');
      if (editBtn) {
        const id = editBtn.getAttribute('data-cctv-edit');
        const dvr = cctvDvrs.find((x) => x.id === id);
        if (!dvr) return;
        switchCctvMainSubTab('manage');
        if ($('cctvManagePanel')) {
          $('cctvManagePanel').style.display = 'block';
          try { $('cctvManagePanel').scrollIntoView({ behavior: 'smooth', block: 'start' }); } catch (_) { }
        }
        await refreshCctvBridgeDevicesDropdown(dvr.bridge_device_id || '');
        if ($('cctvEditIdInput')) $('cctvEditIdInput').value = dvr.id;
        if ($('cctvFormTitle')) $('cctvFormTitle').textContent = '✏ تعديل بيانات جهاز DVR: ' + dvr.name;
        if ($('cctvNameInput')) $('cctvNameInput').value = dvr.name || '';
        const modeVal = dvr.connection_mode || 'router';
        if ($('cctvModeSelect')) $('cctvModeSelect').value = modeVal;
        syncCctvModeRowsUi(modeVal);
        if ($('cctvRouterHostInput')) $('cctvRouterHostInput').value = dvr.router_host || '';
        if ($('cctvRouterHttpPortInput')) $('cctvRouterHttpPortInput').value = String(dvr.router_http_port || 8085);
        if ($('cctvRouterRtspPortInput')) $('cctvRouterRtspPortInput').value = String(dvr.router_rtsp_port || 554);
        if ($('cctvBridgeDeviceSelect')) $('cctvBridgeDeviceSelect').value = dvr.bridge_device_id || '';
        if ($('cctvHostInput')) $('cctvHostInput').value = dvr.host || '';
        if ($('cctvHttpPortInput')) $('cctvHttpPortInput').value = String(dvr.http_port || 80);
        if ($('cctvChannelsInput')) $('cctvChannelsInput').value = String(dvr.channels_count || 8);
        if ($('cctvUserInput')) $('cctvUserInput').value = dvr.username || 'admin';
        if ($('cctvAllowedAdminsInput')) $('cctvAllowedAdminsInput').value = dvr.allowed_admins || '';
        if ($('cctvPassInput')) {
          $('cctvPassInput').value = '';
          $('cctvPassInput').placeholder = dvr.has_password ? 'محفوظة مسبقاً (اتركها فارغة لعدم التغيير)' : 'أدخل كلمة مرور الـ DVR';
        }
        cctvDetectedChannelNames = dvr.channel_names || null;
        checkSelectedBridgeDeviceVersion();
        return;
      }

      const delBtn = e.target.closest('[data-cctv-del]');
      if (delBtn) {
        const id = delBtn.getAttribute('data-cctv-del');
        const dvr = cctvDvrs.find((x) => x.id === id);
        if (!dvr) return;
        if (!window.confirm('هل تريد حذف جهاز الـ DVR الخاص بـ «' + dvr.name + '»؟')) return;
        const res = await callCctvApi('cctvDeleteDvr', 'cctv_delete_dvr', { id });
        if (res && res.ok) {
          cctvDvrs = res.dvrs || [];
          syncCctvBranchAndPageSelectors();
          renderCctvSavedList();
          renderCctvWall();
          toast('تم حذف جهاز الـ DVR');
        }
        return;
      }

      const toggleQBtn = e.target.closest('[data-cctv-toggle-q]');
      if (toggleQBtn) {
        e.stopPropagation();
        const tileIdx = Number(toggleQBtn.getAttribute('data-cctv-toggle-q') || 0);
        const computed = getVisibleCctvTiles();
        const tile = (computed.pageTiles || [])[tileIdx];
        if (tile) {
          const tk = tile.dvrId + ':' + tile.channel;
          const curTxt = toggleQBtn.textContent || '';
          const nextMode = curTxt.includes('HD') ? 'sd' : 'hd';
          cctvTileStreamOverride.set(tk, nextMode);
          toast(nextMode === 'hd'
            ? ('✨ تم تحويل «' + tile.branchName + ' · ' + tile.camLabel + '» إلى البث الرئيسي عالي الدقة Main Stream HD')
            : ('⚡ تم تحويل «' + tile.branchName + ' · ' + tile.camLabel + '» إلى البث الفرعي السريع Sub Stream SD'));
          renderCctvWall();
        }
        return;
      }

      const recBtn = e.target.closest('[data-cctv-rec]');
      if (recBtn) {
        e.stopPropagation();
        const tileIdx = Number(recBtn.getAttribute('data-cctv-rec') || 0);
        const computed = getVisibleCctvTiles();
        const tile = cctvRenderedPageTiles[tileIdx] || (computed.pageTiles || [])[tileIdx];
        if (!tile) return;
        const tDomId = buildCctvTileDomId(tile.dvrId, tile.channel);
        const vidEl = $(tDomId + '_vid');
        const imgEl = $(tDomId + '_img');
        const tileEl = $(tDomId);
        const tk = tile.dvrId + ':' + tile.channel;
        if (cctvActiveRecorders.has(tk)) {
          const recState = cctvActiveRecorders.get(tk);
          cctvActiveRecorders.delete(tk);
          try { if (recState.timer) clearInterval(recState.timer); } catch (_) { }
          try { if (recState.recorder && recState.recorder.state !== 'inactive') recState.recorder.stop(); } catch (_) { }
          recBtn.textContent = '🔴';
          recBtn.style.background = 'rgba(15,23,42,0.82)';
          recBtn.style.color = '#fca5a5';
          if (tileEl && !isAudioPlayingFor(tile.dvrId, tile.channel)) {
            tileEl.classList.remove('cctv-tile-media-active');
          }
          return;
        }
        const hasVid = Boolean(vidEl && vidEl.style.display !== 'none' && vidEl.readyState >= 2 && vidEl.videoWidth > 0);
        const hasImg = Boolean(imgEl && imgEl.dataset.lastSrc);
        if (!hasVid && !hasImg) {
          toast('انتظر ظهور البث المباشر للكاميرا أولاً ثم اضغط تسجيل', 'error');
          return;
        }
        try {
          const canvas = document.createElement('canvas');
          canvas.width = 1280;
          canvas.height = 720;
          const ctx = canvas.getContext('2d');
          if (hasVid) ctx.drawImage(vidEl, 0, 0, canvas.width, canvas.height);
          else if (imgEl) ctx.drawImage(imgEl, 0, 0, canvas.width, canvas.height);
          const stream = typeof canvas.captureStream === 'function'
            ? canvas.captureStream(15)
            : (typeof canvas.webkitCaptureStream === 'function' ? canvas.webkitCaptureStream(15) : null);
          if (!stream || typeof MediaRecorder === 'undefined') {
            toast('متصفحك الحالي لا يدعم تسجيل الفيديو المباشر', 'error');
            return;
          }
          const recCandidates = [
            'video/mp4;codecs=avc1',
            'video/mp4',
            'video/webm;codecs=vp9',
            'video/webm;codecs=vp8',
            'video/webm',
          ];
          const mimeType = recCandidates.find((m) => {
            try { return MediaRecorder.isTypeSupported(m); } catch (_) { return false; }
          }) || '';
          const recOpts = mimeType ? { mimeType, videoBitsPerSecond: 2500000 } : { videoBitsPerSecond: 2500000 };
          const recorder = new MediaRecorder(stream, recOpts);
          const actualMime = recorder.mimeType || mimeType || 'video/mp4';
          const ext = actualMime.includes('mp4') ? '.mp4' : '.webm';
          const chunks = [];
          const fileName = 'Dahua_LiveRec_' + (tile.branchName || 'Branch') + '_CH' + tile.channel + '_' + Date.now() + ext;
          recorder.ondataavailable = (ev) => { if (ev.data && ev.data.size > 0) chunks.push(ev.data); };
          recorder.onstop = () => {
            if (!chunks.length) return;
            const blob = new Blob(chunks, { type: actualMime });
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = fileName;
            document.body.appendChild(a);
            a.click();
            setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
            toast('✅ تم حفظ وتنزيل التسجيل المباشر: ' + fileName);
          };
          const timer = setInterval(() => {
            try {
              if (vidEl && vidEl.style.display !== 'none' && vidEl.readyState >= 2) {
                ctx.drawImage(vidEl, 0, 0, canvas.width, canvas.height);
              } else if (imgEl && imgEl.complete && imgEl.naturalWidth > 0) {
                ctx.drawImage(imgEl, 0, 0, canvas.width, canvas.height);
              }
            } catch (_) { }
          }, 66);
          recorder.start(250);
          cctvActiveRecorders.set(tk, { canvas, ctx, recorder, chunks, timer, startedAt: Date.now(), fileName });
          recBtn.textContent = '⏹ حفظ';
          recBtn.style.background = 'rgba(239,68,68,0.92)';
          recBtn.style.color = '#ffffff';
          if (tileEl) tileEl.classList.add('cctv-tile-media-active');
          toast('🔴 بدأ تسجيل البث الحي للكاميرا — اضغط «⏹ حفظ» في أي وقت لتنزيل الفيديو');
        } catch (err) {
          toast('تعذر بدء تسجيل الفيديو: ' + (err.message || err), 'error');
        }
        return;
      }

      const pipBtn = e.target.closest('[data-cctv-pip]');
      if (pipBtn) {
        e.stopPropagation();
        const tileIdx = Number(pipBtn.getAttribute('data-cctv-pip') || 0);
        const computed = getVisibleCctvTiles();
        const tile = cctvRenderedPageTiles[tileIdx] || (computed.pageTiles || [])[tileIdx];
        const tDomId = tile ? buildCctvTileDomId(tile.dvrId, tile.channel) : ('cctvTile_' + tileIdx);
        const vidEl = $(tDomId + '_vid');
        if (!vidEl || vidEl.style.display === 'none' || vidEl.readyState < 2) {
          toast('انتظر اتصال البث المباشر للكاميرا لتفعيل نافذة PiP العائمة', 'error');
          return;
        }
        try {
          if (document.pictureInPictureElement === vidEl) {
            await document.exitPictureInPicture();
          } else if (typeof vidEl.requestPictureInPicture === 'function') {
            await vidEl.requestPictureInPicture();
            toast('⧉ تم فتح الكاميرا في نافذة عائمة (Picture-in-Picture)');
          } else if (typeof vidEl.webkitSupportsPresentationMode === 'function' && vidEl.webkitSupportsPresentationMode('picture-in-picture')) {
            vidEl.webkitSetPresentationMode(vidEl.webkitPresentationMode === 'picture-in-picture' ? 'inline' : 'picture-in-picture');
            toast('⧉ تم فتح الكاميرا في نافذة عائمة للآيباد (Picture-in-Picture)');
          }
        } catch (err) {
          toast('تعذر فتح نافذة PiP: ' + (err.message || err), 'error');
        }
        return;
      }

      const audBtn = e.target.closest('[data-cctv-audio]');
      if (audBtn) {
        e.stopPropagation();
        const tileIdx = Number(audBtn.getAttribute('data-cctv-audio') || 0);
        const computed = getVisibleCctvTiles();
        const tile = cctvRenderedPageTiles[tileIdx] || (computed.pageTiles || [])[tileIdx];
        if (tile) {
          if (cctvTalkTarget) stopCctvTalk(true);
          await toggleCctvAudio(tile.dvr, tile.channel, tile.branchName + ' · ' + tile.camLabel);
        }
        return;
      }

      const talkBtn = e.target.closest('[data-cctv-talk]');
      if (talkBtn) {
        e.stopPropagation();
        const tileIdx = Number(talkBtn.getAttribute('data-cctv-talk') || 0);
        const computed = getVisibleCctvTiles();
        const tile = cctvRenderedPageTiles[tileIdx] || (computed.pageTiles || [])[tileIdx];
        if (tile) {
          await toggleCctvTalk(tile.dvr, tile.channel, tile.branchName + ' · ' + tile.camLabel);
        }
        return;
      }

      const favBtn = e.target.closest('[data-cctv-fav]');
      if (favBtn) {
        e.stopPropagation();
        const tileIdx = Number(favBtn.getAttribute('data-cctv-fav') || 0);
        const computed = getVisibleCctvTiles();
        const tile = cctvRenderedPageTiles[tileIdx] || (computed.pageTiles || [])[tileIdx];
        if (tile) await toggleChannelFav(tile.dvrId, tile.channel);
        return;
      }

      const hdBtn = e.target.closest('[data-cctv-hd]');
      if (hdBtn) {
        e.stopPropagation();
        const tileIdx = Number(hdBtn.getAttribute('data-cctv-hd') || 0);
        const computed = getVisibleCctvTiles();
        const tile = cctvRenderedPageTiles[tileIdx] || (computed.pageTiles || [])[tileIdx];
        const allList = computed.allTiles || [];
        const exactIdx = tile ? allList.findIndex((x) => x.dvrId === tile.dvrId && Number(x.channel) === Number(tile.channel)) : -1;
        const perPage = cctvGridCols * cctvGridCols;
        openCctvHdModal(allList, exactIdx !== -1 ? exactIdx : (cctvChannelPage * perPage + tileIdx));
        return;
      }

      const snapBtn = e.target.closest('[data-cctv-snap]');
      if (snapBtn) {
        e.stopPropagation();
        const tileIdx = Number(snapBtn.getAttribute('data-cctv-snap') || 0);
        const computed = getVisibleCctvTiles();
        const tile = cctvRenderedPageTiles[tileIdx] || (computed.pageTiles || [])[tileIdx];
        const tDomId = tile ? buildCctvTileDomId(tile.dvrId, tile.channel) : ('cctvTile_' + tileIdx);
        const vidEl = $(tDomId + '_vid');
        const imgEl = $(tDomId + '_img');
        const fname = 'Dahua_' + ((tile && tile.branchName) || 'Cam') + '_CH' + ((tile && tile.channel) || 1) + '_' + Date.now() + '.jpg';
        const snapUrl = captureVideoElementDataUrl(vidEl, imgEl);
        await downloadCctvSnapshotUrl(snapUrl, fname);
        return;
      }

      const ptzBtn = e.target.closest('[data-ptz-code]');
      if (ptzBtn) {
        // Handled by continuous DMSS PTZ wheel & hold controller (`initDmssPtzWheel`)
        return;
      }

      const clipDlBtn = e.target.closest('[data-pb-clip]');
      if (clipDlBtn) {
        const dvrId = clipDlBtn.getAttribute('data-pb-dvr');
        const ch = clipDlBtn.getAttribute('data-pb-ch');
        const st = clipDlBtn.getAttribute('data-pb-st');
        const et = clipDlBtn.getAttribute('data-pb-et');
        // Cap clip window to 60 seconds from start so download finishes in seconds with zero branch lag
        const stDate = new Date(st.replace(' ', 'T'));
        const etDate = new Date(et.replace(' ', 'T'));
        let safeEt = et;
        if (!isNaN(stDate.getTime()) && (isNaN(etDate.getTime()) || (etDate.getTime() - stDate.getTime()) > 60000)) {
          const capped = new Date(stDate.getTime() + 60000);
          safeEt = toDahuaDateTimeStr(toLocalDatetimeInputVal(capped));
        }
        toast('⏳ جاري سحب مقطع الفيديو (60 ثانية) من هارد الـ DVR...');
        if (isNativeTauriOrigin) {
          const dlRes = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'download_clip_local',
            payload: { dvr_id: dvrId, channel: Number(ch || 1), start_time: st, end_time: safeEt },
          });
          if (dlRes && (dlRes.ok || dlRes.success)) {
            toast('✅ تم حفظ مقطع الفيديو في التنزيلات وفتح المجلد');
          } else {
            toast((dlRes && dlRes.error) || 'تعذر سحب المقطع', 'error');
          }
        } else {
          window.open(buildCctvClipUrl(dvrId, ch, st, safeEt) + '&download=1', '_blank');
        }
        return;
      }

      const dadmPickIp = e.target.closest('[data-dadm-pick-ip]');
      if (dadmPickIp) {
        const ip = dadmPickIp.getAttribute('data-dadm-pick-ip') || '';
        if ($('dvrAdmCamIpInp')) $('dvrAdmCamIpInp').value = ip;
        toast('✓ تم تعبئة عنوان IP الكاميرا: ' + ip);
        return;
      }

      const dadmEditIp = e.target.closest('[data-dadm-edit-ip]');
      if (dadmEditIp) {
        const ch = Number(dadmEditIp.getAttribute('data-dadm-edit-ip') || 1);
        const chObj = dvrAdminCurrentState && Array.isArray(dvrAdminCurrentState.channels)
          ? dvrAdminCurrentState.channels.find((c) => Number(c.channel) === ch)
          : null;
        if ($('dvrAdmCamChInp')) $('dvrAdmCamChInp').value = String(ch);
        if (chObj) {
          const rem = chObj.remote || {};
          if ($('dvrAdmCamIpInp')) $('dvrAdmCamIpInp').value = (rem.address && rem.address !== '192.168.0.0') ? rem.address : '';
          if ($('dvrAdmCamProtoSel')) $('dvrAdmCamProtoSel').value = (rem.protocol === 'Onvif') ? 'Onvif' : 'Private';
          if ($('dvrAdmCamTcpInp')) $('dvrAdmCamTcpInp').value = String(rem.port || (rem.protocol === 'Onvif' ? 80 : 37777));
          if ($('dvrAdmCamUserInp')) $('dvrAdmCamUserInp').value = rem.username || 'admin';
          if ($('dvrAdmCamOsdInp')) $('dvrAdmCamOsdInp').value = chObj.osd_name || '';
          if ($('dvrAdmCamAudChk')) {
            const enc = chObj.encode || {};
            $('dvrAdmCamAudChk').checked = Boolean(enc.main_audio || enc.sub_audio || true);
          }
        }
        if ($('dvrAdmCamIpInp')) {
          try { $('dvrAdmCamIpInp').scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (_) { }
          $('dvrAdmCamIpInp').focus();
        }
        toast('✏ أدخل بيانات كاميرا الـ IP للقناة رقم ' + ch + ' ثم اضغط «إضافة للـ DVR»');
        return;
      }

      const dadmDelIp = e.target.closest('[data-dadm-del-ip]');
      if (dadmDelIp) {
        const ch = Number(dadmDelIp.getAttribute('data-dadm-del-ip') || 1);
        const dvrId = ($('dvrAdmBranchSelect') && $('dvrAdmBranchSelect').value) || '';
        if (!dvrId) return;
        if (!window.confirm('هل تريد فصل وإلغاء كاميرا الـ IP المسجلة على القناة رقم ' + ch + ' داخل جهاز الـ DVR؟')) return;
        dadmDelIp.disabled = true;
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'dvr_remove_ip_camera',
            payload: { dvrId, channel: ch },
          });
          if (!res || !res.ok) throw new Error((res && res.error) || 'تعذر فصل الكاميرا');
          if (Array.isArray(res.dvrs)) cctvDvrs = res.dvrs;
          toast(res.message || '✓ تم فصل الكاميرا بنجاح');
          await loadDvrFullAdminState(dvrId);
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          dadmDelIp.disabled = false;
        }
        return;
      }

      const dadmSaveCh = e.target.closest('[data-dadm-save-ch]');
      if (dadmSaveCh) {
        const ch = Number(dadmSaveCh.getAttribute('data-dadm-save-ch') || 1);
        const dvrId = ($('dvrAdmBranchSelect') && $('dvrAdmBranchSelect').value) || '';
        if (!dvrId) return;
        const osdInp = document.querySelector('[data-dadm-osd="' + ch + '"]');
        const codecSel = document.querySelector('[data-dadm-mcodec="' + ch + '"]');
        const fpsInp = document.querySelector('[data-dadm-mfps="' + ch + '"]');
        const bitInp = document.querySelector('[data-dadm-mbit="' + ch + '"]');
        const micChk = document.querySelector('[data-dadm-mic="' + ch + '"]');
        const recSel = document.querySelector('[data-dadm-recmode="' + ch + '"]');
        const origTxt = dadmSaveCh.innerHTML;
        dadmSaveCh.disabled = true;
        dadmSaveCh.innerHTML = '⏳...';
        try {
          const audVal = micChk ? Boolean(micChk.checked) : undefined;
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'dvr_save_channel_config',
            payload: {
              dvrId,
              channel: ch,
              osdName: osdInp ? osdInp.value : undefined,
              mainCodec: codecSel ? codecSel.value : undefined,
              mainFps: fpsInp ? Number(fpsInp.value) : undefined,
              mainBitrate: bitInp ? Number(bitInp.value) : undefined,
              mainAudio: audVal,
              subAudio: audVal,
              recordMode: recSel ? Number(recSel.value) : undefined,
            },
          });
          if (!res || !res.ok) throw new Error((res && res.error) || 'تعذر حفظ إعدادات القناة');
          if (Array.isArray(res.dvrs)) cctvDvrs = res.dvrs;
          toast(res.message || ('✓ تم حفظ إعدادات الكاميرا ' + ch + ' داخل الـ DVR'));
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          dadmSaveCh.disabled = false;
          dadmSaveCh.innerHTML = origTxt;
        }
        return;
      }
    });

    // Full Dahua DVR Remote Control Center Bindings
    // Touch Swipe Pagination on #cctvWallGrid (for phones, iPads, and touchscreens)
    if ($('cctvWallGrid')) {
      const wGrid = $('cctvWallGrid');
      let wStartX = 0;
      let wStartY = 0;
      let wStartAt = 0;
      let wSwiping = false;
      wGrid.addEventListener('touchstart', (ev) => {
        if (ev.touches.length !== 1) {
          wSwiping = false;
          wGrid.style.transform = '';
          return;
        }
        wStartX = ev.touches[0].clientX;
        wStartY = ev.touches[0].clientY;
        wStartAt = Date.now();
        wSwiping = false;
        wGrid.style.transition = 'none';
      }, { passive: true });
      wGrid.addEventListener('touchmove', (ev) => {
        if (ev.touches.length !== 1) return;
        const dx = ev.touches[0].clientX - wStartX;
        const dy = ev.touches[0].clientY - wStartY;
        if (!wSwiping) {
          if (Math.abs(dx) > 16 && Math.abs(dx) > Math.abs(dy) * 1.25) wSwiping = true;
          else return;
        }
        const comp = getVisibleCctvTiles();
        if ((comp.totalPages || 1) <= 1) return;
        const damped = Math.max(-80, Math.min(80, dx * 0.34));
        wGrid.style.transform = 'translate3d(' + damped + 'px, 0, 0)';
      }, { passive: true });
      const resetWDrag = () => {
        wGrid.style.transition = 'transform 0.16s ease-out';
        wGrid.style.transform = '';
      };
      wGrid.addEventListener('touchend', (ev) => {
        if (!ev.changedTouches.length) { resetWDrag(); return; }
        const dx = ev.changedTouches[0].clientX - wStartX;
        const dy = Math.abs(ev.changedTouches[0].clientY - wStartY);
        const dt = Date.now() - wStartAt;
        resetWDrag();
        const comp = getVisibleCctvTiles();
        const totP = comp.totalPages || 1;
        const isFlick = Math.abs(dx) > 30 && dt < 240 && Math.abs(dx) > dy * 1.2;
        const isDrag = Math.abs(dx) > 46 && Math.abs(dx) > dy * 1.15;
        if (totP > 1 && (wSwiping || isFlick || isDrag) && (isFlick || isDrag)) {
          cctvLastWallSwipeAt = Date.now();
          cctvChannelPage = dx > 0
            ? ((cctvChannelPage + 1) % totP)
            : ((cctvChannelPage - 1 + totP) % totP);
          renderCctvWall();
        }
        wSwiping = false;
      }, { passive: true });
      wGrid.addEventListener('touchcancel', () => { wSwiping = false; resetWDrag(); }, { passive: true });
    }

    if ($('dvrAdmBranchSelect')) {
      $('dvrAdmBranchSelect').addEventListener('change', () => {
        if ($('dvrAdmLanScanBox')) $('dvrAdmLanScanBox').style.display = 'none';
        loadDvrFullAdminState($('dvrAdmBranchSelect').value);
      });
    }
    if ($('dvrAdmReloadBtn')) {
      $('dvrAdmReloadBtn').addEventListener('click', () => {
        loadDvrFullAdminState();
      });
    }
    if ($('dvrAdmCheckFleetTimeBtn')) {
      $('dvrAdmCheckFleetTimeBtn').addEventListener('click', () => {
        loadDvrFleetTimeBox();
      });
    }
    if ($('dvrAdmApplyNozhaAllBtn')) {
      $('dvrAdmApplyNozhaAllBtn').addEventListener('click', async () => {
        const btn = $('dvrAdmApplyNozhaAllBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '⏳ جاري توحيد وتسريع كل الفروع...';
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'dvr_apply_nozha_profile',
            payload: { applyAll: true },
          });
          if (!res || !res.ok) throw new Error((res && res.error) || 'تعذر تطبيق الإعدادات السريعة');
          toast(res.message || '⚡ تم توحيد الفروع على إعدادات النزهة السريعة (H.264) بنجاح');
          await loadDvrFullAdminState();
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }
    if ($('dvrAdmSyncAllBtn')) {
      $('dvrAdmSyncAllBtn').addEventListener('click', async () => {
        const btn = $('dvrAdmSyncAllBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '⏳ جاري مزامنة كل الفروع...';
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'dvr_sync_time',
            payload: {
              syncAll: true,
              ntpEnable: $('dvrAdmNtpEnableChk') ? $('dvrAdmNtpEnableChk').checked : true,
              ntpServer: ($('dvrAdmNtpServerInp') && $('dvrAdmNtpServerInp').value) || 'time.google.com',
            },
          });
          if (!res || !res.ok) throw new Error((res && res.error) || 'تعذر مزامنة وقت الفروع');
          toast('⚡ تم ضبط ومزامنة وقت وتاريخ ' + (res.synced_count || 0) + ' من ' + (res.total_count || 0) + ' أجهزة DVR بنجاح');
          await Promise.all([loadDvrFleetTimeBox(), loadDvrFullAdminState()]);
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }
    if ($('dvrAdmSyncNowOneBtn')) {
      $('dvrAdmSyncNowOneBtn').addEventListener('click', async () => {
        const dvrId = ($('dvrAdmBranchSelect') && $('dvrAdmBranchSelect').value) || '';
        if (!dvrId) return;
        const btn = $('dvrAdmSyncNowOneBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '⏳ جاري المطابقة...';
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'dvr_sync_time',
            payload: {
              dvrId,
              syncAll: false,
              customTime: '',
              ntpEnable: $('dvrAdmNtpEnableChk') ? $('dvrAdmNtpEnableChk').checked : true,
              ntpServer: ($('dvrAdmNtpServerInp') && $('dvrAdmNtpServerInp').value) || 'time.google.com',
              dstEnable: $('dvrAdmDstEnableChk') ? $('dvrAdmDstEnableChk').checked : false,
            },
          });
          if (!res || !res.ok) throw new Error((res && res.error) || 'تعذر ضبط الوقت');
          toast('✓ تمت مطابقة وقت وتاريخ الـ DVR مع التوقيت الحالي (' + (res.synced_time || '') + ')');
          await Promise.all([loadDvrFullAdminState(dvrId), loadDvrFleetTimeBox()]);
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }
    if ($('dvrAdmSaveTimeBtn')) {
      $('dvrAdmSaveTimeBtn').addEventListener('click', async () => {
        const dvrId = ($('dvrAdmBranchSelect') && $('dvrAdmBranchSelect').value) || '';
        if (!dvrId) return;
        const btn = $('dvrAdmSaveTimeBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '⏳...';
        try {
          const customVal = ($('dvrAdmCustomTimeInp') && $('dvrAdmCustomTimeInp').value) || '';
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'dvr_sync_time',
            payload: {
              dvrId,
              syncAll: false,
              customTime: customVal,
              ntpEnable: $('dvrAdmNtpEnableChk') ? $('dvrAdmNtpEnableChk').checked : true,
              ntpServer: ($('dvrAdmNtpServerInp') && $('dvrAdmNtpServerInp').value) || 'time.google.com',
              dstEnable: $('dvrAdmDstEnableChk') ? $('dvrAdmDstEnableChk').checked : false,
            },
          });
          if (!res || !res.ok) throw new Error((res && res.error) || 'تعذر حفظ الوقت');
          toast('✓ تم حفظ الوقت وإعدادات NTP داخل الـ DVR بنجاح');
          await Promise.all([loadDvrFullAdminState(dvrId), loadDvrFleetTimeBox()]);
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }
    if ($('dvrAdmCamProtoSel')) {
      $('dvrAdmCamProtoSel').addEventListener('change', () => {
        if ($('dvrAdmCamTcpInp')) {
          $('dvrAdmCamTcpInp').value = $('dvrAdmCamProtoSel').value === 'Onvif' ? '80' : '37777';
        }
      });
    }
    if ($('dvrAdmScanLanCamsBtn')) {
      $('dvrAdmScanLanCamsBtn').addEventListener('click', async () => {
        const dvrId = ($('dvrAdmBranchSelect') && $('dvrAdmBranchSelect').value) || '';
        const dvr = cctvDvrs.find((x) => x.id === dvrId);
        const box = $('dvrAdmLanScanBox');
        const btn = $('dvrAdmScanLanCamsBtn');
        if (!dvr || !box || !btn) return;
        const bridgeId = dvr.active_bridge_device_id || dvr.bridge_device_id || '';
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '⏳ جاري الفحص...';
        box.style.display = 'block';
        box.innerHTML = '⏳ جاري فحص الشبكة الداخلية لفرع «' + esc(dvr.name) + '» بحثاً عن كاميرات IP / Imou / Dahua...';
        try {
          const res = await callCctvApi('cctvScanLan', 'cctv_scan_lan', { bridgeDeviceId: bridgeId || null });
          if (res && res.ok && Array.isArray(res.found) && res.found.length > 0) {
            box.innerHTML =
              '<div style="font-weight:800;color:#34d399;margin-bottom:6px;">✓ تم اكتشاف ' + res.found.length + ' أجهزة Dahua / IP على شبكة الفرع (اضغط لتعبئة الـ IP):</div>' +
              '<div style="display:flex;gap:6px;flex-wrap:wrap;">' +
                res.found.map((f) => {
                  const isDvrSelf = dvrAdminCurrentState && dvrAdminCurrentState.network && dvrAdminCurrentState.network.ip === f.host;
                  return '<button type="button" class="btn btn-ghost btn-sm" data-dadm-pick-ip="' + esc(f.host) + '">' +
                    (isDvrSelf ? '🖥 DVR الفرع: ' : '📹 كاميرا IP: ') +
                    '<span class="mono" dir="ltr">' + esc(f.host) + '</span>' +
                  '</button>';
                }).join('') +
              '</div>';
          } else {
            box.innerHTML = '<span style="color:#fbbf24;">ℹ لم يتم العثور تلقائياً على منفذ 37777 عبر كمبيوتر الفرع — يمكنك كتابة الـ IP الداخلي للكاميرا مباشرةً أعلاه.</span>';
          }
        } catch (err) {
          box.innerHTML = '<span style="color:#f87171;">⚠ ' + esc(err.message || err) + ' — يمكنك كتابة عنوان IP الكاميرا يدوياً أعلاه.</span>';
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }
    if ($('dvrAdmSaveIpCamBtn')) {
      $('dvrAdmSaveIpCamBtn').addEventListener('click', async () => {
        const dvrId = ($('dvrAdmBranchSelect') && $('dvrAdmBranchSelect').value) || '';
        if (!dvrId) return;
        const ip = ($('dvrAdmCamIpInp') && $('dvrAdmCamIpInp').value || '').trim();
        if (!ip) {
          toast('يرجى إدخال عنوان IP الداخلي للكاميرا بالفرع (مثال: 192.168.1.150)', 'error');
          if ($('dvrAdmCamIpInp')) $('dvrAdmCamIpInp').focus();
          return;
        }
        const ch = Number(($('dvrAdmCamChInp') && $('dvrAdmCamChInp').value) || 9);
        const proto = ($('dvrAdmCamProtoSel') && $('dvrAdmCamProtoSel').value) || 'Private';
        const tcpPort = Number(($('dvrAdmCamTcpInp') && $('dvrAdmCamTcpInp').value) || (proto === 'Onvif' ? 80 : 37777));
        const username = ($('dvrAdmCamUserInp') && $('dvrAdmCamUserInp').value) || 'admin';
        const password = ($('dvrAdmCamPassInp') && $('dvrAdmCamPassInp').value) || '';
        const osdName = ($('dvrAdmCamOsdInp') && $('dvrAdmCamOsdInp').value) || '';
        const enableAudio = $('dvrAdmCamAudChk') ? Boolean($('dvrAdmCamAudChk').checked) : true;
        const btn = $('dvrAdmSaveIpCamBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '⏳ جاري التسجيل بالـ DVR...';
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'dvr_save_ip_camera',
            payload: {
              dvrId,
              channel: ch,
              enable: true,
              ip,
              protocol: proto,
              tcpPort,
              httpPort: proto === 'Onvif' ? tcpPort : 80,
              rtspPort: 554,
              username,
              password,
              osdName,
              enableAudio,
            },
          });
          if (!res || !res.ok) throw new Error((res && res.error) || 'تعذر تسجيل الكاميرا داخل الـ DVR');
          if (Array.isArray(res.dvrs)) {
            cctvDvrs = res.dvrs;
            syncCctvBranchAndPageSelectors();
          }
          if ($('dvrAdmCamPassInp')) $('dvrAdmCamPassInp').value = '';
          toast(res.message || '✅ تمت إضافة الكاميرا داخل جهاز الـ DVR بنجاح');
          await loadDvrFullAdminState(dvrId);
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }
    if ($('dvrAdmSaveSysBtn')) {
      $('dvrAdmSaveSysBtn').addEventListener('click', async () => {
        const dvrId = ($('dvrAdmBranchSelect') && $('dvrAdmBranchSelect').value) || '';
        if (!dvrId) return;
        const btn = $('dvrAdmSaveSysBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '⏳ جاري الحفظ...';
        try {
          const dayVal = Number(($('dvrAdmRebootDaySel') && $('dvrAdmRebootDaySel').value) ?? -1);
          const hrVal = Number(($('dvrAdmRebootHourSel') && $('dvrAdmRebootHourSel').value) ?? 4);
          const holdVal = Number(($('dvrAdmHoldDaysInp') && $('dvrAdmHoldDaysInp').value) ?? 0);
          const mName = ($('dvrAdmMachineNameInp') && $('dvrAdmMachineNameInp').value) || '';
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'dvr_save_system_config',
            payload: {
              dvrId,
              machineName: mName,
              fileHoldDays: holdVal,
              autoRebootEnable: dayVal >= 0,
              autoRebootDay: dayVal >= 0 ? dayVal : 0,
              autoRebootHour: hrVal,
              dstEnable: $('dvrAdmDstEnableChk') ? $('dvrAdmDstEnableChk').checked : undefined,
            },
          });
          if (!res || !res.ok) throw new Error((res && res.error) || 'تعذر حفظ إعدادات النظام');
          toast(res.message || '✓ تم حفظ إعدادات النظام والصيانة بنجاح');
          await loadDvrFullAdminState(dvrId);
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }
    if ($('dvrAdmRebootNowBtn')) {
      $('dvrAdmRebootNowBtn').addEventListener('click', async () => {
        const dvrId = ($('dvrAdmBranchSelect') && $('dvrAdmBranchSelect').value) || '';
        const dvr = cctvDvrs.find((x) => x.id === dvrId);
        if (!dvrId || !dvr) return;
        if (!window.confirm('⚠️ هل أنت متأكد من إعادة تشغيل جهاز الـ DVR في فرع «' + dvr.name + '» الآن؟\nسينقطع البث لمدة 45–60 ثانية ريثما يعيد الجهاز التشغيل.')) return;
        const btn = $('dvrAdmRebootNowBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '⏳ جاري الإرسال...';
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'dvr_reboot',
            payload: { dvr_id: dvrId },
          });
          if (!res || !res.ok) throw new Error((res && res.error) || 'تعذر إرسال أمر إعادة التشغيل');
          toast(res.message || '🔄 تم إرسال أمر إعادة التشغيل للـ DVR');
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    // HD Digital Zoom & Pan bindings
    if ($('cctvHdZoomInBtn')) {
      $('cctvHdZoomInBtn').addEventListener('click', () => {
        cctvZoomScale = Math.min(5, cctvZoomScale + 0.5);
        applyHdZoomTransform();
      });
    }
    if ($('cctvHdZoomOutBtn')) {
      $('cctvHdZoomOutBtn').addEventListener('click', () => {
        cctvZoomScale = Math.max(1, cctvZoomScale - 0.5);
        applyHdZoomTransform();
      });
    }
    if ($('cctvHdZoomResetBtn')) {
      $('cctvHdZoomResetBtn').addEventListener('click', () => {
        cctvZoomScale = 1; cctvPanX = 0; cctvPanY = 0;
        applyHdZoomTransform();
      });
    }
    const vp = $('cctvHdViewport');
    if (vp) {
      vp.addEventListener('wheel', (e) => {
        e.preventDefault();
        const delta = e.deltaY < 0 ? 0.35 : -0.35;
        cctvZoomScale = Math.max(1, Math.min(5, cctvZoomScale + delta));
        applyHdZoomTransform();
      }, { passive: false });
      let pinchStartDist = 0;
      let pinchStartScale = 1;
      vp.addEventListener('touchstart', (e) => {
        if (e.touches && e.touches.length === 2) {
          pinchStartDist = Math.hypot(
            e.touches[0].clientX - e.touches[1].clientX,
            e.touches[0].clientY - e.touches[1].clientY
          );
          pinchStartScale = cctvZoomScale || 1;
        }
      }, { passive: true });
      vp.addEventListener('touchmove', (e) => {
        if (e.touches && e.touches.length === 2 && pinchStartDist > 10) {
          e.preventDefault();
          const curDist = Math.hypot(
            e.touches[0].clientX - e.touches[1].clientX,
            e.touches[0].clientY - e.touches[1].clientY
          );
          cctvZoomScale = Math.max(1, Math.min(5, pinchStartScale * (curDist / pinchStartDist)));
          applyHdZoomTransform();
        }
      }, { passive: false });
      vp.addEventListener('click', (e) => {
        if (e.target.closest('button') || e.target.closest('#cctvPtzPad') || e.target.closest('#cctvHdTopHud') || e.target.closest('#cctvHdBottomHud')) return;
        if (!cctvHudVisible) {
          wakeCctvHdHud();
        }
      });
      vp.addEventListener('pointerdown', (e) => {
        if (e.target.closest('button') || e.target.closest('#cctvPtzPad') || cctvZoomScale <= 1) return;
        cctvDragging = true;
        cctvDragStart = { x: e.clientX - cctvPanX, y: e.clientY - cctvPanY };
        applyHdZoomTransform();
      });
      window.addEventListener('pointermove', (e) => {
        if (!cctvDragging) return;
        cctvPanX = e.clientX - cctvDragStart.x;
        cctvPanY = e.clientY - cctvDragStart.y;
        applyHdZoomTransform();
      });
      window.addEventListener('pointerup', () => {
        if (cctvDragging) {
          cctvDragging = false;
          applyHdZoomTransform();
        }
      });
    }

    if ($('cctvHdStarBtn')) {
      $('cctvHdStarBtn').addEventListener('click', async () => {
        if (!cctvHdTarget || !cctvHdTarget.item) return;
        await toggleChannelFav(cctvHdTarget.item.dvrId, cctvHdTarget.item.channel);
        const fav = isChannelFav(cctvHdTarget.item.dvrId, cctvHdTarget.item.channel);
        $('cctvHdStarBtn').textContent = fav ? '⭐ في المفضلة' : '☆ مفضلة';
      });
    }
    if ($('cctvHdRenameBtn')) {
      $('cctvHdRenameBtn').addEventListener('click', async () => {
        if (!cctvHdTarget || !cctvHdTarget.item) return;
        const it = cctvHdTarget.item;
        const curName = (it.dvr.channel_names && it.dvr.channel_names[String(it.channel)]) || '';
        const newName = window.prompt('أدخل اسماً واضحاً لهذه الكاميرا (مثال: كاشير أكتوبر · بوابة المخزن):', curName);
        if (newName === null) return;
        const res = await callCctvApi('cctvAction', 'cctv_action', {
          action: 'save_channel_meta',
          payload: { dvr_id: it.dvrId, channel: it.channel, title: newName },
        });
        if (res && res.ok) {
          cctvDvrs = res.dvrs || cctvDvrs;
          const labelTxt = newName.trim() ? ('كاميرا ' + it.channel + ' · ' + newName.trim()) : ('كاميرا ' + it.channel);
          if ($('cctvHdTitle')) $('cctvHdTitle').textContent = '🎥 ' + it.branchName + ' — ' + labelTxt;
          renderCctvWall();
          toast('✓ تم حفظ اسم الكاميرا بنجاح');
        }
      });
    }
    if ($('cctvHdHideChanBtn')) {
      $('cctvHdHideChanBtn').addEventListener('click', async () => {
        if (!cctvHdTarget || !cctvHdTarget.item) return;
        const it = cctvHdTarget.item;
        if (!window.confirm('هل تريد إخفاء «' + it.camLabel + '» من شاشة العرض؟ (يمكنك استعادتها في أي وقت من إعدادات الـ DVR)')) return;
        const res = await callCctvApi('cctvAction', 'cctv_action', {
          action: 'save_channel_meta',
          payload: { dvr_id: it.dvrId, channel: it.channel, hidden: true },
        });
        if (res && res.ok) {
          cctvDvrs = res.dvrs || cctvDvrs;
          closeCctvHdModal();
          renderCctvSavedList();
          renderCctvWall();
          toast('🙈 تم إخفاء القناة من شاشة العرض');
        }
      });
    }
    if ($('cctvHdPtzToggleBtn')) {
      $('cctvHdPtzToggleBtn').addEventListener('click', () => {
        const pad = $('cctvPtzPad');
        if (!pad) return;
        const nextOpen = pad.style.display === 'none';
        pad.style.display = nextOpen ? 'block' : 'none';
        if (nextOpen) {
          pad.style.opacity = '1';
          pad.style.pointerEvents = 'auto';
        }
      });
    }
    if ($('cctvPtzCloseBtn')) {
      $('cctvPtzCloseBtn').addEventListener('click', () => {
        if ($('cctvPtzPad')) $('cctvPtzPad').style.display = 'none';
      });
    }

    // Modern DMSS 360° PTZ Circular Wheel + Continuous Hold Controller
    (function initDmssPtzWheel() {
      const pad = $('cctvPtzPad');
      const wheel = $('cctvPtzWheel');
      const puck = $('cctvPtzPuck');
      const statusLbl = $('cctvPtzStatusLbl');
      if (!pad || !wheel || !puck) return;

      const PTZ_LABELS_AR = {
        Up: 'أعلى ▲',
        RightUp: 'أعلى يمين ◥',
        Right: 'يمين ▶',
        RightDown: 'أسفل يمين ◢',
        Down: 'أسفل ▼',
        LeftDown: 'أسفل يسار ◣',
        Left: 'يسار ◀',
        LeftUp: 'أعلى يسار ◤',
        ZoomTele: 'تقريب ＋',
        ZoomWide: 'تبعيد －',
        FocusNear: 'تركيز ＋',
        FocusFar: 'تركيز －',
      };

      let activeCode = '';
      let activeSpeed = 4;
      let holdStartedAt = 0;
      let stopDelayTimer = null;
      let draggingWheel = false;

      const highlightDir = (code) => {
        pad.querySelectorAll('[data-ptz-code]').forEach((el) => {
          el.classList.toggle('active', Boolean(code && el.getAttribute('data-ptz-code') === code));
        });
        if (statusLbl) {
          statusLbl.textContent = code ? (PTZ_LABELS_AR[code] || code) : 'اسحب البكرة';
        }
      };

      const sendPtzCmd = (state, code, speed) => {
        if (!cctvHdTarget || !cctvHdTarget.item) return;
        const it = cctvHdTarget.item;
        callCctvApi('cctvAction', 'cctv_action', {
          action: 'ptz',
          payload: {
            dvr_id: it.dvrId,
            channel: it.channel,
            code: code || activeCode || 'Up',
            speed: speed || 4,
            state,
          },
        }).then((res) => {
          if (state === 'start' && (!res || !res.ok)) {
            toast((res && res.error) || 'هذه الكاميرا ثابتة أو لا تدعم تحريك PTZ', 'error');
          }
        }).catch(() => { });
      };

      const startMove = (code, speed) => {
        if (!code) return;
        if (stopDelayTimer) {
          clearTimeout(stopDelayTimer);
          stopDelayTimer = null;
        }
        const spd = Math.max(1, Math.min(8, Number(speed || 5) || 5));
        if (activeCode === code && Math.abs(activeSpeed - spd) <= 1) return;
        activeCode = code;
        activeSpeed = spd;
        holdStartedAt = Date.now();
        highlightDir(code);
        sendPtzCmd('start', code, spd);
      };

      const stopMove = () => {
        if (!activeCode) {
          highlightDir('');
          return;
        }
        const prevCode = activeCode;
        const prevSpd = activeSpeed;
        const elapsed = Date.now() - holdStartedAt;
        activeCode = '';
        highlightDir('');
        if (elapsed < 230) {
          stopDelayTimer = setTimeout(() => {
            sendPtzCmd('stop', prevCode, prevSpd);
          }, 230 - elapsed);
        } else {
          sendPtzCmd('stop', prevCode, prevSpd);
        }
      };

      const angleToDahuaCode = (dx, dy) => {
        const deg = (Math.atan2(dy, dx) * 180) / Math.PI; // -180 .. +180 (0 = Right, -90 = Up, +90 = Down)
        const norm = (deg + 360) % 360;
        if (norm >= 337.5 || norm < 22.5) return 'Right';
        if (norm >= 22.5 && norm < 67.5) return 'RightDown';
        if (norm >= 67.5 && norm < 112.5) return 'Down';
        if (norm >= 112.5 && norm < 157.5) return 'LeftDown';
        if (norm >= 157.5 && norm < 202.5) return 'Left';
        if (norm >= 202.5 && norm < 247.5) return 'LeftUp';
        if (norm >= 247.5 && norm < 292.5) return 'Up';
        return 'RightUp';
      };

      const updatePuckFromPointer = (clientX, clientY) => {
        const rect = wheel.getBoundingClientRect();
        const cx = rect.left + rect.width / 2;
        const cy = rect.top + rect.height / 2;
        let dx = clientX - cx;
        let dy = clientY - cy;
        const maxR = Math.max(28, (rect.width / 2) - 30);
        const dist = Math.hypot(dx, dy);
        if (dist > maxR && dist > 0) {
          dx = (dx / dist) * maxR;
          dy = (dy / dist) * maxR;
        }
        puck.style.transform = 'translate(' + dx.toFixed(1) + 'px, ' + dy.toFixed(1) + 'px)';
        const clampedDist = Math.min(dist, maxR);
        if (clampedDist < 12) {
          if (activeCode) stopMove();
          return;
        }
        const code = angleToDahuaCode(dx, dy);
        const spd = Math.max(2, Math.min(8, Math.round((clampedDist / maxR) * 7) + 1));
        startMove(code, spd);
      };

      puck.addEventListener('pointerdown', (e) => {
        e.preventDefault();
        e.stopPropagation();
        draggingWheel = true;
        puck.classList.add('dragging');
        try { puck.setPointerCapture(e.pointerId); } catch (_) { }
      });
      puck.addEventListener('pointermove', (e) => {
        if (!draggingWheel) return;
        e.preventDefault();
        updatePuckFromPointer(e.clientX, e.clientY);
      });
      const releasePuck = () => {
        if (!draggingWheel) return;
        draggingWheel = false;
        puck.classList.remove('dragging');
        puck.style.transform = 'translate(0px, 0px)';
        stopMove();
      };
      puck.addEventListener('pointerup', releasePuck);
      puck.addEventListener('pointercancel', releasePuck);

      // Press-and-hold on any of the 8 ring sector buttons or Zoom/Focus pills
      pad.querySelectorAll('[data-ptz-code]').forEach((btn) => {
        btn.addEventListener('pointerdown', (e) => {
          e.preventDefault();
          e.stopPropagation();
          const code = btn.getAttribute('data-ptz-code');
          try { btn.setPointerCapture(e.pointerId); } catch (_) { }
          startMove(code, 5);
        });
        const endHold = (e) => {
          if (e) e.stopPropagation();
          stopMove();
        };
        btn.addEventListener('pointerup', endHold);
        btn.addEventListener('pointercancel', endHold);
        btn.addEventListener('lostpointercapture', endHold);
      });
    })();
    if ($('cctvHdPlaybackJumpBtn')) {
      $('cctvHdPlaybackJumpBtn').addEventListener('click', () => {
        const it = cctvHdTarget && cctvHdTarget.item;
        closeCctvHdModal();
        if (it) openCctvPlaybackModal(it.dvrId, it.channel);
      });
    }

    if ($('cctvHdCloseBtn')) $('cctvHdCloseBtn').addEventListener('click', closeCctvHdModal);
    if ($('cctvHdModal')) {
      $('cctvHdModal').addEventListener('click', (e) => {
        if (e.target === $('cctvHdModal')) closeCctvHdModal();
      });
    }
    if ($('cctvHdPrevBtn')) {
      $('cctvHdPrevBtn').addEventListener('click', () => {
        if (cctvHdTarget) openCctvHdModal(cctvHdTarget.tilesList, cctvHdTarget.index - 1);
      });
    }
    if ($('cctvHdNextBtn')) {
      $('cctvHdNextBtn').addEventListener('click', () => {
        if (cctvHdTarget) openCctvHdModal(cctvHdTarget.tilesList, cctvHdTarget.index + 1);
      });
    }
    if ($('cctvHdDownloadBtn')) {
      $('cctvHdDownloadBtn').addEventListener('click', () => {
        const it = cctvHdTarget && cctvHdTarget.item;
        const fname = 'Dahua_HD_' + ((it && it.branchName) || 'Cam') + '_CH' + ((it && it.channel) || 1) + '_' + Date.now() + '.jpg';
        const snapUrl = captureVideoElementDataUrl($('cctvHdVideo'), $('cctvHdImg')) || cctvHdLastDataUrl;
        downloadCctvSnapshotUrl(snapUrl, fname);
      });
    }

    // Keyboard shortcuts for Enterprise CCTV Player:
    // F = Fullscreen, M = Mute/Unmute, S = Screenshot, P = Picture-in-Picture, ArrowLeft/Right = Prev/Next Camera, Escape = Close
    window.addEventListener('keydown', (ev) => {
      const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toUpperCase() : '';
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (ev.target && ev.target.isContentEditable)) return;
      const hdOpen = Boolean($('cctvHdModal') && $('cctvHdModal').classList.contains('show'));
      const camViewOpen = Boolean($('view-cameras') && $('view-cameras').classList.contains('active'));
      if (!hdOpen && !camViewOpen) return;

      const key = String(ev.key || '').toLowerCase();
      if (ev.key === 'Escape' && hdOpen) {
        ev.preventDefault();
        closeCctvHdModal();
        return;
      }
      if (ev.key === 'Escape' && cctvPseudoFsActive) {
        ev.preventDefault();
        exitAnyCctvFullscreen().catch(() => {});
        return;
      }
      if (ev.key === 'ArrowLeft' && hdOpen && cctvHdTarget) {
        ev.preventDefault();
        openCctvHdModal(cctvHdTarget.tilesList, cctvHdTarget.index + 1);
        return;
      }
      if (ev.key === 'ArrowRight' && hdOpen && cctvHdTarget) {
        ev.preventDefault();
        openCctvHdModal(cctvHdTarget.tilesList, cctvHdTarget.index - 1);
        return;
      }
      if (key === 'f') {
        ev.preventDefault();
        if (hdOpen && $('cctvHdTrueFullscreenBtn')) $('cctvHdTrueFullscreenBtn').click();
        else if ($('cctvFullscreenWallBtn')) $('cctvFullscreenWallBtn').click();
        return;
      }
      if (key === 'm') {
        ev.preventDefault();
        if (hdOpen && $('cctvHdAudioBtn')) $('cctvHdAudioBtn').click();
        else if (cctvAudioTarget) stopCctvAudio(true);
        return;
      }
      if (key === 's') {
        ev.preventDefault();
        if (hdOpen && $('cctvHdDownloadBtn')) $('cctvHdDownloadBtn').click();
        else {
          const firstSnap = document.querySelector('[data-cctv-snap="0"]');
          if (firstSnap) firstSnap.click();
        }
        return;
      }
      if (key === 'p') {
        ev.preventDefault();
        if (hdOpen && $('cctvHdPipBtn')) $('cctvHdPipBtn').click();
        else {
          const firstPip = document.querySelector('[data-cctv-pip="0"]');
          if (firstPip) firstPip.click();
        }
      }
    });

    // In-Page Smart 24h Timeline Playback Studio & Bulk Camera Naming Table bindings
    if ($('cctvSmartPbBranch')) {
      $('cctvSmartPbBranch').addEventListener('change', (e) => {
        syncCctvSmartPlaybackDropdowns(e.target.value, 1);
      });
    }
    if ($('cctvSmartPbSearchBtn')) {
      $('cctvSmartPbSearchBtn').addEventListener('click', runSmartTimelinePlaybackSearch);
    }
    if ($('cctvSmartPbInstantPlayBtn')) {
      $('cctvSmartPbInstantPlayBtn').addEventListener('click', () => {
        const dvrId = ($('cctvSmartPbBranch') && $('cctvSmartPbBranch').value) || '';
        const ch = Number(($('cctvSmartPbChannel') && $('cctvSmartPbChannel').value) || 1);
        const dayStr = ($('cctvSmartPbDate') && $('cctvSmartPbDate').value) || toDateInputVal(new Date());
        const fromTime = (($('cctvSmartPbFromTime') && $('cctvSmartPbFromTime').value) || '00:00').slice(0, 5) + ':00';
        const st = `${dayStr} ${fromTime}`;
        const stDate = new Date(st.replace(' ', 'T'));
        const etDate = new Date(stDate.getTime() + 60000);
        const et = toDahuaDateTimeStr(toLocalDatetimeInputVal(etDate));
        playSmartTimelineClip(dvrId, ch, st, et, -1);
      });
    }
    if ($('cctvSmartPbDownloadBtn')) {
      $('cctvSmartPbDownloadBtn').addEventListener('click', async () => {
        if (!cctvSmartPbCurrentClip) return;
        const c = cctvSmartPbCurrentClip;
        toast('⏳ جاري تنزيل ملف الفيديو المسجل (MP4)...');
        if (isNativeTauriOrigin) {
          const dlRes = await callCctvApi('cctvAction', 'cctv_action', {
            action: 'download_clip_local',
            payload: { dvr_id: c.dvrId, channel: Number(c.ch || 1), start_time: c.startTime, end_time: c.endTime },
          });
          if (dlRes && (dlRes.ok || dlRes.success)) {
            toast('✅ تم حفظ مقطع الفيديو في التنزيلات وفتح المجلد');
          } else {
            toast((dlRes && dlRes.error) || 'تعذر سحب المقطع', 'error');
          }
        } else {
          window.open(buildCctvClipUrl(c.dvrId, c.ch, c.startTime, c.endTime) + '&download=1', '_blank');
        }
      });
    }
    if ($('cctvSmartPbSnapBtn')) {
      $('cctvSmartPbSnapBtn').addEventListener('click', async () => {
        const pbVid = $('cctvSmartPbVideo');
        if (!pbVid || pbVid.style.display === 'none' || pbVid.readyState < 2) {
          toast('شغّل مقطع التسجيل أولاً لأخذ لقطة صورة منه', 'error');
          return;
        }
        const snapUrl = captureVideoElementDataUrl(pbVid, null);
        const c = cctvSmartPbCurrentClip;
        const fname = 'Dahua_Playback_' + ((c && c.branchName) || 'DVR') + '_CH' + ((c && c.ch) || 1) + '_' + Date.now() + '.jpg';
        await downloadCctvSnapshotUrl(snapUrl, fname);
      });
    }
    if ($('cctvNamingBranchSelect')) {
      $('cctvNamingBranchSelect').addEventListener('change', (e) => {
        renderCctvBulkNamingTable(e.target.value);
      });
    }
    if ($('cctvSaveBulkNamesBtn')) {
      $('cctvSaveBulkNamesBtn').addEventListener('click', saveCctvBulkChannelNames);
    }
    if ($('cctvNamingPullFromDvrBtn')) {
      $('cctvNamingPullFromDvrBtn').addEventListener('click', async () => {
        const sel = $('cctvNamingBranchSelect');
        const id = sel && sel.value;
        if (!id) return;
        const btn = $('cctvNamingPullFromDvrBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '⏳ جاري السحب...';
        try {
          const res = await callCctvApi('cctvAction', 'cctv_action', { action: 'pull_names', payload: { dvr_id: id } });
          if (res && res.ok) {
            if (Array.isArray(res.dvrs)) cctvDvrs = res.dvrs;
            renderCctvBulkNamingTable(id);
            renderCctvSavedList();
            toast(res.message || '✓ تم سحب أسماء الكاميرات من الـ DVR بنجاح');
          } else {
            toast((res && res.error) || 'تعذر سحب الأسماء من الـ DVR', 'error');
          }
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }
  })();

  /* ==========================================================================
     Biometrics & Attendance Center (ZKTeco Port 4370 + Hikvision ISAPI)
     ========================================================================== */
  let bioDevices = [];
  let bioLogs = [];
  let bioSummary = { total_devices: 0, online_devices: 0, offline_devices: 0, total_logs: 0, today_logs: 0 };
  let bioPollTimer = null;

  async function callBiometricsApi(action, payload) {
    const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
    const baseOrigin = resolveCctvRelayOrigin();
    const directUrl = (baseOrigin || '') + '/api/biometrics/action';
    if (tok && (location.port === '8790' || location.hostname === '127.0.0.1' || location.hostname === 'localhost' || !isNativeTauriOrigin)) {
      try {
        const resp = await fetch(directUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': 'Bearer ' + tok,
          },
          body: JSON.stringify({ action, payload: payload || {} }),
        });
        if (resp && resp.ok) {
          return await resp.json();
        }
      } catch (_) {}
    }
    if (api && typeof api.biometricsAction === 'function') {
      return api.biometricsAction(action, payload || {});
    }
    const headers = { 'Content-Type': 'application/json' };
    if (tok) headers['Authorization'] = 'Bearer ' + tok;
    const resp = await fetch('/api/rpc', {
      method: 'POST',
      headers,
      body: JSON.stringify({ cmd: 'biometrics_action', args: { action, payload: payload || {} } }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data.result;
  }

  function showBioBanner(msg, isError) {
    const el = $('bioActionStatusBanner');
    if (!el) return;
    if (!msg) {
      el.style.display = 'none';
      return;
    }
    el.style.display = 'block';
    el.style.background = isError ? 'rgba(239,68,68,0.12)' : 'rgba(16,185,129,0.12)';
    el.style.border = isError ? '1px solid rgba(239,68,68,0.35)' : '1px solid rgba(16,185,129,0.35)';
    el.style.color = isError ? '#ef4444' : '#10b981';
    el.textContent = msg;
  }

  function updateBiometricsKpis() {
    const total = Number(bioSummary.total_devices || bioDevices.length || 0);
    const online = Number(bioSummary.online_devices != null ? bioSummary.online_devices : bioDevices.filter((d) => d.online).length);
    const offline = Math.max(0, total - online);
    const totalLogs = Number(bioSummary.total_logs != null ? bioSummary.total_logs : bioLogs.length);
    const todayLogs = Number(bioSummary.today_logs || 0);

    if ($('bioKpiTotalDevices')) $('bioKpiTotalDevices').textContent = String(total);
    if ($('bioKpiOnlineDevices')) $('bioKpiOnlineDevices').textContent = String(online);
    if ($('bioKpiOfflineDevices')) $('bioKpiOfflineDevices').textContent = String(offline);
    if ($('bioKpiTotalLogs')) $('bioKpiTotalLogs').textContent = String(totalLogs);
    if ($('bioKpiTodayLogsBadge')) $('bioKpiTodayLogsBadge').textContent = 'اليوم: ' + todayLogs;
    if ($('navBiometricsCount')) {
      $('navBiometricsCount').textContent = total > 0 ? (online + '/' + total) : '0';
      $('navBiometricsCount').style.background = offline > 0 ? 'rgba(239,68,68,0.18)' : '';
      $('navBiometricsCount').style.color = offline > 0 ? '#ef4444' : '';
    }
  }

  function syncBioLogDeviceFilter() {
    const sel = $('bioLogDeviceFilter');
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = '<option value="">كل ماكينات البصمة (' + bioDevices.length + ')</option>' +
      bioDevices.map((d) => '<option value="' + esc(d.id) + '">' + esc(d.name) + (d.branch ? (' — ' + esc(d.branch)) : '') + '</option>').join('');
    if (prev && bioDevices.some((d) => d.id === prev)) {
      sel.value = prev;
    }
  }

  function renderBiometricsDevices() {
    const grid = $('bioDevicesGrid');
    if (!grid) return;
    if (!bioDevices.length) {
      grid.innerHTML = '<div class="empty" style="grid-column:1/-1;">لا توجد ماكينات بصمة مضافة بعد — اضغط «➕ إضافة ماكينة بصمة (ZK / Hikvision)» أو «🔎 كشف تلقائي لأجهزة البصمة على الشبكة»</div>';
      return;
    }
    const isViewer = String(currentAdminRole || '').toLowerCase() === 'viewer';
    grid.innerHTML = bioDevices.map((d) => {
      const isOnline = Boolean(d.online);
      const vBadge = d.vendor === 'hikvision'
        ? '<span class="badge blue mono">Hikvision ISAPI</span>'
        : '<span class="badge violet mono">ZKTeco 4370</span>';
      const statusBadge = isOnline
        ? '<span class="badge green">🟢 متصل (' + Number(d.latency_ms || 1) + 'ms)</span>'
        : '<span class="badge red">🔴 غير متصل / مفصول</span>';
      const lastSeenStr = d.last_seen
        ? new Date(d.last_seen).toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
        : 'لم يتصل بعد';
      const lastPullStr = d.last_pull_at
        ? new Date(d.last_pull_at).toLocaleString('ar-EG', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
        : 'لم يُسحب بعد';
      const borderCol = isOnline ? 'rgba(16,185,129,0.38)' : 'rgba(239,68,68,0.45)';
      return (
        '<div class="card" style="margin-bottom:0;padding:14px;border:1.5px solid ' + borderCol + ';display:flex;flex-direction:column;justify-content:space-between;gap:10px;">' +
          '<div>' +
            '<div style="display:flex;align-items:flex-start;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px;">' +
              '<div>' +
                '<div style="font-weight:900;font-size:15px;">👆 ' + esc(d.name) + '</div>' +
                '<div class="hint" style="margin-top:2px;">🏢 ' + esc(d.branch || 'المقر الرئيسي') + '</div>' +
              '</div>' +
              '<div style="display:flex;gap:5px;flex-wrap:wrap;align-items:center;">' +
                statusBadge +
                vBadge +
              '</div>' +
            '</div>' +
            '<div style="display:grid;grid-template-columns:repeat(2,1fr);gap:6px;padding:9px 11px;border-radius:10px;background:var(--surface-2);border:1px solid var(--border);font-size:12px;">' +
              '<div><span style="color:var(--muted);">عنوان الـ IP:</span> <b class="mono" dir="ltr">' + esc(d.ip) + ':' + Number(d.port || 4370) + '</b></div>' +
              '<div><span style="color:var(--muted);">الرقم التسلسلي:</span> <b class="mono" dir="ltr">' + esc(d.serial_number || '—') + '</b></div>' +
              '<div><span style="color:var(--muted);">الطراز:</span> <b class="mono" dir="ltr">' + esc(d.device_model || (d.vendor === 'hikvision' ? 'Hikvision' : 'ZKTeco')) + '</b></div>' +
              '<div><span style="color:var(--muted);">آخر ظهور:</span> <b>' + esc(lastSeenStr) + '</b></div>' +
              '<div><span style="color:var(--muted);">البصمات المسحوبة:</span> <b class="mono" style="color:#8b5cf6;">' + Number(d.last_pull_count || 0) + '</b></div>' +
              '<div><span style="color:var(--muted);">آخر سحب:</span> <b>' + esc(lastPullStr) + '</b></div>' +
            '</div>' +
            (!isOnline && d.last_error
              ? '<div style="margin-top:7px;padding:6px 9px;border-radius:8px;background:rgba(239,68,68,0.1);color:#ef4444;font-size:11.5px;font-weight:700;">⚠️ السبب: ' + esc(d.last_error) + '</div>'
              : '') +
          '</div>' +
          '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px;padding-top:8px;border-top:1px solid var(--border);">' +
            '<div style="display:flex;gap:6px;flex-wrap:wrap;">' +
              '<button type="button" class="btn btn-primary btn-sm" data-bio-pull="' + esc(d.id) + '" style="background:linear-gradient(135deg,#059669,#10b981);border:none;">📥 سحب البصمات</button>' +
              '<button type="button" class="btn btn-ghost btn-sm" data-bio-probe="' + esc(d.id) + '">🔌 فحص</button>' +
            '</div>' +
            (!isViewer
              ? '<div style="display:flex;gap:5px;">' +
                  '<button type="button" class="btn btn-ghost btn-sm" data-bio-edit="' + esc(d.id) + '" title="تعديل بيانات الماكينة">✏️</button>' +
                  '<button type="button" class="btn btn-ghost btn-sm" data-bio-del="' + esc(d.id) + '" style="color:var(--danger);" title="حذف الماكينة">🗑</button>' +
                '</div>'
              : '') +
          '</div>' +
        '</div>'
      );
    }).join('');
  }

  function formatBioPunchType(t) {
    const s = String(t || '');
    if (s === 'check_in') return '<span class="badge green">🟢 حضور</span>';
    if (s === 'check_out') return '<span class="badge gold">🟡 انصراف</span>';
    if (s === 'break_out') return '<span class="badge gray">خروج راحة</span>';
    if (s === 'break_in') return '<span class="badge blue">عودة راحة</span>';
    if (s === 'overtime_in') return '<span class="badge violet">إضافي حضور</span>';
    if (s === 'overtime_out') return '<span class="badge violet">إضافي انصراف</span>';
    return '<span class="badge blue">' + esc(s || 'بصمة') + '</span>';
  }

  function formatBioVerifyMode(m) {
    const s = String(m || '');
    if (s === 'fingerprint') return '👆 بصمة إصبع';
    if (s === 'face') return '😊 بصمة وجه';
    if (s === 'card') return '💳 كارت ذكي';
    if (s === 'password') return '🔢 كود سري';
    return esc(s || '👆 بصمة');
  }

  function renderBiometricsLogs() {
    const tbody = $('bioLogsTableBody');
    if (!tbody) return;
    const devFilter = ($('bioLogDeviceFilter') && $('bioLogDeviceFilter').value) || '';
    const q = (($('bioLogSearchInput') && $('bioLogSearchInput').value) || '').trim().toLowerCase();

    const filtered = bioLogs.filter((r) => {
      if (devFilter && r.device_id !== devFilter) return false;
      if (q) {
        const hay = `${r.employee_id || ''} ${r.employee_name || ''} ${r.branch || ''} ${r.device_name || ''} ${r.punch_time || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty">لا توجد حركات بصمة مطابقة للبحث الحالي</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.slice(0, 350).map((r) => {
      const vBadge = r.vendor === 'hikvision'
        ? '<span class="badge blue mono">Hikvision</span>'
        : '<span class="badge violet mono">ZKTeco</span>';
      return (
        '<tr>' +
          '<td class="mono" style="font-weight:800;">' + esc(r.employee_id) + '</td>' +
          '<td style="font-weight:700;">' + esc(r.employee_name || ('موظف #' + r.employee_id)) + '</td>' +
          '<td>' + esc(r.branch || '—') + '</td>' +
          '<td>' + esc(r.device_name || '—') + '</td>' +
          '<td>' + vBadge + '</td>' +
          '<td class="mono" dir="ltr" style="font-weight:700;">' + esc(r.punch_time) + '</td>' +
          '<td>' + formatBioPunchType(r.punch_type) + '</td>' +
          '<td>' + formatBioVerifyMode(r.verify_mode) + '</td>' +
        '</tr>'
      );
    }).join('');
  }

  let quickZoneTarget = null; // { dvrId, channel }
  function openQuickZoneClassifier(rawKey) {
    if (isScopedBranchRole() || String(currentAdminRole || '').toLowerCase() === 'viewer') return;
    const sep = String(rawKey || '').lastIndexOf(':');
    if (sep <= 0) return;
    const dvrId = rawKey.slice(0, sep);
    const ch = Number(rawKey.slice(sep + 1) || 1);
    const dvr = cctvDvrs.find((x) => x.id === dvrId);
    if (!dvr) return;
    quickZoneTarget = { dvrId, channel: ch };
    const curName = (dvr.channel_names && dvr.channel_names[String(ch)]) || '';
    if ($('cctvQuickZoneTitle')) {
      $('cctvQuickZoneTitle').textContent = '🏷️ تصنيف كاميرا ' + ch + ' — ' + (dvr.name || dvrId);
    }
    if ($('cctvQuickZoneCustomInput')) {
      $('cctvQuickZoneCustomInput').value = curName;
    }
    if ($('cctvQuickZoneModal')) {
      $('cctvQuickZoneModal').classList.add('show');
    }
  }

  async function saveQuickZoneTitle(newTitle) {
    if (!quickZoneTarget) return;
    try {
      const res = await callCctvApi('cctvAction', 'cctv_action', {
        action: 'save_channel_meta',
        payload: { dvr_id: quickZoneTarget.dvrId, channel: quickZoneTarget.channel, title: String(newTitle || '').trim() },
      });
      if (res && res.ok) {
        cctvDvrs = res.dvrs || cctvDvrs;
        if ($('cctvQuickZoneModal')) $('cctvQuickZoneModal').classList.remove('show');
        renderCctvWall();
        renderCctvVmsTreeSidebar();
        toast(newTitle ? ('✓ تمت إضافة الكاميرا إلى «' + newTitle + '» بنجاح') : '✓ تم مسح تصنيف الكاميرا');
      } else {
        toast((res && res.error) || 'تعذر حفظ التصنيف', 'error');
      }
    } catch (e) {
      toast('خطأ: ' + (e.message || e), 'error');
    }
  }

  if ($('cctvQuickZoneCloseBtn')) {
    $('cctvQuickZoneCloseBtn').addEventListener('click', () => {
      if ($('cctvQuickZoneModal')) $('cctvQuickZoneModal').classList.remove('show');
    });
  }
  if ($('cctvQuickZoneSaveBtn')) {
    $('cctvQuickZoneSaveBtn').addEventListener('click', () => {
      const v = ($('cctvQuickZoneCustomInput') && $('cctvQuickZoneCustomInput').value) || '';
      saveQuickZoneTitle(v);
    });
  }
  if ($('cctvQuickZoneClearTagBtn')) {
    $('cctvQuickZoneClearTagBtn').addEventListener('click', () => saveQuickZoneTitle(''));
  }
  document.addEventListener('click', (ev) => {
    const pick = ev.target.closest('[data-quick-zone-pick]');
    if (!pick) return;
    const tagVal = pick.getAttribute('data-quick-zone-pick') || '';
    if ($('cctvQuickZoneCustomInput')) $('cctvQuickZoneCustomInput').value = tagVal;
    saveQuickZoneTitle(tagVal);
  });

  let bioAutoPullSettings = { auto_pull_enabled: true, interval_hours: 3, last_auto_pull_at: 0, next_auto_pull_at: 0 };

  function syncBioAutoPull3hUi(settings) {
    if (settings && typeof settings === 'object') {
      bioAutoPullSettings = { ...bioAutoPullSettings, ...settings };
    }
    const btn = $('bioAutoPull3hToggleBtn');
    const txt = $('bioAutoPull3hStateTxt');
    const pill = $('bioAutoPull3hSwitchPill');
    const knob = $('bioAutoPull3hSwitchKnob');
    if (!btn) return;
    const on = Boolean(bioAutoPullSettings.auto_pull_enabled);
    btn.style.borderColor = on ? 'rgba(16,185,129,0.55)' : 'rgba(148,163,184,0.32)';
    btn.style.background = on ? 'rgba(16,185,129,0.14)' : 'rgba(148,163,184,0.08)';
    if (txt) {
      txt.textContent = on ? 'مفعّل 🟢' : 'متوقف ⚪';
      txt.style.color = on ? '#34d399' : 'var(--muted)';
    }
    if (pill) pill.style.background = on ? '#10b981' : 'rgba(148,163,184,0.45)';
    if (knob) knob.style.left = on ? '18px' : '2px';
    if (bioAutoPullSettings.next_auto_pull_at && on) {
      const nxt = new Date(Number(bioAutoPullSettings.next_auto_pull_at)).toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' });
      btn.title = 'السحب التلقائي كل 3 ساعات مفعّل — السحبة القادمة الساعة ' + nxt + ' (اضغط للإيقاف)';
    } else {
      btn.title = on ? 'السحب التلقائي كل 3 ساعات مفعّل (اضغط للإيقاف)' : 'السحب التلقائي متوقف (اضغط للتشغيل كل 3 ساعات)';
    }
  }

  async function loadBiometricsOverview(silent) {
    try {
      const devId = ($('bioLogDeviceFilter') && $('bioLogDeviceFilter').value) || '';
      const q = (($('bioLogSearchInput') && $('bioLogSearchInput').value) || '').trim();
      const res = await callBiometricsApi('overview', { device_id: devId, search: q, limit: 350 });
      if (res && res.ok) {
        bioDevices = Array.isArray(res.devices) ? res.devices : [];
        bioLogs = Array.isArray(res.logs) ? res.logs : [];
        if (res.summary) bioSummary = res.summary;
        if (res.settings) syncBioAutoPull3hUi(res.settings);
        updateBiometricsKpis();
        syncBioLogDeviceFilter();
        renderBiometricsDevices();
        renderBiometricsLogs();
      }
    } catch (e) {
      if (!silent) toast('تعذر تحميل بيانات أجهزة البصمة: ' + (e.message || e), 'error');
    }
  }

  function openBiometricsView() {
    loadBiometricsOverview(false);
    if (bioPollTimer) clearInterval(bioPollTimer);
    bioPollTimer = setInterval(() => {
      if (!document.hidden && $('view-biometrics') && $('view-biometrics').classList.contains('active')) {
        loadBiometricsOverview(true);
      }
    }, 15000);
  }

  function stopBiometricsPoll() {
    if (bioPollTimer) {
      clearInterval(bioPollTimer);
      bioPollTimer = null;
    }
  }

  function syncBioVendorFormFields() {
    const vendor = ($('bioVendorSelect') && $('bioVendorSelect').value) || 'zk';
    const isHik = vendor === 'hikvision';
    if ($('bioHikvisionAuthRow')) {
      $('bioHikvisionAuthRow').style.display = isHik ? 'grid' : 'none';
    }
    if ($('bioZkCommKeyWrap')) {
      $('bioZkCommKeyWrap').style.display = isHik ? 'none' : '';
    }
    if ($('bioPortInput')) {
      const curPort = Number($('bioPortInput').value || 0);
      if (isHik && (curPort === 4370 || !curPort)) $('bioPortInput').value = '80';
      if (!isHik && (curPort === 80 || !curPort)) $('bioPortInput').value = '4370';
    }
  }

  function resetBioForm() {
    if ($('bioEditIdInput')) $('bioEditIdInput').value = '';
    if ($('bioNameInput')) $('bioNameInput').value = '';
    if ($('bioBranchInput')) $('bioBranchInput').value = '';
    if ($('bioVendorSelect')) $('bioVendorSelect').value = 'zk';
    if ($('bioIpInput')) $('bioIpInput').value = '';
    if ($('bioPortInput')) $('bioPortInput').value = '4370';
    if ($('bioCommKeyInput')) $('bioCommKeyInput').value = '0';
    if ($('bioUserInput')) $('bioUserInput').value = 'admin';
    if ($('bioPassInput')) $('bioPassInput').value = '';
    if ($('bioFormTitle')) $('bioFormTitle').textContent = '➕ إضافة ماكينة بصمة جديدة على الشبكة المحلية (ZKTeco / Hikvision)';
    if ($('bioTestResultBanner')) $('bioTestResultBanner').style.display = 'none';
    syncBioVendorFormFields();
  }

  (function bindBiometricsEvents() {
    if ($('bioVendorSelect')) {
      $('bioVendorSelect').addEventListener('change', syncBioVendorFormFields);
    }
    if ($('bioManageToggleBtn')) {
      $('bioManageToggleBtn').addEventListener('click', () => {
        const panel = $('bioManagePanel');
        if (!panel) return;
        const open = panel.style.display === 'none';
        panel.style.display = open ? 'block' : 'none';
        if (open) {
          resetBioForm();
          if ($('bioNameInput')) $('bioNameInput').focus();
        }
      });
    }
    if ($('bioCloseManageBtn')) {
      $('bioCloseManageBtn').addEventListener('click', () => {
        if ($('bioManagePanel')) $('bioManagePanel').style.display = 'none';
      });
    }
    if ($('bioAutoPull3hToggleBtn')) {
      $('bioAutoPull3hToggleBtn').addEventListener('click', async () => {
        const nextState = !Boolean(bioAutoPullSettings.auto_pull_enabled);
        try {
          const r = await callBiometricsApi('set_auto_pull', { enabled: nextState, run_now: nextState });
          if (r && r.ok && r.settings) {
            syncBioAutoPull3hUi(r.settings);
            toast(nextState ? '✅ تم تشغيل السحب التلقائي للبصمات كل 3 ساعات' : '⏸ تم إيقاف السحب التلقائي للبصمات');
          } else {
            toast((r && r.error) || 'تعذر تغيير حالة السحب التلقائي', 'error');
          }
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        }
      });
    }
    if ($('bioResetFormBtn')) {
      $('bioResetFormBtn').addEventListener('click', resetBioForm);
    }

    if ($('bioTestConnBtn')) {
      $('bioTestConnBtn').addEventListener('click', async () => {
        const btn = $('bioTestConnBtn');
        const banner = $('bioTestResultBanner');
        const payload = {
          id: ($('bioEditIdInput') && $('bioEditIdInput').value) || '',
          name: ($('bioNameInput') && $('bioNameInput').value.trim()) || 'ماكينة بصمة',
          branch: ($('bioBranchInput') && $('bioBranchInput').value.trim()) || '',
          vendor: ($('bioVendorSelect') && $('bioVendorSelect').value) || 'zk',
          ip: ($('bioIpInput') && $('bioIpInput').value.trim()) || '',
          port: Number(($('bioPortInput') && $('bioPortInput').value) || 4370),
          comm_key: ($('bioCommKeyInput') && $('bioCommKeyInput').value.trim()) || '0',
          username: ($('bioUserInput') && $('bioUserInput').value.trim()) || 'admin',
          password: ($('bioPassInput') && $('bioPassInput').value) || '',
        };
        if (!payload.ip) {
          toast('يرجى إدخال عنوان الـ IP الداخلي لماكينة البصمة', 'error');
          return;
        }
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري فحص الاتصال...';
        if (banner) {
          banner.style.display = 'block';
          banner.style.background = 'rgba(59,130,246,0.12)';
          banner.style.border = '1px solid rgba(59,130,246,0.35)';
          banner.style.color = '#38bdf8';
          banner.textContent = '⏳ جاري الاتصال بالماكينة على ' + payload.ip + ':' + payload.port + ' ...';
        }
        try {
          const res = await callBiometricsApi('test_device', payload);
          if (res && res.ok) {
            if (banner) {
              banner.style.background = 'rgba(16,185,129,0.14)';
              banner.style.border = '1px solid rgba(16,185,129,0.4)';
              banner.style.color = '#10b981';
              banner.textContent = '✅ متصلة بنجاح (' + Number(res.latency_ms || 1) + 'ms) · الطراز: ' + (res.device_model || payload.vendor.toUpperCase()) + (res.serial_number ? (' · S/N: ' + res.serial_number) : '');
            }
            toast('✅ ماكينة البصمة متصلة وتستجيب بنجاح');
          } else {
            if (banner) {
              banner.style.background = 'rgba(239,68,68,0.14)';
              banner.style.border = '1px solid rgba(239,68,68,0.4)';
              banner.style.color = '#ef4444';
              banner.textContent = '❌ تعذر الاتصال: ' + ((res && res.error) || 'تأكد من عنوان الـ IP والبورت وأن الماكينة تعمل على الشبكة');
            }
            toast((res && res.error) || 'تعذر الاتصال بماكينة البصمة', 'error');
          }
        } catch (err) {
          if (banner) {
            banner.style.background = 'rgba(239,68,68,0.14)';
            banner.style.color = '#ef4444';
            banner.textContent = '❌ خطأ: ' + (err.message || err);
          }
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    if ($('bioSaveDeviceBtn')) {
      $('bioSaveDeviceBtn').addEventListener('click', async () => {
        const btn = $('bioSaveDeviceBtn');
        const payload = {
          id: ($('bioEditIdInput') && $('bioEditIdInput').value) || '',
          name: ($('bioNameInput') && $('bioNameInput').value.trim()) || '',
          branch: ($('bioBranchInput') && $('bioBranchInput').value.trim()) || '',
          vendor: ($('bioVendorSelect') && $('bioVendorSelect').value) || 'zk',
          ip: ($('bioIpInput') && $('bioIpInput').value.trim()) || '',
          port: Number(($('bioPortInput') && $('bioPortInput').value) || 4370),
          comm_key: ($('bioCommKeyInput') && $('bioCommKeyInput').value.trim()) || '0',
          username: ($('bioUserInput') && $('bioUserInput').value.trim()) || 'admin',
          password: ($('bioPassInput') && $('bioPassInput').value) || '',
          enabled: true,
        };
        if (!payload.ip) {
          toast('يرجى إدخال عنوان الـ IP لماكينة البصمة', 'error');
          return;
        }
        if (!payload.name) {
          payload.name = (payload.vendor === 'hikvision' ? 'بصمة Hikvision ' : 'بصمة ZKTeco ') + payload.ip;
        }
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري الحفظ والفحص...';
        try {
          const res = await callBiometricsApi('save_device', payload);
          if (res && res.ok) {
            bioDevices = Array.isArray(res.devices) ? res.devices : bioDevices;
            if (res.summary) bioSummary = res.summary;
            updateBiometricsKpis();
            syncBioLogDeviceFilter();
            renderBiometricsDevices();
            if ($('bioManagePanel')) $('bioManagePanel').style.display = 'none';
            resetBioForm();
            toast('✓ تم حفظ ماكينة البصمة وفحص اتصالها على الشبكة');
          } else {
            toast((res && res.error) || 'فشل حفظ ماكينة البصمة', 'error');
          }
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    if ($('bioProbeAllBtn')) {
      $('bioProbeAllBtn').addEventListener('click', async () => {
        const btn = $('bioProbeAllBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري الفحص...';
        showBioBanner('⏳ جاري فحص حالة اتصال جميع ماكينات البصمة على الشبكة المحلية...', false);
        try {
          const res = await callBiometricsApi('probe_all', {});
          if (res && res.ok) {
            bioDevices = Array.isArray(res.devices) ? res.devices : bioDevices;
            if (res.summary) bioSummary = res.summary;
            updateBiometricsKpis();
            renderBiometricsDevices();
            const onCount = bioDevices.filter((d) => d.online).length;
            showBioBanner('✅ اكتمل الفحص اللحظي: ' + onCount + ' متصل من إجمالي ' + bioDevices.length + ' ماكينة بصمة', false);
            toast('✓ تم تحديث حالة اتصال ماكينات البصمة');
          } else {
            showBioBanner((res && res.error) || 'تعذر فحص الأجهزة', true);
          }
        } catch (err) {
          showBioBanner('خطأ: ' + (err.message || err), true);
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    if ($('bioPullAllBtn')) {
      $('bioPullAllBtn').addEventListener('click', async () => {
        const btn = $('bioPullAllBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري سحب البصمات...';
        showBioBanner('⏳ جاري الاتصال بماكينات البصمة وسحب سجلات الحضور والانصراف...', false);
        try {
          const res = await callBiometricsApi('pull_logs', {});
          if (res && res.ok) {
            if (Array.isArray(res.devices)) bioDevices = res.devices;
            if (Array.isArray(res.logs)) bioLogs = res.logs;
            if (res.summary) bioSummary = res.summary;
            updateBiometricsKpis();
            renderBiometricsDevices();
            renderBiometricsLogs();
            const msg = '✅ اكتمل سحب البصمات: إجمالي الحركات المقروءة (' + Number(res.total_pulled || 0) + ') · حركات جديدة تمت إضافتها للسيرفر (' + Number(res.total_inserted || 0) + ')';
            showBioBanner(msg, false);
            toast(msg);
          } else {
            showBioBanner((res && res.error) || 'تعذر سحب البصمات', true);
            toast((res && res.error) || 'تعذر سحب البصمات', 'error');
          }
        } catch (err) {
          showBioBanner('خطأ أثناء سحب البصمات: ' + (err.message || err), true);
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    if ($('bioAutoScanLanBtn')) {
      $('bioAutoScanLanBtn').addEventListener('click', async () => {
        const btn = $('bioAutoScanLanBtn');
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> جاري مسح الشبكة...';
        showBioBanner('🔎 جاري البحث التلقائي في الشبكة المحلية عن ماكينات بصمة ZKTeco (منفذ 4370)...', false);
        try {
          const res = await callBiometricsApi('scan_lan', {});
          if (res && res.ok && Array.isArray(res.found)) {
            if (!res.found.length) {
              showBioBanner('ℹ️ لم يتم العثور تلقائياً على ماكينات ZKTeco على المنفذ 4370 في نفس النطاق — يمكنك إضافة الـ IP يدوياً (سواء ZK أو Hikvision).', false);
            } else {
              const ips = res.found.map((x) => x.ip + ':' + x.port).join(' ، ');
              showBioBanner('✅ تم اكتشاف (' + res.found.length + ') ماكينة بصمة على الشبكة: ' + ips + ' — تم ملء أول جهاز في نموذج الإضافة.', false);
              if ($('bioManagePanel')) $('bioManagePanel').style.display = 'block';
              resetBioForm();
              if ($('bioIpInput')) $('bioIpInput').value = res.found[0].ip;
              if ($('bioPortInput')) $('bioPortInput').value = String(res.found[0].port || 4370);
              if ($('bioNameInput')) $('bioNameInput').value = 'ماكينة بصمة ' + res.found[0].ip;
            }
          } else {
            showBioBanner((res && res.error) || 'تعذر فحص الشبكة', true);
          }
        } catch (err) {
          showBioBanner('خطأ: ' + (err.message || err), true);
        } finally {
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    }

    if ($('bioExportCsvBtn')) {
      $('bioExportCsvBtn').addEventListener('click', async () => {
        const devId = ($('bioLogDeviceFilter') && $('bioLogDeviceFilter').value) || '';
        const q = (($('bioLogSearchInput') && $('bioLogSearchInput').value) || '').trim();
        const filtered = bioLogs.filter((r) => {
          if (devId && r.device_id !== devId) return false;
          if (q) {
            const hay = `${r.employee_id || ''} ${r.employee_name || ''} ${r.branch || ''} ${r.device_name || ''} ${r.punch_time || ''}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        });
        if (!filtered.length) {
          toast('لا توجد حركات بصمة حالياً لتصديرها', 'error');
          return;
        }
        const rows = [
          ['كود الموظف', 'اسم الموظف', 'الفرع / القسم', 'ماكينة البصمة', 'النوع', 'وقت البصمة', 'نوع الحركة', 'طريقة التحقق'].map(csvCell).join(','),
        ];
        filtered.forEach((r) => {
          rows.push([
            r.employee_id,
            r.employee_name || ('موظف #' + r.employee_id),
            r.branch || '—',
            r.device_name || '—',
            r.vendor === 'hikvision' ? 'Hikvision' : 'ZKTeco',
            r.punch_time,
            r.punch_type === 'check_out' ? 'انصراف' : 'حضور',
            r.verify_mode || 'fingerprint',
          ].map(csvCell).join(','));
        });
        await saveDownloadText(rows.join('\r\n'), 'Biometrics_Attendance_' + new Date().toISOString().slice(0, 10) + '.csv', 'text/csv;charset=utf-8');
      });
    }

    if ($('bioLogDeviceFilter')) {
      $('bioLogDeviceFilter').addEventListener('change', () => loadBiometricsOverview(true));
    }
    if ($('bioLogSearchInput')) {
      $('bioLogSearchInput').addEventListener('input', () => renderBiometricsLogs());
    }
    if ($('bioRefreshLogsBtn')) {
      $('bioRefreshLogsBtn').addEventListener('click', () => loadBiometricsOverview(false));
    }

    document.addEventListener('click', async (e) => {
      const pullBtn = e.target.closest('[data-bio-pull]');
      if (pullBtn) {
        const id = pullBtn.getAttribute('data-bio-pull');
        const dev = bioDevices.find((x) => x.id === id);
        const orig = pullBtn.innerHTML;
        pullBtn.disabled = true;
        pullBtn.innerHTML = '<span class="spinner"></span> جاري السحب...';
        showBioBanner('⏳ جاري سحب حركات البصمة من «' + ((dev && dev.name) || id) + '»...', false);
        try {
          const res = await callBiometricsApi('pull_logs', { id });
          if (res && res.ok) {
            if (Array.isArray(res.devices)) bioDevices = res.devices;
            if (Array.isArray(res.logs)) bioLogs = res.logs;
            if (res.summary) bioSummary = res.summary;
            updateBiometricsKpis();
            renderBiometricsDevices();
            renderBiometricsLogs();
            const firstRes = (Array.isArray(res.results) && res.results[0]) || {};
            if (firstRes.ok === false) {
              showBioBanner('⚠️ تعذر سحب البصمات من «' + ((dev && dev.name) || id) + '»: ' + (firstRes.error || 'غير متصل'), true);
              toast(firstRes.error || 'تعذر السحب من الماكينة', 'error');
            } else {
              const msg = '✅ تم سحب (' + Number(res.total_pulled || 0) + ') حركة بصمة من «' + ((dev && dev.name) || id) + '» (منها ' + Number(res.total_inserted || 0) + ' جديدة)';
              showBioBanner(msg, false);
              toast(msg);
            }
          } else {
            showBioBanner((res && res.error) || 'تعذر سحب البصمات', true);
          }
        } catch (err) {
          showBioBanner('خطأ: ' + (err.message || err), true);
        } finally {
          pullBtn.disabled = false;
          pullBtn.innerHTML = orig;
        }
        return;
      }

      const probeBtn = e.target.closest('[data-bio-probe]');
      if (probeBtn) {
        const id = probeBtn.getAttribute('data-bio-probe');
        const orig = probeBtn.innerHTML;
        probeBtn.disabled = true;
        probeBtn.innerHTML = '...';
        try {
          const res = await callBiometricsApi('probe_one', { id });
          if (res && res.ok) {
            if (Array.isArray(res.devices)) bioDevices = res.devices;
            if (res.summary) bioSummary = res.summary;
            updateBiometricsKpis();
            renderBiometricsDevices();
            const d = res.device;
            if (d && d.online) {
              toast('🟢 «' + d.name + '» متصل (' + d.latency_ms + 'ms)');
            } else {
              toast('🔴 «' + ((d && d.name) || 'الجهاز') + '» غير متصل حالياً', 'error');
            }
          }
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        } finally {
          probeBtn.disabled = false;
          probeBtn.innerHTML = orig;
        }
        return;
      }

      const editBtn = e.target.closest('[data-bio-edit]');
      if (editBtn) {
        const id = editBtn.getAttribute('data-bio-edit');
        const d = bioDevices.find((x) => x.id === id);
        if (!d) return;
        if ($('bioManagePanel')) $('bioManagePanel').style.display = 'block';
        if ($('bioEditIdInput')) $('bioEditIdInput').value = d.id;
        if ($('bioNameInput')) $('bioNameInput').value = d.name || '';
        if ($('bioBranchInput')) $('bioBranchInput').value = d.branch || '';
        if ($('bioVendorSelect')) $('bioVendorSelect').value = d.vendor || 'zk';
        if ($('bioIpInput')) $('bioIpInput').value = d.ip || '';
        if ($('bioPortInput')) $('bioPortInput').value = String(d.port || (d.vendor === 'hikvision' ? 80 : 4370));
        if ($('bioCommKeyInput')) $('bioCommKeyInput').value = d.comm_key || '0';
        if ($('bioUserInput')) $('bioUserInput').value = d.username || 'admin';
        if ($('bioPassInput')) {
          $('bioPassInput').value = '';
          $('bioPassInput').placeholder = d.has_password ? 'محفوظة (اتركها فارغة للإبقاء عليها)' : 'أدخل كلمة المرور';
        }
        if ($('bioFormTitle')) $('bioFormTitle').textContent = '✏️ تعديل بيانات ماكينة البصمة: ' + d.name;
        syncBioVendorFormFields();
        if ($('bioNameInput')) $('bioNameInput').focus();
        return;
      }

      const delBtn = e.target.closest('[data-bio-del]');
      if (delBtn) {
        const id = delBtn.getAttribute('data-bio-del');
        const d = bioDevices.find((x) => x.id === id);
        if (!window.confirm('هل أنت متأكد من حذف ماكينة البصمة «' + ((d && d.name) || id) + '»؟')) return;
        try {
          const res = await callBiometricsApi('delete_device', { id });
          if (res && res.ok) {
            bioDevices = Array.isArray(res.devices) ? res.devices : [];
            if (res.summary) bioSummary = res.summary;
            updateBiometricsKpis();
            syncBioLogDeviceFilter();
            renderBiometricsDevices();
            toast('🗑 تم حذف ماكينة البصمة');
          } else {
            toast((res && res.error) || 'فشل الحذف', 'error');
          }
        } catch (err) {
          toast('خطأ: ' + (err.message || err), 'error');
        }
      }
    });
  })();

  /* ---------- Init ---------- */
  let visibilityHookBound = false;
  async function syncRemoteMyScopeIfNeeded() {
    try {
      const tok = (api && api.getAuthToken && api.getAuthToken()) || authToken || '';
      if (!tok) return;
      const resp = await fetch(resolveAdminScopeRelayOrigin() + '/api/my-scope', {
        headers: { Authorization: 'Bearer ' + tok },
      });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data && data.ok && data.role && data.role !== currentAdminRole) {
        syncSessionIdentity(data.username || currentAdminUser, data.role, tok);
      }
    } catch (_) {}
  }

  async function bootDashboardData() {
    await syncRemoteMyScopeIfNeeded();
    refreshServerConnectionPill(false);
    if (connTimer) clearInterval(connTimer);
    connTimer = setInterval(() => {
      if (!document.hidden) refreshServerConnectionPill(false);
    }, 8000);

    if (isScopedBranchRole()) {
      if (devicesTimer) { clearInterval(devicesTimer); devicesTimer = null; }
      stopRelayTimer();
      stopBlockedAttempts();
      await Promise.all([
        loadCctvDvrs(false),
        loadBiometricsOverview(true),
      ]).catch(() => {});
      const camNav = document.querySelector('.sidebar .nav-item[data-view="cameras"]');
      if (camNav) camNav.click();
      if (window.itkOpenScopedCamerasPortal) window.itkOpenScopedCamerasPortal();
      return;
    }

    await Promise.all([
      loadStatus(),
      loadSites(),
      loadConfig(),
      loadServerInfo(),
      loadDevices(),
      loadRelayConfig(),
    ]);
    /* v565_prewarm_cctv */
    setTimeout(() => { if (!cctvDvrs.length) loadCctvDvrs(false).catch(() => {}); }, 900);

    if (devicesTimer) clearInterval(devicesTimer);
    devicesTimer = setInterval(() => {
      if (!document.hidden && !isScopedBranchRole()) loadDevices();
    }, 4000);

    Promise.all([
      loadRelayDevices(),
      loadKpis(),
      loadAdminUsers(),
      loadWaBotStatus(true),
      loadCctvDvrs(false),
      loadBiometricsOverview(true),
    ]).catch(() => {});

    startBlockedAttempts();
    refreshAdminUpdateUi(false);
    setInterval(() => {
      if (!document.hidden && !isScopedBranchRole()) refreshAdminUpdateUi(false);
    }, 60000);

    if (!visibilityHookBound) {
      visibilityHookBound = true;
      document.addEventListener('visibilitychange', () => {
        if (!document.hidden && isTokenValid(authToken) && !isScopedBranchRole()) {
          refreshServerConnectionPill(false);
          loadDevices();
          if (relayTimer) loadRelayDevices();
        }
      });
    }
  }

  (async () => {
    if (isTokenValid(authToken)) {
      const payload = getTokenPayload(authToken);
      syncSessionIdentity(payload.sub, payload.app_role || payload.role || 'admin', authToken);
      hideLoginModal();
      await bootDashboardData();
    } else {
      syncSessionIdentity('', '', '');
      showLoginModal();
    }
  })();
})();
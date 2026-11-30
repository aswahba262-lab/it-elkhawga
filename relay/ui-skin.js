import fs from 'node:fs';
import path from 'node:path';

const ALLOWED_SKINS = new Set(['classic', 'executive']);

export function createUiSkinManager({ dataDir }) {
  const stateFile = path.join(dataDir, 'ui-skin.json');
  const mirrorTargets = [
    'C:\\Users\\IT APP\\Desktop\\blockwebsite\\web\\ui-skin.json',
    'C:\\Users\\IT APP\\Desktop\\blockwebsite\\final-release\\admin\\web\\ui-skin.json',
  ];

  let current = {
    skin: 'classic',
    updatedBy: 'system',
    updatedAt: 0,
  };

  try {
    if (fs.existsSync(stateFile)) {
      const parsed = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
      if (parsed && ALLOWED_SKINS.has(parsed.skin)) {
        current = {
          skin: parsed.skin,
          updatedBy: String(parsed.updatedBy || 'super'),
          updatedAt: Number(parsed.updatedAt || 0),
        };
      }
    }
  } catch (_) {}

  function persistMirrors() {
    const payload = JSON.stringify({ ok: true, ...current }, null, 2);
    try {
      fs.mkdirSync(dataDir, { recursive: true });
      fs.writeFileSync(stateFile, payload, 'utf8');
    } catch (_) {}
    for (const mp of mirrorTargets) {
      try {
        const dir = path.dirname(mp);
        if (fs.existsSync(dir)) {
          fs.writeFileSync(mp, payload, 'utf8');
        }
      } catch (_) {}
    }
  }

  persistMirrors();

  return {
    get() {
      return { ...current };
    },
    set(nextSkin, actor = 'super') {
      const normalized = String(nextSkin || '').trim().toLowerCase();
      if (!ALLOWED_SKINS.has(normalized)) {
        throw new Error('مظهر غير صالح');
      }
      current = {
        skin: normalized,
        updatedBy: String(actor || 'super'),
        updatedAt: Date.now(),
      };
      persistMirrors();
      return { ...current };
    },
  };
}

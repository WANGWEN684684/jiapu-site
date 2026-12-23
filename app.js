// 王氏家谱·白螺 —— 静态前端口令门
// 流程：先查 7 天本地缓存 → 未过期直接渲染；否则输口令 → 浏览器本地解密 → 渲染。

const ITERATIONS = 150000;
const RETRY_WINDOW = 10 * 60 * 1000;   // 10 分钟限错窗口
const ATTEMPT_LIMIT = 8;               // 窗口内最多错误次数
const SESSION_MS = 7 * 24 * 60 * 60 * 1000; // 7 天免登录
const ENC_URL = 'jiapu.enc';
const CACHE_KEY = 'main-v2';   // 正文更新后递增，使旧本地缓存自动失效

const gate = document.getElementById('gate');
const frame = document.getElementById('frame');
const form = document.getElementById('login-form');
const passwordInput = document.getElementById('password');
const alertBox = document.getElementById('alert');
const submitBtn = document.getElementById('submit-btn');

const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- IndexedDB：7 天缓存解密后的家谱 ----------
function openCache() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('jiapu-cache', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('cache');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function cacheGet() {
  const db = await openCache();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('cache', 'readonly');
    const get = tx.objectStore('cache').get(CACHE_KEY);
    get.onsuccess = () => {
      const row = get.result;
      if (row && row.expiresAt > Date.now()) resolve(row.html);
      else resolve(null);
    };
    get.onerror = () => reject(get.error);
  });
}

async function cacheSet(html) {
  const db = await openCache();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('cache', 'readwrite');
    tx.objectStore('cache').put({ html, expiresAt: Date.now() + SESSION_MS }, CACHE_KEY);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

// ---------- 前端限错 ----------
function getAttempts() {
  try { return JSON.parse(localStorage.getItem('jiapu_attempts')) || { count: 0, until: 0 }; }
  catch { return { count: 0, until: 0 }; }
}

function isLocked() {
  const a = getAttempts();
  return Date.now() < a.until && a.count >= ATTEMPT_LIMIT;
}

function recordFailure() {
  const now = Date.now();
  let a = getAttempts();
  if (!(now < a.until)) a = { count: 0, until: now + RETRY_WINDOW };
  a.count += 1;
  a.until = now + RETRY_WINDOW;
  localStorage.setItem('jiapu_attempts', JSON.stringify(a));
}

function clearAttempts() {
  localStorage.removeItem('jiapu_attempts');
}

// ---------- 解密 ----------
async function deriveKey(password, saltBuf) {
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBuf, iterations: ITERATIONS, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
}

async function unlock(password) {
  const res = await fetch(ENC_URL);
  if (!res.ok) throw new Error('network');
  const buf = await res.arrayBuffer();

  const salt = buf.slice(0, 16);
  const iv = buf.slice(16, 28);
  const data = buf.slice(28);

  const key = await deriveKey(password, salt);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, data);
  return dec.decode(plain);
}

// ---------- 渲染 ----------
function render(html) {
  gate.hidden = true;
  frame.hidden = false;
  frame.srcdoc = html;
}

function showAlert(msg) {
  alertBox.textContent = msg;
  alertBox.hidden = false;
}

function setBusy(busy) {
  submitBtn.disabled = busy;
  passwordInput.disabled = busy;
  submitBtn.textContent = busy ? '验证中…' : '进入家谱';
}

// ---------- 事件 ----------
form.addEventListener('submit', async (e) => {
  e.preventDefault();
  alertBox.hidden = true;

  if (isLocked()) {
    showAlert('尝试次数过多，请稍后再试。');
    return;
  }

  const password = passwordInput.value;
  setBusy(true);
  try {
    const html = await unlock(password);
    clearAttempts();
    await cacheSet(html);
    render(html);
  } catch (err) {
    recordFailure();
    const left = ATTEMPT_LIMIT - getAttempts().count;
    if (isLocked()) showAlert('尝试次数过多，请稍后再试。');
    else showAlert(left > 0 ? `口令不正确，请再试一次（还可试 ${left} 次）。` : '口令不正确，请再试一次。');
    passwordInput.select();
  } finally {
    setBusy(false);
  }
});

// ---------- 启动：优先读本地缓存 ----------
(async function init() {
  try {
    const cached = await cacheGet();
    if (cached) { render(cached); return; }
  } catch (err) {
    // 缓存读取失败则走口令门
  }
  passwordInput.focus();
})();

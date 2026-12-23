// ============================================================
// Tab switching
// ============================================================
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('panel-' + btn.dataset.tab).classList.add('active');
  });
});

// ============================================================
// Pure-JS MD5 (RFC 1321), verified against Python hashlib.md5
// ============================================================
function md5Hex(str) {
  function rotl(x, c) { return (x << c) | (x >>> (32 - c)); }
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296);
  const S = [
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
    5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
    6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
  ];
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const msg = new TextEncoder().encode(str);
  const origLenBits = msg.length * 8;
  let data = Array.from(msg);
  data.push(0x80);
  while (data.length % 64 !== 56) data.push(0);
  const lenLow = origLenBits >>> 0;
  const lenHigh = Math.floor(origLenBits / 4294967296) >>> 0;
  for (let i = 0; i < 4; i++) data.push((lenLow >>> (8*i)) & 0xff);
  for (let i = 0; i < 4; i++) data.push((lenHigh >>> (8*i)) & 0xff);

  for (let chunkStart = 0; chunkStart < data.length; chunkStart += 64) {
    const M = new Uint32Array(16);
    for (let j = 0; j < 16; j++) {
      M[j] = (data[chunkStart + j*4] | (data[chunkStart+j*4+1] << 8) |
              (data[chunkStart+j*4+2] << 16) | (data[chunkStart+j*4+3] << 24)) >>> 0;
    }
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5*i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3*i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7*i) % 16; }
      F = (F + A + K[i] + M[g]) >>> 0;
      A = D; D = C; C = B;
      B = (B + rotl(F, S[i])) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  function toHexLE(n) {
    let out = '';
    for (let i = 0; i < 4; i++) out += ((n >>> (8*i)) & 0xff).toString(16).padStart(2, '0');
    return out;
  }
  return toHexLE(a0) + toHexLE(b0) + toHexLE(c0) + toHexLE(d0);
}

// SHA-256 via the browser's native WebCrypto
async function sha256Hex(str) {
  const buf = new TextEncoder().encode(str);
  const hashBuf = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function getBcryptLib() {
  return window.bcrypt || (window.dcodeIO && window.dcodeIO.bcrypt);
}

// ============================================================
// TAB 1: Strength checker
// ============================================================
const strengthInput = document.getElementById('strength-input');
const checksList = document.getElementById('strength-checks');
const scoreFill = document.getElementById('score-fill');
const ratingText = document.getElementById('rating-text');

function evalStrength(pwd) {
  const checks = [
    ['At least 12 characters', pwd.length >= 12],
    ['Contains an uppercase letter', /[A-Z]/.test(pwd)],
    ['Contains a lowercase letter', /[a-z]/.test(pwd)],
    ['Contains a number', /[0-9]/.test(pwd)],
    ['Contains a special character', /[!-\/:-@\[-`{-~]/.test(pwd)],
  ];
  const score = checks.filter(c => c[1]).length;
  let rating, color;
  if (score <= 2) { rating = 'Weak'; color = 'var(--bad)'; }
  else if (score <= 4) { rating = 'Moderate'; color = 'var(--warn)'; }
  else { rating = 'Strong'; color = 'var(--good)'; }
  return { checks, score, rating, color };
}

function renderStrength() {
  const pwd = strengthInput.value;
  const { checks, score, rating, color } = evalStrength(pwd);
  checksList.innerHTML = checks.map(([desc, ok]) =>
    `<li><span class="dot ${ok ? 'pass' : 'fail'}"></span>${desc}</li>`
  ).join('');
  scoreFill.style.width = (score / 5 * 100) + '%';
  scoreFill.style.background = color;
  ratingText.textContent = `Score: ${score}/5 — ${pwd ? rating : 'No password entered'}`;
  ratingText.style.color = pwd ? color : 'var(--muted)';
}
strengthInput.addEventListener('input', renderStrength);
renderStrength();

// ============================================================
// TAB 2: Hash generator
// ============================================================
const hashInput = document.getElementById('hash-input');
const hashBtn = document.getElementById('hash-btn');
const hashOut = document.getElementById('hash-out');
const hashStatus = document.getElementById('hash-status');

hashBtn.addEventListener('click', async () => {
  const pwd = hashInput.value;
  if (!pwd) { hashStatus.textContent = 'Enter a password first.'; return; }
  hashBtn.disabled = true;
  hashStatus.innerHTML = '<span class="spinner"></span>Hashing...';

  const md5 = md5Hex(pwd);
  const sha = await sha256Hex(pwd);

  document.getElementById('md5-val').textContent = md5;
  document.getElementById('sha-val').textContent = sha;

  const bc = getBcryptLib();
  if (bc) {
    bc.genSalt(10, (err, salt) => {
      bc.hash(pwd, salt, (err2, hash) => {
        document.getElementById('bcrypt-val').textContent = hash;
        hashOut.style.display = 'grid';
        hashStatus.textContent = 'Done. Click Generate again with the same password — MD5/SHA-256 stay identical, bcrypt changes.';
        hashBtn.disabled = false;
      });
    });
  } else {
    document.getElementById('bcrypt-val').textContent = '(bcrypt library failed to load)';
    hashOut.style.display = 'grid';
    hashStatus.textContent = 'MD5/SHA-256 generated; bcrypt library did not load.';
    hashBtn.disabled = false;
  }
});

// ============================================================
// TAB 3: Brute-force demo
// ============================================================
const bruteSelect = document.getElementById('brute-select');
const bruteCustomWrap = document.getElementById('brute-custom-wrap');
const bruteCustom = document.getElementById('brute-custom');
const bruteBtn = document.getElementById('brute-btn');
const bruteResetBtn = document.getElementById('brute-reset');
const bruteProgress = document.getElementById('brute-progress');
const bruteTable = document.getElementById('brute-table');
const bruteTbody = document.getElementById('brute-tbody');
const bruteLegend = document.getElementById('brute-legend');

bruteSelect.addEventListener('change', () => {
  bruteCustomWrap.style.display = bruteSelect.value === 'custom' ? 'block' : 'none';
});

function* candidateGenerator(maxLength, charset) {
  for (let length = 1; length <= maxLength; length++) {
    const total = Math.pow(charset.length, length);
    for (let idx = 0; idx < total; idx++) {
      let n = idx, combo = '';
      for (let k = 0; k < length; k++) {
        combo = charset[n % charset.length] + combo;
        n = Math.floor(n / charset.length);
      }
      yield combo;
    }
  }
}

function bruteForceFast(targetHash, maxLength, charset, hashFn) {
  const start = performance.now();
  let attempts = 0;
  for (const candidate of candidateGenerator(maxLength, charset)) {
    attempts++;
    if (hashFn(candidate) === targetHash) {
      return { found: candidate, attempts, time: performance.now() - start };
    }
  }
  return { found: null, attempts, time: performance.now() - start };
}

async function bruteForceSha(targetHash, maxLength, charset) {
  const start = performance.now();
  let attempts = 0;
  for (const candidate of candidateGenerator(maxLength, charset)) {
    attempts++;
    const h = await sha256Hex(candidate);
    if (h === targetHash) return { found: candidate, attempts, time: performance.now() - start };
  }
  return { found: null, attempts, time: performance.now() - start };
}

function bruteForceBcrypt(targetHash, maxLength, charset, bc) {
  return new Promise((resolve) => {
    const start = performance.now();
    let attempts = 0;
    const gen = candidateGenerator(maxLength, charset);

    function step() {
      const next = gen.next();
      if (next.done) { resolve({ found: null, attempts, time: performance.now() - start }); return; }
      attempts++;
      bc.compare(next.value, targetHash, (err, match) => {
        if (match) { resolve({ found: next.value, attempts, time: performance.now() - start }); }
        else { setTimeout(step, 0); } // yield to UI thread
      });
    }
    step();
  });
}

function addRow(algo, result, slow) {
  const tr = document.createElement('tr');
  const chip = slow ? '<span class="status-chip chip-slow">SLOW</span>' : '<span class="status-chip chip-fast">FAST</span>';
  tr.innerHTML = `
    <td>${algo}</td>
    <td class="mono">${result.found !== null ? "'" + result.found + "'" : 'not found'}</td>
    <td class="mono">${result.attempts}</td>
    <td class="mono">${(result.time / 1000).toFixed(4)}s</td>
    <td>${chip}</td>
  `;
  bruteTbody.appendChild(tr);
}

bruteBtn.addEventListener('click', async () => {
  let target = bruteSelect.value;
  if (target === 'custom') {
    target = bruteCustom.value.trim();
    if (!target || target.length > 2 || !/^[a-z0-9]+$/.test(target)) {
      bruteProgress.textContent = 'Custom password must be 1-2 characters, lowercase letters/digits only.';
      return;
    }
  }

  bruteBtn.disabled = true;
  bruteTbody.innerHTML = '';
  bruteTable.style.display = 'none';
  bruteLegend.style.display = 'none';
  const charset = 'abcdefghijklmnopqrstuvwxyz0123456789';

  const targetMd5 = md5Hex(target);
  const targetSha = await sha256Hex(target);

  bruteProgress.innerHTML = '<span class="spinner"></span>Running MD5 brute-force...';
  const md5Result = bruteForceFast(targetMd5, 3, charset, md5Hex);
  addRow('MD5', md5Result, false);
  bruteTable.style.display = 'table';

  bruteProgress.innerHTML = '<span class="spinner"></span>Running SHA-256 brute-force...';
  const shaResult = await bruteForceSha(targetSha, 3, charset);
  addRow('SHA-256', shaResult, false);

  const bc = getBcryptLib();
  if (bc) {
    bruteProgress.innerHTML = '<span class="spinner"></span>Running bcrypt brute-force (slower by design)...';
    bc.genSalt(4, (err, salt) => {
      bc.hash(target, salt, async (err2, targetBcrypt) => {
        const bcResult = await bruteForceBcrypt(targetBcrypt, 2, charset, bc);
        addRow('bcrypt (4 rounds)', bcResult, true);
        bruteLegend.style.display = 'flex';
        bruteProgress.textContent = `Done. Reference plaintext was '${target}'.`;
        bruteBtn.disabled = false;
      });
    });
  } else {
    bruteProgress.textContent = 'Done (bcrypt library unavailable, skipped).';
    bruteLegend.style.display = 'flex';
    bruteBtn.disabled = false;
  }
});

bruteResetBtn.addEventListener('click', () => {
  bruteTbody.innerHTML = '';
  bruteTable.style.display = 'none';
  bruteLegend.style.display = 'none';
  bruteProgress.textContent = '';
});

// ============================================================
// Copy buttons
// ============================================================
document.addEventListener('click', (e) => {
  if (e.target.classList.contains('copy-btn')) {
    const id = e.target.dataset.copy;
    const text = document.getElementById(id).textContent;
    if (text && text !== '—') {
      navigator.clipboard.writeText(text).then(() => {
        const orig = e.target.textContent;
        e.target.textContent = 'Copied!';
        setTimeout(() => { e.target.textContent = orig; }, 1200);
      }).catch(() => {});
    }
  }
});

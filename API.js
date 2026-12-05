const SERVER_URL = "https://greatgamesguy67alt.pythonanywhere.com";
const API_KEY = "UtilsPoopPeeWhatWhatWasITypingAgainIThinkIForgotOhLookAShinyCloudMyCatIsOnKeyboard0123djijdhbhjiji0123AyooThatsSussyYouRizzSigmaAyooThatDihIsRockSolid";

// --- Base64 & Web Crypto Helpers ---
const _toBase64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const _fromBase64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

async function _deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

// 1. Save or overwrite a JSON pool (POST)
async function savePool(poolName, payload) {
  const res = await fetch(`${SERVER_URL}/api/save`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": API_KEY
    },
    body: JSON.stringify({ collection_name: poolName, ...payload })
  });
  return res.json();
}

// 2. Update specific fields in an existing pool (PATCH)
async function patchPool(poolName, updates) {
  const res = await fetch(`${SERVER_URL}/api/save`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": API_KEY
    },
    body: JSON.stringify({ collection_name: poolName, ...updates })
  });
  return res.json();
}

// 3. Load a single JSON pool (GET)
async function loadPool(poolName) {
  const res = await fetch(`${SERVER_URL}/api/pool/${poolName}`, {
    headers: { "X-API-Key": API_KEY }
  });
  return res.json();
}

// 4. Load the manifest index of all pools (GET)
async function loadManifest() {
  const res = await fetch(`${SERVER_URL}/api/manifest`, {
    headers: { "X-API-Key": API_KEY }
  });
  return res.json();
}

// 5. Delete a pool (DELETE)
async function deletePool(poolName) {
  const res = await fetch(`${SERVER_URL}/api/pool/${poolName}`, {
    headers: { "X-API-Key": API_KEY }
  });
  return res.json();
}

// 6. Upload a file/media from an <input type="file"> (POST)
async function uploadFile(file) {
  const formData = new FormData();
  formData.append("file", file);

  const res = await fetch(`${SERVER_URL}/api/upload`, {
    method: "POST",
    headers: { "X-API-Key": API_KEY },
    body: formData
  });
  return res.json(); // Returns { status, filename, url }
}

// 7. Create or overwrite an encrypted User_<username> account pool
async function createEncryptedAccount(username, password, profileData = {}) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await _deriveKey(password, salt);

  const payload = JSON.stringify({
    username,
    ...profileData,
    updatedAt: Date.now()
  });

  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    enc.encode(payload)
  );

  return savePool(`User_${username}`, {
    RawData: `${_toBase64(iv)}:${_toBase64(ciphertext)}`,
    salt: _toBase64(salt),
    "AES-256_key": ""
  });
}

// 8. Load and decrypt a User_<username> account pool (returns null if wrong password)
async function loadEncryptedAccount(username, password) {
  const pool = await loadPool(`User_${username}`);
  if (!pool || pool.error || !pool.data || !pool.data.RawData) {
    return null;
  }

  try {
    const [ivB64, cipherB64] = pool.data.RawData.split(":");
    const salt = _fromBase64(pool.data.salt);
    const iv = _fromBase64(ivB64);
    const ciphertext = _fromBase64(cipherB64);

    const aesKey = await _deriveKey(password, salt);
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      aesKey,
      ciphertext
    );

    return JSON.parse(new TextDecoder().decode(decrypted));
  } catch (err) {
    return null; // Decryption failed (invalid password or corrupted data)
  }
}

// 9. Update fields inside an existing encrypted User_<username> pool
async function updateEncryptedAccount(username, password, newFields) {
  const currentData = await loadEncryptedAccount(username, password);
  if (!currentData) {
    throw new Error("Invalid password or account not found.");
  }
  return createEncryptedAccount(username, password, {
    ...currentData,
    ...newFields
  });
}

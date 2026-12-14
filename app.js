"use strict";
// H7: la app no se muestra si está incrustada en otra web (clickjacking)
if (window.top !== window.self){
  try { window.top.location = window.self.location.href; } catch {}
  throw new Error("Bóveda: carga dentro de un iframe bloqueada");
}
document.getElementById("anti-clickjack").remove();
/* =====================================================================
   CONFIGURACIÓN — rellena con los datos de tu proyecto de Google Cloud
   ===================================================================== */
const CONFIG = {
  googleClientId: "93661487734-rtjgmg0rm7sb51gkouf0b3dnodcm7jp1.apps.googleusercontent.com", // ID de cliente OAuth (Aplicación web)
  allowedEmails: ["asadurian.gaston@gmail.com"],          // Opcional: limita el acceso, p. ej. ["tu.correo@gmail.com"]. Vacío = cualquier cuenta
  storage: "drive",           // "drive" (carpeta oculta de la app en tu Google Drive) o "local" (este navegador)
  issuer: "Boveda",           // Nombre que verás en tu app de autenticación
  autoLockMinutes: 5,
  clipboardClearSeconds: 30,
  pbkdf2Iterations: 600000,
  maxTotpAttempts: 5          // Intentos fallidos antes de bloqueo temporal
};

/* ===================== Utilidades ===================== */
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const show = (id, on = true) => $(id).classList.toggle("hidden", !on);
function toast(msg, ms = 2200){ const t=$("toast"); t.textContent=msg; show("toast"); clearTimeout(toast._t); toast._t=setTimeout(()=>show("toast",false),ms); }
function showScreen(name){ ["login","totp","unlock","vault"].forEach(s => show("screen-"+s, s===name)); }
function el(tag, props = {}, ...children){
  const e = document.createElement(tag);
  for (const [k,v] of Object.entries(props)){
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  children.forEach(c => e.append(c instanceof Node ? c : document.createTextNode(String(c))));
  return e;
}
function safeUrl(u){ try { const x = new URL(u); return ["https:","http:"].includes(x.protocol) ? x.href : null; } catch { return null; } }

/* ===================== Estado ===================== */
let tokenClient = null, accessToken = null, tokenExpiry = 0;
let user = null;          // { sub, email, name }
let vaultKey = null, vaultSalt = null, vault = null;
let currentCat = "__all", editingId = null;
let mfaState = null;      // { secret, lastCounter, enrolled }
let pendingSecret = null; // secreto TOTP en proceso de alta

/* ===================== Google Identity Services ===================== */
const SCOPES = ["openid","email","profile"].concat(CONFIG.storage === "drive" ? ["https://www.googleapis.com/auth/drive.appdata"] : []).join(" ");
let tokenWaiter = null;

function initGoogle(){
  if (tokenClient) return;
  if (!window.google || !google.accounts || !google.accounts.oauth2){
    $("login-err").textContent = "No se pudo cargar Google Identity Services (revisa la conexión o bloqueadores)."; return;
  }
  if (/^TU_CLIENT_ID/.test(CONFIG.googleClientId)){
    $("config-warn").textContent = "⚠ Configura CONFIG.googleClientId en el código antes de usar la app."; show("config-warn");
  }
  tokenClient = google.accounts.oauth2.initTokenClient({
    client_id: CONFIG.googleClientId, scope: SCOPES,
    callback: resp => {
      const w = tokenWaiter; tokenWaiter = null;
      if (resp.error){ w && w.reject(new Error(resp.error_description || resp.error)); return; }
      if (!google.accounts.oauth2.hasGrantedAllScopes(resp, ...SCOPES.split(" ").filter(s=>s.startsWith("https")))){
        w && w.reject(new Error("Debes conceder acceso a la carpeta de la aplicación en Google Drive.")); return;
      }
      accessToken = resp.access_token; tokenExpiry = Date.now() + (resp.expires_in - 60) * 1000;
      w && w.resolve(accessToken);
    },
    error_callback: err => { const w = tokenWaiter; tokenWaiter = null; w && w.reject(new Error(err.type === "popup_closed" ? "Inicio de sesión cancelado."
        : err.type === "popup_failed_to_open" ? "El navegador bloqueó la ventana de Google. Permite las ventanas emergentes para esta página (icono en la barra de direcciones) y vuelve a intentarlo."
        : (err.message || err.type))); }
  });
}
function requestToken(prompt){
  return new Promise((resolve, reject) => {
    tokenWaiter = { resolve, reject };
    tokenClient.requestAccessToken({ prompt, hint: user ? user.email : undefined });
  });
}
// La ventana de Google solo puede abrirse justo después de un clic: si no, el navegador la bloquea.
function tokenFresh(marginMs = 0){ return !!accessToken && Date.now() < tokenExpiry - marginMs; }
function canOpenPopup(){ return !navigator.userActivation || navigator.userActivation.isActive; }
async function getToken(){
  if (tokenFresh()) return accessToken;
  if (canOpenPopup()) return requestToken("");
  const e = new Error("Tu sesión de Google ha caducado. Pulsa «Reconectar con Google» para continuar.");
  e.name = "AuthExpired"; showReconnect(); throw e;
}
function showReconnect(){ show("btn-reconnect", !!vault); }
async function reconnect(){
  try {
    await requestToken("");
    show("btn-reconnect", false);
    if (vault && await persist()) toast("Reconectado. Cambios guardados.");
    else toast("Reconectado con Google.");
  } catch (e){ toast("⚠ " + e.message, 6000); }
}

async function login(){
  $("login-err").textContent = "";
  try {
    await requestToken("select_account");
    const r = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", { headers:{ Authorization:"Bearer " + accessToken } });
    if (!r.ok) throw new Error("No se pudo leer tu perfil de Google.");
    const p = await r.json();
    if (!p.email_verified) throw new Error("El correo de la cuenta de Google no está verificado.");
    if (CONFIG.allowedEmails.length && !CONFIG.allowedEmails.map(e=>e.toLowerCase()).includes(p.email.toLowerCase())){
      revokeToken(); throw new Error("Esta cuenta (" + p.email + ") no tiene acceso a la bóveda.");
    }
    user = { sub: p.sub, email: p.email, name: p.name || p.email };
    $("user-name").textContent = user.name; $("user-mail").textContent = user.email;
    await afterLogin();
  } catch (e){ $("login-err").textContent = e.message; showScreen("login"); }
}
function revokeToken(){ if (accessToken){ try { google.accounts.oauth2.revoke(accessToken, ()=>{}); } catch {} } accessToken = null; tokenExpiry = 0; }
function logout(){
  lock(false); revokeToken(); user = null; mfaState = null; pendingSecret = null;
  showScreen("login");
}

/* ===================== Almacenamiento (Drive appDataFolder o local) ===================== */
const DRIVE = "https://www.googleapis.com/drive/v3/files", UPLOAD = "https://www.googleapis.com/upload/drive/v3/files";
const fileIds = {};
async function driveFind(name){
  if (fileIds[name]) return fileIds[name];
  const q = encodeURIComponent(`name='${name}' and trashed=false`);
  const r = await fetch(`${DRIVE}?spaces=appDataFolder&q=${q}&fields=files(id)`, { headers:{ Authorization:"Bearer " + await getToken() } });
  if (!r.ok) throw new Error("Google Drive: " + r.status);
  const f = (await r.json()).files[0];
  return f ? (fileIds[name] = f.id) : null;
}
async function readFile(name){
  if (CONFIG.storage !== "drive"){ const s = localStorage.getItem(name + ":" + user.sub); return s ? JSON.parse(s) : null; }
  const id = await driveFind(name); if (!id) return null;
  const r = await fetch(`${DRIVE}/${id}?alt=media`, { headers:{ Authorization:"Bearer " + await getToken() } });
  if (!r.ok) throw new Error("Google Drive: " + r.status);
  return r.json();
}
async function writeFile(name, obj){
  if (CONFIG.storage !== "drive"){ localStorage.setItem(name + ":" + user.sub, JSON.stringify(obj)); return; }
  const token = await getToken(), id = await driveFind(name), body = JSON.stringify(obj);
  let r;
  if (id){
    r = await fetch(`${UPLOAD}/${id}?uploadType=media`, { method:"PATCH", headers:{ Authorization:"Bearer " + token, "Content-Type":"application/json" }, body });
  } else {
    const boundary = "b" + crypto.randomUUID();
    const multipart = `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n` +
      JSON.stringify({ name, parents:["appDataFolder"] }) + `\r\n--${boundary}\r\nContent-Type: application/json\r\n\r\n${body}\r\n--${boundary}--`;
    r = await fetch(`${UPLOAD}?uploadType=multipart&fields=id`, { method:"POST", headers:{ Authorization:"Bearer " + token, "Content-Type":"multipart/related; boundary=" + boundary }, body: multipart });
    if (r.ok) fileIds[name] = (await r.clone().json()).id;
  }
  if (!r.ok) throw new Error("No se pudo guardar en Google Drive (" + r.status + ")");
}
const loadBlob = () => readFile("boveda.json");
const saveBlob = blob => writeFile("boveda.json", blob);

/* ===================== Segundo factor: TOTP (RFC 6238) ===================== */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(bytes){ let bits = 0, val = 0, out = ""; for (const b of bytes){ val = (val << 8) | b; bits += 8; while (bits >= 5){ out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits > 0) out += B32[(val << (5 - bits)) & 31]; return out; }
function base32Decode(s){ s = s.replace(/=+$/,"").toUpperCase(); let bits = 0, val = 0; const out = []; for (const c of s){ const i = B32.indexOf(c); if (i < 0) continue; val = (val << 5) | i; bits += 5; if (bits >= 8){ out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return new Uint8Array(out); }
async function totpAt(secretB32, counter){
  const key = await crypto.subtle.importKey("raw", base32Decode(secretB32), { name:"HMAC", hash:"SHA-1" }, false, ["sign"]);
  const msg = new ArrayBuffer(8); new DataView(msg).setUint32(4, counter); new DataView(msg).setUint32(0, Math.floor(counter / 2**32));
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o+1] << 16) | (h[o+2] << 8) | h[o+3];
  return String(n % 1e6).padStart(6, "0");
}
async function verifyTotp(secretB32, code, lastCounter = -1){
  if (!/^\d{6}$/.test(code)) return null;
  const now = Math.floor(Date.now() / 30000);
  for (const d of [0, -1, 1]){        // tolerancia de ±30 s
    const c = now + d;
    if (c <= lastCounter) continue;   // impide reutilizar un código ya usado
    if (await totpAt(secretB32, c) === code) return c;
  }
  return null;
}

async function startTotp(){
  showScreen("totp"); $("totp-err").textContent = ""; $("totp-code").value = "";
  try { mfaState = await readFile("mfa.json"); }
  catch (e){ $("totp-err").textContent = "No se pudo leer la configuración MFA: " + e.message; return; }
  const enrolled = !!(mfaState && mfaState.enrolled);
  show("totp-enroll", !enrolled); show("totp-lost", enrolled);
  $("totp-title").textContent = enrolled ? "Verificación en dos pasos" : "Configura tu segundo factor";
  $("totp-desc").textContent = enrolled
    ? "Introduce el código de 6 dígitos de tu app de autenticación."
    : "Escanea el código QR con Google Authenticator, Microsoft Authenticator u otra app TOTP y escribe el código que aparece.";
  if (!enrolled){
    pendingSecret = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
    const label = encodeURIComponent(CONFIG.issuer + ":" + user.email);
    const uri = `otpauth://totp/${label}?secret=${pendingSecret}&issuer=${encodeURIComponent(CONFIG.issuer)}&algorithm=SHA1&digits=6&period=30`;
    const qr = qrcode(0, "M"); qr.addData(uri); qr.make();
    $("totp-qr").src = qr.createDataURL(5, 2);
    $("totp-secret").textContent = pendingSecret.match(/.{1,4}/g).join(" ");
  }
  setTimeout(() => $("totp-code").focus(), 50);
}

const lockKey = () => "totp-lock:" + user.sub;
function getLock(){ try { return JSON.parse(localStorage.getItem(lockKey())) || { fails:0, until:0 }; } catch { return { fails:0, until:0 }; } }
function setLock(l){ try { localStorage.setItem(lockKey(), JSON.stringify(l)); } catch {} }
async function submitTotp(){
  const err = $("totp-err"), code = $("totp-code").value.replace(/\s/g,"");
  err.textContent = "";
  let { fails: totpFails, until: totpBlockedUntil } = getLock();   // H5: el contador sobrevive a recargas
  if (Date.now() < totpBlockedUntil){ err.textContent = `Demasiados intentos. Espera ${Math.ceil((totpBlockedUntil-Date.now())/1000)} s.`; return; }
  const enrolled = !!(mfaState && mfaState.enrolled);
  const secret = enrolled ? mfaState.secret : pendingSecret;
  const counter = await verifyTotp(secret, code, enrolled ? mfaState.lastCounter : -1);
  if (counter === null){
    totpFails++;
    if (totpFails >= CONFIG.maxTotpAttempts){ totpBlockedUntil = Date.now() + 60000 * 2 ** Math.min(10, totpFails - CONFIG.maxTotpAttempts); }
    setLock({ fails: totpFails, until: totpBlockedUntil });
    err.textContent = "Código incorrecto o caducado."; $("totp-code").select(); return;
  }
  setLock({ fails:0, until:0 });
  mfaState = { enrolled: true, secret, lastCounter: counter, created: (mfaState && mfaState.created) || new Date().toISOString() };
  try { await writeFile("mfa.json", mfaState); } catch (e){ err.textContent = e.message; return; }
  pendingSecret = null; $("totp-code").value = "";
  totpPassed = true;
  await prepareUnlock();
}

// Recuperación: si pierdes el autenticador, demuestras que conoces la contraseña maestra y vuelves a darlo de alta.
async function resetTotp(){
  const pw = await askPassword("Volver a configurar el autenticador", "Introduce tu contraseña maestra:");
  if (pw === null) return;
  try {
    const blob = await loadBlob();
    if (!blob) throw new Error("No hay bóveda creada.");
    if (blob.v === 2){
      if (blob.mode === "passkey") throw new Error("Tu bóveda usa llave de acceso: no necesita el código de 6 dígitos.");
      await openV2(blob, pw);
    } else {
      const key = await deriveKey(pw, unb64(blob.salt), blob.iter || CONFIG.pbkdf2Iterations);
      await decryptBlob(blob, key);
    }
    mfaState = null; await writeFile("mfa.json", { enrolled:false });
    toast("Contraseña verificada. Configura de nuevo tu autenticador."); await startTotp();
  } catch (e){ $("totp-err").textContent = /bóveda|llave/.test(e.message) ? e.message : "Contraseña maestra incorrecta."; }
}

/* ===================== Criptografía (Web Crypto) ===================== */
/*  Formato v2 (boveda.json):
 *  { v:2, mode:"passkey"|"password", kdf, iter, salt, kr:{iv,ct,updated}, iv, data, rev, updated }
 *  - data: la bóveda cifrada con una CLAVE DE DATOS (DEK) aleatoria de 256 bits (AES-256-GCM).
 *  - kr ("llavero"): cifrado con la clave derivada de la contraseña maestra (PBKDF2, 600.000 it.).
 *    Contiene las envolturas de la DEK:
 *      · passkey  → DEK cifrada con HKDF(salida PRF de la llave de acceso)
 *      · recovery → DEK cifrada con HKDF(código de recuperación de 160 bits)
 *      · password → DEK en el propio llavero (solo modo sin llave de acceso)
 *  Para abrir la bóveda en modo "passkey" hacen falta DOS secretos: contraseña maestra Y (llave de acceso o código).
 */
const KDF_ITER = () => CONFIG.pbkdf2Iterations;
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const b64u = bytes => b64(bytes).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64u = s => unb64(s.replace(/-/g,"+").replace(/_/g,"/") + "===".slice((s.length + 3) % 4));

// Clave derivada de la contraseña (ligada al ID de usuario de Google)
async function deriveKey(password, salt, iterations){
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  const bound = new Uint8Array([...salt, ...enc.encode(user.sub)]);
  return crypto.subtle.deriveKey({ name:"PBKDF2", hash:"SHA-256", salt: bound, iterations },
    base, { name:"AES-GCM", length:256 }, false, ["encrypt","decrypt"]);
}
// Clave derivada de un factor (salida PRF o código de recuperación)
async function factorKey(secret, info){
  const ikm = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name:"HKDF", hash:"SHA-256", salt: enc.encode("boveda-v2"), info: enc.encode(info + ":" + user.sub) },
    ikm, { name:"AES-GCM", length:256 }, false, ["encrypt","decrypt"]);
}
async function seal(key, bytes, aad){
  const iv = rand(12);
  const ct = await crypto.subtle.encrypt({ name:"AES-GCM", iv, additionalData: enc.encode(aad) }, key, bytes);
  return { iv: b64(iv), ct: b64(ct) };
}
// (no se llama "open": una función global con ese nombre pisaría window.open y Google no podría abrir su ventana)
async function openBox(key, box, aad){
  return new Uint8Array(await crypto.subtle.decrypt({ name:"AES-GCM", iv: unb64(box.iv), additionalData: enc.encode(aad) }, key, unb64(box.ct)));
}

/* ---- Estado criptográfico en memoria (solo mientras está desbloqueada) ---- */
let dekRaw = null;        // Uint8Array(32)
let keyring = null;       // { mode, wraps:[...], salt:Uint8Array, iter, enc:{iv,ct,updated}, kpw:CryptoKey, stale:bool }
const AAD_DATA = () => "boveda-v2:" + user.sub;
const AAD_KR = mode => "boveda-v2-kr:" + mode + ":" + user.sub;
const AAD_WRAP = w => "boveda-v2-wrap:" + w.type + ":" + (w.id || "") + ":" + user.sub;

async function setDek(raw){ dekRaw = raw; vaultKey = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt","decrypt"]); }
async function encryptData(){ return seal(vaultKey, enc.encode(JSON.stringify(vault)), AAD_DATA()); }
async function decryptData(blob){ return JSON.parse(dec.decode(await openBox(vaultKey, { iv: blob.iv, ct: blob.data }, AAD_DATA()))); }

async function sealKeyring(){
  if (keyring.stale) throw new Error("La configuración de seguridad cambió en otro equipo. Bloquea y vuelve a desbloquear antes de modificarla.");
  const plain = { mode: keyring.mode, wraps: keyring.wraps };
  keyring.enc = { ...(await seal(keyring.kpw, enc.encode(JSON.stringify(plain)), AAD_KR(keyring.mode))), updated: new Date().toISOString() };
}
function buildBlob(dataBox){
  return { v:2, mode: keyring.mode, kdf:"PBKDF2-SHA256", iter: keyring.iter, salt: b64(keyring.salt), kr: keyring.enc,
           iv: dataBox.iv, data: dataBox.ct, rev: lastRev + 1, updated: new Date().toISOString() };
}

/* ---- Llaves de acceso (WebAuthn + extensión PRF) ---- */
function webauthnAvailable(){ return !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create); }
async function registerPasskey(label){
  if (!webauthnAvailable()) throw new Error("Este navegador no admite llaves de acceso.");
  const prfSalt = rand(32);
  const cred = await navigator.credentials.create({ publicKey: {
    rp: { name: "Bóveda de contraseñas" },
    user: { id: rand(16), name: user.email, displayName: (user.name || user.email) + " · " + label },
    challenge: rand(32),
    pubKeyCredParams: [{ type:"public-key", alg:-7 }, { type:"public-key", alg:-257 }],
    authenticatorSelection: { residentKey:"preferred", userVerification:"required" },
    timeout: 120000,
    extensions: { prf: { eval: { first: prfSalt } } }
  }});
  const ext = cred.getClientExtensionResults();
  if (!ext.prf || !ext.prf.enabled) throw new Error("Esta llave o este navegador no admiten la extensión PRF, necesaria para cifrar con ella. Prueba con una passkey de Google Password Manager o iCloud, o con una llave física compatible (por ejemplo, YubiKey 5), en Chrome, Edge o Safari actualizados.");
  const id = b64u(new Uint8Array(cred.rawId));
  let secret = ext.prf.results && ext.prf.results.first;
  if (!secret){ // algunas llaves solo devuelven la salida PRF al usarlas
    const r = await assertPasskeys([{ id, prfSalt: b64(prfSalt) }]);
    secret = r.secret;
  }
  return { id, prfSalt: b64(prfSalt), secret: new Uint8Array(secret) };
}
async function assertPasskeys(wraps){
  if (!webauthnAvailable()) throw new Error("Este navegador no admite llaves de acceso.");
  const evalByCredential = {};
  wraps.forEach(w => { evalByCredential[w.id] = { first: unb64(w.prfSalt) }; });
  const a = await navigator.credentials.get({ publicKey: {
    challenge: rand(32),
    allowCredentials: wraps.map(w => ({ type:"public-key", id: unb64u(w.id) })),
    userVerification: "required", timeout: 120000,
    extensions: { prf: { evalByCredential } }
  }});
  const id = b64u(new Uint8Array(a.rawId));
  const w = wraps.find(x => x.id === id);
  const r = a.getClientExtensionResults().prf;
  if (!w || !r || !r.results || !r.results.first) throw new Error("La llave de acceso no devolvió el secreto necesario (PRF).");
  return { wrap: w, secret: new Uint8Array(r.results.first) };
}
function friendlyWebauthnError(e){
  if (e && e.name === "NotAllowedError") return "Operación cancelada o tiempo agotado en la llave de acceso.";
  if (e && e.name === "InvalidStateError") return "Esa llave ya está registrada.";
  if (e && e.name === "SecurityError") return "La llave de acceso no se puede usar en esta dirección.";
  return (e && e.message) || String(e);
}

/* ---- Códigos de recuperación (160 bits) ---- */
function newRecoveryCode(){ return base32Encode(rand(20)).match(/.{4}/g).join("-"); }
function parseRecoveryCode(s){ const c = s.toUpperCase().replace(/[^A-Z2-7]/g, ""); if (c.length !== 32) throw new Error("El código de recuperación debe tener 32 caracteres (8 grupos de 4)."); return base32Decode(c); }

async function wrapWithFactor(type, secret, extra = {}){
  const w = { type, created: new Date().toISOString(), ...extra };
  const key = await factorKey(secret, type + ":" + (w.id || ""));
  Object.assign(w, await seal(key, dekRaw, AAD_WRAP(w)));
  return w;
}
async function unwrapWithFactor(w, secret){
  const key = await factorKey(secret, w.type + ":" + (w.id || ""));
  try { return await openBox(key, w, AAD_WRAP(w)); }
  catch { throw new Error(w.type === "recovery" ? "Código de recuperación incorrecto." : "La llave de acceso no corresponde a esta bóveda."); }
}

/* ---- Apertura de una bóveda (Drive o copia importada) ---- */
// Devuelve { dek, keyring } o lanza error. opts.recoveryCode → usa el código en lugar de la llave.
async function openV2(blob, pw, opts = {}){
  const salt = unb64(blob.salt), iter = blob.iter || KDF_ITER();
  const kpw = await deriveKey(pw, salt, iter);
  let plain;
  try { plain = JSON.parse(dec.decode(await openBox(kpw, blob.kr, AAD_KR(blob.mode)))); }
  catch { throw new Error("Contraseña maestra incorrecta."); }
  let dek;
  if (plain.mode === "password"){
    dek = unb64(plain.wraps.find(w => w.type === "password").dek);
  } else if (opts.recoveryCode){
    const w = plain.wraps.find(x => x.type === "recovery");
    if (!w) throw new Error("Esta bóveda no tiene código de recuperación.");
    dek = await unwrapWithFactor(w, parseRecoveryCode(opts.recoveryCode));
  } else {
    const pk = plain.wraps.filter(x => x.type === "passkey");
    if (!pk.length) throw new Error("No hay llaves de acceso registradas. Usa el código de recuperación.");
    let r;
    try { r = await assertPasskeys(pk); } catch (e){ throw new Error(friendlyWebauthnError(e)); }
    dek = await unwrapWithFactor(r.wrap, r.secret);
  }
  return { dek, keyring: { mode: plain.mode, wraps: plain.wraps, salt, iter, kpw, enc: blob.kr, stale:false } };
}

/* ---- Formato antiguo (v1, hasta la v3 de la app): solo para migrar e importar ---- */
async function decryptBlob(blob, key){
  const aad = enc.encode("boveda-v1:" + user.sub);
  const pt = await crypto.subtle.decrypt({ name:"AES-GCM", iv: unb64(blob.iv), additionalData: aad }, key, unb64(blob.data));
  return JSON.parse(dec.decode(pt));
}

// Fusiona dos versiones de la bóveda: gana la edición más reciente de cada entrada y se respetan los borrados.
function mergeVaults(a, b){
  const deleted = { ...(b.deleted || {}) };
  for (const [id, t] of Object.entries(a.deleted || {})) if (!deleted[id] || deleted[id] < t) deleted[id] = t;
  const byId = new Map();
  for (const e of [...(b.entries || []), ...(a.entries || [])]){
    const cur = byId.get(e.id);
    if (!cur || (e.updated || "") >= (cur.updated || "")) byId.set(e.id, e);
  }
  const entries = [...byId.values()].filter(e => !deleted[e.id] || deleted[e.id] < (e.updated || ""));
  return { ...a, entries, deleted };
}
let saving = Promise.resolve();
function persist(){ saving = saving.then(persistNow, persistNow); return saving; }
async function persistNow(){
  try {
    const remote = await loadBlob();   // si falla la lectura, no se escribe nada
    if (remote && (remote.rev || 0) !== lastRev){
      // Otro equipo guardó después de nuestra última lectura → fusionar en lugar de pisar
      if (remote.v !== 2) throw new Error("Otro equipo guardó con una versión antigua de la app. Actualiza la app en todos tus equipos (Ctrl+Shift+R).");
      let other;
      try { other = await decryptData(remote); } catch { throw new Error("No se pudo leer la versión de otro equipo. Bloquea y vuelve a desbloquear."); }
      vault = mergeVaults(vault, other);
      if ((remote.kr.updated || "") > (keyring.enc.updated || "")){
        // la configuración de seguridad cambió en otro equipo: se adopta
        keyring.enc = remote.kr; keyring.mode = remote.mode; keyring.iter = remote.iter;
        if (remote.salt !== b64(keyring.salt)){ keyring.salt = unb64(remote.salt); keyring.stale = true; }
        else { try { const p = JSON.parse(dec.decode(await openBox(keyring.kpw, remote.kr, AAD_KR(remote.mode)))); keyring.wraps = p.wraps; } catch { keyring.stale = true; } }
      }
      lastRev = remote.rev || 0; render();
      toast("Cambios de otro equipo incorporados", 3000);
    }
    if (remote && !backupDone){ await writeFile("boveda.bak.json", remote); backupDone = true; } // copia de seguridad previa
    const blob = buildBlob(await encryptData());
    await saveBlob(blob); lastRev = blob.rev;
    return true;
  } catch (e){ toast("⚠ No se guardó: " + e.message, 6000); return false; }
}

/* ===================== Desbloqueo ===================== */
let existingBlob = null, totpPassed = false, recoveryMode = false, upgradeOffered = false;

// Tras el login de Google: si la bóveda usa llave de acceso, el segundo factor ES la llave (no hace falta TOTP).
async function afterLogin(){
  let blob = null;
  try { blob = await loadBlob(); } catch { return prepareUnlock(); }
  if (blob && blob.v === 2 && blob.mode === "passkey") return prepareUnlock();
  return startTotp();
}

async function prepareUnlock(){
  showScreen("unlock");
  $("unlock-err").textContent = ""; $("master").value = ""; $("master2").value = ""; $("recovery-code").value = "";
  loadFailed = false;
  let loadErr = null;
  try { existingBlob = await loadBlob(); }
  catch (e){ existingBlob = null; loadFailed = true; loadErr = e; }
  if (loadFailed){
    // Un error de lectura NUNCA se trata como "no hay bóveda": no se ofrece crear ni se escribe nada.
    const expired = !!(loadErr && loadErr.name === "AuthExpired");
    $("unlock-title").textContent = expired ? "Tu sesión de Google ha caducado" : "No se pudo abrir la bóveda";
    $("unlock-desc").textContent = expired
      ? "Por seguridad, la sesión con Google dura una hora. Pulsa el botón para renovarla; tus datos no se han modificado."
      : "Google Drive no respondió. Tus datos no se han modificado. Comprueba la conexión y pulsa Reintentar.";
    $("btn-unlock").textContent = expired ? "Reconectar con Google" : "Reintentar";
    show("master-wrap", false); show("master2-wrap", false); show("recovery-wrap", false); show("recovery-link", false);
    return;
  }
  const passkeyMode = !!(existingBlob && existingBlob.v === 2 && existingBlob.mode === "passkey");
  if (!passkeyMode && !totpPassed) return startTotp();   // sin llave de acceso, el segundo factor es el TOTP
  show("master-wrap");
  const isNew = !existingBlob;
  $("unlock-title").textContent = isNew ? "Crear bóveda" : "Desbloquear bóveda";
  $("unlock-desc").textContent = isNew
    ? "Es la primera vez que entras. Elige una contraseña maestra (mínimo 12 caracteres) para cifrar tu bóveda."
    : passkeyMode
      ? (recoveryMode ? "Introduce tu contraseña maestra y tu código de recuperación." : "Introduce tu contraseña maestra y después confirma con tu llave de acceso.")
      : "Introduce tu contraseña maestra para descifrar la bóveda.";
  $("btn-unlock").textContent = isNew ? "Crear bóveda" : passkeyMode ? (recoveryMode ? "Desbloquear con código" : "Desbloquear con llave de acceso") : "Desbloquear";
  $("mfa-badge").replaceChildren(passkeyMode
    ? el("span",{class:"badge"},"🔑 Contraseña + llave de acceso (cifrado de doble factor)")
    : el("span",{class:"badge warn"},"⚠ Segundo factor solo por código de 6 dígitos: activa una llave de acceso"));
  $("master").autocomplete = isNew ? "new-password" : "current-password";
  show("master2-wrap", isNew);
  show("recovery-wrap", passkeyMode && recoveryMode);
  show("recovery-link", passkeyMode);
  $("recovery-link").textContent = recoveryMode ? "Usar mi llave de acceso" : "He perdido mi llave de acceso: usar el código de recuperación";
  setTimeout(() => $("master").focus(), 50);
}

let loadFailed = false, lastRev = 0, backupDone = false;
async function unlock(){
  if (loadFailed) return prepareUnlock();
  const passkeyBlob = !!(existingBlob && existingBlob.v === 2 && existingBlob.mode === "passkey");
  if (!passkeyBlob && !tokenFresh(5 * 60000)){
    // renovar la sesión de Google desde este clic (si no, el guardado posterior no podría abrir la ventana)
    try { await requestToken(""); } catch (e){ $("unlock-err").textContent = e.message; return; }
  }
  const pw = $("master").value, err = $("unlock-err");
  err.textContent = "";
  $("btn-unlock").disabled = true;
  let migrated = false;
  try {
    if (!existingBlob){
      if (pw.length < 12) throw new Error("La contraseña maestra debe tener al menos 12 caracteres.");
      if (pw !== $("master2").value) throw new Error("Las contraseñas no coinciden.");
      if (strength(pw).score < 3) throw new Error("La contraseña maestra es demasiado débil.");
      // comprobación final justo antes de crear: si ya existe una bóveda, no se toca.
      if (await loadBlob()) { await prepareUnlock(); throw new Error("Ya existe una bóveda en tu cuenta. Introduce su contraseña maestra."); }
      await setDek(rand(32));
      const salt = rand(16);
      keyring = { mode:"password", wraps:[{ type:"password", dek: b64(dekRaw) }], salt, iter: KDF_ITER(), kpw: await deriveKey(pw, salt, KDF_ITER()), stale:false };
      await sealKeyring();
      vault = { entries: [], deleted: {} };
      lastRev = 0; backupDone = true;
      if (!await persist()) throw new Error("No se pudo guardar la bóveda nueva. Inténtalo de nuevo.");
    } else if (existingBlob.v !== 2){
      // Migración desde el formato v1 (app v1–v3): se descifra con el método antiguo y se convierte.
      const legacyKey = await deriveKey(pw, unb64(existingBlob.salt), existingBlob.iter || KDF_ITER());
      let old;
      try { old = await decryptBlob(existingBlob, legacyKey); } catch { throw new Error("Contraseña maestra incorrecta."); }
      await setDek(rand(32));
      const salt = rand(16);
      keyring = { mode:"password", wraps:[{ type:"password", dek: b64(dekRaw) }], salt, iter: KDF_ITER(), kpw: await deriveKey(pw, salt, KDF_ITER()), stale:false };
      await sealKeyring();
      vault = old; vault.deleted = vault.deleted || {};
      lastRev = existingBlob.rev || 0; backupDone = false;     // el primer guardado copia la versión antigua a boveda.bak.json
      if (!await persist()) throw new Error("No se pudo actualizar el formato de la bóveda. Inténtalo de nuevo.");
      migrated = true;
    } else {
      const r = await openV2(existingBlob, pw, recoveryMode ? { recoveryCode: $("recovery-code").value } : {});
      await setDek(r.dek); keyring = r.keyring;
      vault = await decryptData(existingBlob); vault.deleted = vault.deleted || {};
      lastRev = existingBlob.rev || 0; backupDone = false;
    }
    $("master").value = ""; $("master2").value = ""; $("recovery-code").value = "";
    const usedRecovery = recoveryMode; recoveryMode = false;
    $("storage-badge").textContent = CONFIG.storage === "drive" ? "☁ Google Drive" : "💻 Local";
    showScreen("vault"); render(); resetIdle();
    if (migrated) toast("Bóveda actualizada al formato v2 (copia de la anterior en boveda.bak.json)", 5000);
    if (keyring.mode === "password" && !upgradeOffered){ upgradeOffered = true; setTimeout(() => show("modal-upgrade"), 400); }
    if (usedRecovery) setTimeout(() => { toast("Has entrado con el código de recuperación: registra una llave de acceso nueva y genera otro código.", 7000); openPasskeys(); }, 400);
  } catch (e){ err.textContent = e.message; }
  finally { $("btn-unlock").disabled = false; }
}

function lock(goToUnlock = true){
  if (dekRaw) dekRaw.fill(0);
  dekRaw = null; keyring = null; vaultKey = null; vault = null; vaultSalt = null;
  totpPassed = false; recoveryMode = false;
  closeModals(true); $("list").replaceChildren(); $("search").value = "";
  clearTimeout(idleTimer);
  if (goToUnlock && user) afterLogin();
}

/* ===================== Llaves de acceso y código de recuperación ===================== */
async function enablePasskeyMode(label){
  // 1) registrar la llave  2) envolver la DEK  3) generar código de recuperación  4) quitar la envoltura solo-contraseña
  const pk = await registerPasskey(label);
  const wPk = await wrapWithFactor("passkey", pk.secret, { id: pk.id, prfSalt: pk.prfSalt, label });
  pk.secret.fill(0);
  const code = newRecoveryCode();
  const wRc = await wrapWithFactor("recovery", parseRecoveryCode(code));
  const oldWraps = keyring.wraps, oldMode = keyring.mode;
  keyring.wraps = [wPk, wRc]; keyring.mode = "passkey";
  try { await sealKeyring(); if (!await persist()) throw new Error("No se pudo guardar."); }
  catch (e){ keyring.wraps = oldWraps; keyring.mode = oldMode; throw e; }
  // el secreto TOTP en claro ya no es necesario: se retira de Drive
  try { await writeFile("mfa.json", { enrolled:false, retired:"passkey", at: new Date().toISOString() }); } catch {}
  return code;
}
async function addPasskey(label){
  const pk = await registerPasskey(label);
  const w = await wrapWithFactor("passkey", pk.secret, { id: pk.id, prfSalt: pk.prfSalt, label });
  pk.secret.fill(0);
  keyring.wraps = [...keyring.wraps, w];
  await sealKeyring(); if (!await persist()) throw new Error("No se pudo guardar.");
}
async function removePasskey(id){
  const pks = keyring.wraps.filter(w => w.type === "passkey");
  if (pks.length <= 1) throw new Error("No puedes eliminar tu única llave de acceso. Registra otra antes.");
  keyring.wraps = keyring.wraps.filter(w => !(w.type === "passkey" && w.id === id));
  await sealKeyring(); if (!await persist()) throw new Error("No se pudo guardar.");
}
async function regenerateRecovery(){
  const code = newRecoveryCode();
  const w = await wrapWithFactor("recovery", parseRecoveryCode(code));
  keyring.wraps = [...keyring.wraps.filter(x => x.type !== "recovery"), w];
  await sealKeyring(); if (!await persist()) throw new Error("No se pudo guardar.");
  return code;
}
function showRecoveryCode(code){
  $("rc-code").textContent = code; $("rc-ack").checked = false; $("rc-close").disabled = true;
  show("modal-recovery");
}
function defaultLabel(){
  const ua = navigator.userAgent;
  const os = /Mac/.test(ua) ? "Mac" : /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iPhone/iPad" : "Equipo";
  return os + " · " + new Date().toLocaleDateString();
}
function openPasskeys(){
  const box = $("pk-list");
  const pks = keyring ? keyring.wraps.filter(w => w.type === "passkey") : [];
  const rc = keyring && keyring.wraps.find(w => w.type === "recovery");
  $("pk-mode").textContent = keyring && keyring.mode === "passkey"
    ? "Protección activa: para abrir la bóveda hacen falta tu contraseña maestra y una de estas llaves (o el código de recuperación)."
    : "Protección básica: ahora basta la contraseña maestra para descifrar. Registra una llave de acceso para exigir también la llave.";
  box.replaceChildren(...(pks.length ? pks.map(w => el("div",{class:"item"},
      el("div",{class:"avatar"},"🔑"),
      el("div",{}, el("div",{class:"name"}, w.label || "Llave de acceso"), el("div",{class:"sub"}, "Registrada el " + new Date(w.created).toLocaleString())),
      el("div",{class:"actions"}, el("button",{class:"btn danger", onclick: async () => {
        if (!confirm(`¿Eliminar la llave «${w.label}»? Dejará de servir para abrir la bóveda.`)) return;
        try { await removePasskey(w.id); toast("Llave eliminada"); openPasskeys(); } catch (e){ $("pk-err").textContent = e.message; }
      }},"Eliminar"))))
    : [el("div",{class:"empty"},"No hay llaves de acceso registradas.")]));
  $("pk-rc").textContent = rc ? "Código de recuperación generado el " + new Date(rc.created).toLocaleString() + "." : "";
  show("pk-regen", !!rc);
  $("pk-add").textContent = pks.length ? "＋ Añadir otra llave de acceso" : "＋ Registrar llave de acceso";
  $("pk-err").textContent = "";
  show("modal-passkeys");
}
async function onAddPasskey(){
  const err = $("pk-err"); err.textContent = "";
  if (!tokenFresh(5 * 60000)){
    // la ventana de Google y la de la llave necesitan cada una su propio clic
    try { await requestToken(""); } catch (e){ err.textContent = e.message; return; }
    err.textContent = "Sesión de Google renovada. Pulsa de nuevo «Registrar llave de acceso».";
    return;
  }
  const label = $("pk-label").value.trim() || defaultLabel();
  $("pk-add").disabled = true;
  try {
    if (keyring.mode === "password"){
      const code = await enablePasskeyMode(label);
      show("modal-passkeys", false); show("modal-upgrade", false);
      $("mfa-badge").replaceChildren(el("span",{class:"badge"},"🔑 Contraseña + llave de acceso (cifrado de doble factor)"));
      showRecoveryCode(code);
    } else { await addPasskey(label); toast("Llave de acceso añadida"); openPasskeys(); }
    $("pk-label").value = "";
  } catch (e){ err.textContent = friendlyWebauthnError(e); }
  finally { $("pk-add").disabled = false; }
}

/* ===================== Bloqueo por inactividad ===================== */
let idleTimer;
function resetIdle(){
  if (!vaultKey) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => { lock(); toast("Bóveda bloqueada por inactividad"); }, CONFIG.autoLockMinutes * 60000);
}
["mousemove","keydown","click","touchstart","scroll"].forEach(ev => document.addEventListener(ev, resetIdle, { passive:true }));

/* ===================== Interfaz de la bóveda ===================== */
function categories(){
  const m = {};
  vault.entries.forEach(e => { const c = e.cat || "General"; m[c] = (m[c]||0)+1; });
  return Object.entries(m).sort((a,b)=>a[0].localeCompare(b[0]));
}

function render(){
  if (!vault) return;
  const cats = categories();
  const catBox = $("cats");
  catBox.replaceChildren(
    el("div",{ class:"cat"+(currentCat==="__all"?" active":""), onclick:()=>{currentCat="__all";render();} },
       el("span",{},"🗂 Todas"), el("span",{}, vault.entries.length)),
    ...cats.map(([c,n]) => el("div",{ class:"cat"+(currentCat===c?" active":""), onclick:()=>{currentCat=c;render();} },
       el("span",{},"📁 "+c), el("span",{},n)))
  );
  $("cat-list").replaceChildren(...cats.map(([c]) => el("option",{ value:c })));

  const q = $("search").value.trim().toLowerCase();
  const items = vault.entries
    .filter(e => currentCat==="__all" || (e.cat||"General")===currentCat)
    .filter(e => !q || [e.name,e.user,e.url,e.notes,e.cat].some(f => (f||"").toLowerCase().includes(q)))
    .sort((a,b)=>a.name.localeCompare(b.name));

  const list = $("list");
  if (!items.length){
    list.replaceChildren(el("div",{class:"empty"}, vault.entries.length ? "Sin resultados." : "Tu bóveda está vacía. Pulsa «＋ Nueva entrada» para añadir la primera."));
    return;
  }
  list.replaceChildren(...items.map(e => {
    const url = safeUrl(e.url);
    const actions = el("div",{class:"actions"},
      el("button",{class:"btn icon",title:"Copiar usuario",onclick:()=>copy(e.user,"Usuario")},"👤"),
      el("button",{class:"btn icon",title:"Copiar contraseña",onclick:()=>copy(e.pass,"Contraseña")},"🔑"),
      ...(url ? [el("button",{class:"btn icon",title:"Abrir URL",onclick:()=>window.open(url,"_blank","noopener,noreferrer")},"↗")] : []),
      el("button",{class:"btn icon",title:"Editar",onclick:()=>openEntry(e.id)},"✎")
    );
    return el("div",{class:"item"},
      el("div",{class:"avatar"}, (e.name[0]||"?").toUpperCase()),
      el("div",{}, el("div",{class:"name"},e.name), el("div",{class:"sub"}, [e.user, e.url].filter(Boolean).join(" · ") || (e.cat||"General"))),
      actions);
  }));
}

/* ===================== Portapapeles ===================== */
let clipTimer;
async function copy(text, label){
  if (!text) return toast(label + " vacío");
  try {
    await navigator.clipboard.writeText(text);
    toast(label + " copiado · se borrará en " + CONFIG.clipboardClearSeconds + " s");
    clearTimeout(clipTimer);
    clipTimer = setTimeout(async () => {
      try { if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText(""); }
      catch { try { await navigator.clipboard.writeText(""); } catch {} }
    }, CONFIG.clipboardClearSeconds * 1000);
  } catch { toast("No se pudo acceder al portapapeles"); }
}

/* ===================== Generador y fortaleza ===================== */
const SETS = { lower:"abcdefghijkmnopqrstuvwxyz", upper:"ABCDEFGHJKLMNPQRSTUVWXYZ", digits:"23456789", symbols:"!@#$%^&*()-_=+[]{};:,.?/" };
const SETS_FULL = { lower:"abcdefghijklmnopqrstuvwxyz", upper:"ABCDEFGHIJKLMNOPQRSTUVWXYZ", digits:"0123456789" };
function randInt(max){ // sin sesgo de módulo
  const lim = Math.floor(0x100000000 / max) * max, a = new Uint32Array(1);
  do crypto.getRandomValues(a); while (a[0] >= lim);
  return a[0] % max;
}
function generate(o){
  const pools = Object.keys(SETS).filter(k => o[k]).map(k => o.noAmbiguous || k==="symbols" ? SETS[k] : SETS_FULL[k]);
  if (!pools.length) return "";
  const all = pools.join("");
  const chars = pools.map(p => p[randInt(p.length)]);  // al menos uno de cada grupo
  while (chars.length < o.length) chars.push(all[randInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i--){ const j = randInt(i+1); [chars[i],chars[j]] = [chars[j],chars[i]]; }
  return chars.slice(0, o.length).join("");
}
function strength(pw){
  if (!pw) return { score:0, bits:0, label:"" };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26; if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;    if (/[^A-Za-z0-9]/.test(pw)) pool += 32;
  let bits = pw.length * Math.log2(pool || 1);
  if (/(.)\1{2,}/.test(pw)) bits -= 10;
  if (/^(password|contraseña|123456|qwerty|admin)/i.test(pw)) bits = Math.min(bits, 10);
  const score = bits < 28 ? 0 : bits < 45 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { score, bits: Math.max(0, Math.round(bits)), label: ["Muy débil","Débil","Aceptable","Fuerte","Muy fuerte"][score] };
}
function paintMeter(barId, labelId, pw){
  const s = strength(pw), colors = ["#f85149","#f85149","#d29922","#3fb950","#3fb950"];
  $(barId).style.width = pw ? ((s.score+1)*20)+"%" : "0";
  $(barId).style.background = colors[s.score];
  $(labelId).textContent = pw ? `${s.label} · ~${s.bits} bits de entropía` : "";
}
function buildGenerator(container, onUse){
  const o = { length:20, lower:true, upper:true, digits:true, symbols:true, noAmbiguous:true };
  const out = el("input",{ class:"mono", readonly:"" });
  const lenLbl = el("span",{}, o.length);
  const range = el("input",{ type:"range", min:"8", max:"64", value:String(o.length) });
  const regen = () => { out.value = generate(o); };
  range.addEventListener("input", () => { o.length = +range.value; lenLbl.textContent = o.length; regen(); });
  const chk = (k, txt) => { const c = el("input",{type:"checkbox"}); c.checked = o[k]; c.addEventListener("change",()=>{o[k]=c.checked;regen();}); return el("label",{},c,txt); };
  container.replaceChildren(
    el("div",{class:"row"}, out,
      el("button",{class:"btn icon",title:"Regenerar",onclick:regen},"↻"),
      onUse ? el("button",{class:"btn primary",onclick:()=>onUse(out.value)},"Usar")
            : el("button",{class:"btn",onclick:()=>copy(out.value,"Contraseña")},"Copiar")),
    el("div",{style:"display:flex;align-items:center;gap:10px;margin-top:10px"}, el("span",{},"Longitud:"), lenLbl, range),
    el("div",{class:"opts"}, chk("lower","a-z"), chk("upper","A-Z"), chk("digits","0-9"), chk("symbols","!@#…"), chk("noAmbiguous","Sin ambiguos (l, 1, O, 0)"))
  );
  regen();
}

/* ===================== Modal de entrada ===================== */
function openEntry(id){
  editingId = id || null;
  const e = id ? vault.entries.find(x => x.id === id) : {};
  $("entry-title").textContent = id ? "Editar entrada" : "Nueva entrada";
  $("e-name").value = e.name || ""; $("e-cat").value = e.cat || (currentCat!=="__all" ? currentCat : "");
  $("e-user").value = e.user || ""; $("e-pass").value = e.pass || "";
  $("e-url").value = e.url || "";   $("e-notes").value = e.notes || "";
  $("e-pass").type = "password"; show("e-gen", false); show("e-delete", !!id); $("e-err").textContent = "";
  paintMeter("e-meter","e-meter-label",$("e-pass").value);
  show("modal-entry"); setTimeout(()=>$("e-name").focus(), 30);
}
async function saveEntry(){
  const name = $("e-name").value.trim();
  if (!name){ $("e-err").textContent = "El nombre es obligatorio."; return; }
  const url = $("e-url").value.trim();
  const data = { name, cat: $("e-cat").value.trim() || "General", user: $("e-user").value, pass: $("e-pass").value,
                 url, notes: $("e-notes").value, updated: new Date().toISOString() };
  if (editingId) Object.assign(vault.entries.find(x => x.id === editingId), data);
  else vault.entries.push({ id: crypto.randomUUID(), created: data.updated, ...data });
  closeModals(); render(); await persist(); toast("Guardado");
}
async function deleteEntry(){
  if (!editingId) return;
  const e = vault.entries.find(x => x.id === editingId);
  if (!confirm(`¿Eliminar «${e.name}»? Esta acción no se puede deshacer.`)) return;
  vault.entries = vault.entries.filter(x => x.id !== editingId);
  (vault.deleted = vault.deleted || {})[editingId] = new Date().toISOString();
  closeModals(); render(); await persist(); toast("Eliminada");
}
let pwResolve = null;
function askPassword(title, label){
  return new Promise(resolve => {
    if (pwResolve) pwResolve(null);
    pwResolve = resolve;
    $("pw-title").textContent = title; $("pw-label").textContent = label; $("pw-input").value = "";
    show("modal-pw"); setTimeout(() => $("pw-input").focus(), 30);
  });
}
function finishPassword(value){
  const r = pwResolve; pwResolve = null; show("modal-pw", false); $("pw-input").value = "";
  if (r) r(value);
}
function closeModals(force){ if (pwResolve) finishPassword(null); ["modal-entry","modal-gen","modal-changepw","modal-passkeys","modal-upgrade"].forEach(m => show(m,false));
  if (force === true || $("rc-ack").checked){ show("modal-recovery", false); $("rc-code").textContent = ""; } $("e-pass").value=""; ["cp-old","cp-new","cp-new2"].forEach(i=>$(i).value=""); }

/* ===================== Exportar / importar / cambiar contraseña ===================== */
async function exportVault(){
  const blob = buildBlob(await encryptData());
  const a = el("a",{ href: URL.createObjectURL(new Blob([JSON.stringify(blob,null,2)],{type:"application/json"})),
                     download: "boveda-" + new Date().toISOString().slice(0,10) + ".json" });
  a.click(); setTimeout(()=>URL.revokeObjectURL(a.href), 1000);
  toast("Copia cifrada exportada");
}
/* ---- Importación: copia cifrada de esta app, JSON plano, o exportación de KeePassXC (HTML / CSV) ---- */
function normEntry(e){
  const s = v => (v == null ? "" : String(v));
  const now = new Date().toISOString();
  return { id: crypto.randomUUID(), name: s(e.name).trim().slice(0,120) || "(sin nombre)", cat: s(e.cat).trim() || "Importado",
           user: s(e.user).trim(), pass: s(e.pass), url: s(e.url).trim(), notes: s(e.notes),
           created: e.created || now, updated: now };
}
function parseKeePassHtml(text){
  const doc = new DOMParser().parseFromString(text, "text/html");
  const map = { "usuario":"user","username":"user","contraseña":"pass","password":"pass","url":"url","notas":"notes","notes":"notes" };
  return [...doc.querySelectorAll("table caption")].map(cap => {
    const e = { name: cap.textContent, cat: "KeePass" };
    cap.parentElement.querySelectorAll(":scope > tbody > tr, :scope > tr").forEach(tr => {
      const th = tr.querySelector("th"), td = tr.querySelector("td");
      if (!th || !td) return;
      td.querySelectorAll("br").forEach(b => b.replaceWith("\n"));
      const k = map[th.textContent.trim().toLowerCase()];
      if (k) e[k] = td.textContent;
    });
    return e;
  });
}
function parseCsv(text){
  const rows = []; let row = [], f = "", q = false;
  for (let i = 0; i < text.length; i++){
    const c = text[i];
    if (q){ if (c === '"'){ if (text[i+1] === '"'){ f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"') q = true;
    else if (c === ","){ row.push(f); f = ""; }
    else if (c === "\n" || c === "\r"){ if (c === "\r" && text[i+1] === "\n") i++; row.push(f); rows.push(row); row = []; f = ""; }
    else f += c;
  }
  if (f || row.length){ row.push(f); rows.push(row); }
  const head = (rows.shift() || []).map(h => h.trim().toLowerCase());
  const col = names => head.findIndex(h => names.includes(h));
  const ix = { name: col(["title","título","name","nombre"]), cat: col(["group","grupo","category","categoría"]), user: col(["username","usuario","login"]),
               pass: col(["password","contraseña"]), url: col(["url","website"]), notes: col(["notes","notas"]) };
  if (ix.name < 0 || ix.pass < 0) throw new Error("El CSV no tiene columnas Title/Password reconocibles.");
  return rows.filter(r => r.some(v => v.trim())).map(r => Object.fromEntries(Object.entries(ix).map(([k,i]) => [k, i >= 0 ? (r[i] || "") : ""])))
             .map(e => ({ ...e, cat: (e.cat || "").replace(/^(Root|Raíz)\/?/i, "") || "KeePass" }));
}
async function importVault(file){
  try {
    const text = await file.text(), name = file.name.toLowerCase();
    let incoming, plain = true;
    if (/\.html?$/.test(name)) incoming = parseKeePassHtml(text);
    else if (name.endsWith(".csv")) incoming = parseCsv(text);
    else {
      const obj = JSON.parse(text);
      if (obj.salt && obj.iv && obj.data){
        plain = false;
        const pw = await askPassword("Importar copia cifrada", "Contraseña maestra con la que se exportó la copia:");
        if (pw === null) return;
        let dec;
        if (obj.v === 2){
          const r = await openV2(obj, pw);   // en modo llave pedirá también la llave de acceso
          const k = await crypto.subtle.importKey("raw", r.dek, "AES-GCM", false, ["decrypt"]);
          try { dec = JSON.parse(new TextDecoder().decode(await openBox(k, { iv: obj.iv, ct: obj.data }, AAD_DATA()))); }
          catch { throw new Error("La copia no corresponde a tu cuenta."); }
        } else {
          const key = await deriveKey(pw, unb64(obj.salt), obj.iter || CONFIG.pbkdf2Iterations);
          try { dec = await decryptBlob(obj, key); } catch { throw new Error("Contraseña incorrecta o copia de otro usuario."); }
        }
        const ids = new Set(vault.entries.map(e => e.id)); let n = 0;
        dec.entries.forEach(e => { if (!ids.has(e.id)){ vault.entries.push(e); n++; } });
        render(); await persist(); toast(`${n} entradas importadas`); return;
      }
      incoming = Array.isArray(obj) ? obj : obj.entries;
      if (!Array.isArray(incoming)) throw new Error("Formato JSON no reconocido.");
    }
    if (!incoming.length) throw new Error("No se encontraron entradas en el archivo.");
    // Evita duplicados exactos (mismo nombre, usuario, contraseña y URL)
    const key = e => [e.name, e.user, e.pass, e.url].map(v => (v || "").trim()).join("\u0000");
    const seen = new Set(vault.entries.map(key));
    const fresh = incoming.map(normEntry).filter(e => !seen.has(key(e)) && seen.add(key(e)));
    if (!confirm(`Se importarán ${fresh.length} entradas (${incoming.length - fresh.length} duplicadas se omiten). ¿Continuar?`)) return;
    vault.entries.push(...fresh);
    render(); await persist();
    if (plain) alert(`${fresh.length} entradas importadas y cifradas.\n\nIMPORTANTE: el archivo «${file.name}» contiene tus contraseñas sin cifrar. Bórralo ahora (y vacía la papelera).`);
  } catch (e){ toast("⚠ " + e.message, 5000); }
  finally { $("import-file").value = ""; }
}
async function changeMaster(){
  const err = $("cp-err"); err.textContent = "";
  try {
    const oldKey = await deriveKey($("cp-old").value, keyring.salt, keyring.iter);
    try { await openBox(oldKey, keyring.enc, AAD_KR(keyring.mode)); } catch { throw new Error("La contraseña actual no es correcta."); }
    const np = $("cp-new").value;
    if (np.length < 12) throw new Error("Mínimo 12 caracteres.");
    if (np !== $("cp-new2").value) throw new Error("Las contraseñas no coinciden.");
    if (strength(np).score < 3) throw new Error("La nueva contraseña es demasiado débil.");
    const prev = { salt: keyring.salt, kpw: keyring.kpw, iter: keyring.iter, enc: keyring.enc };
    keyring.salt = rand(16); keyring.iter = KDF_ITER(); keyring.kpw = await deriveKey(np, keyring.salt, keyring.iter);
    try { await sealKeyring(); if (!await persist()) throw new Error("No se pudo guardar."); }
    catch (e){ Object.assign(keyring, prev); throw e; }
    closeModals(); toast("Contraseña maestra cambiada");
  } catch (e){ err.textContent = e.message; }
}

/* ===================== Eventos ===================== */
$("btn-login").onclick = login;
$("btn-unlock").onclick = unlock;
$("master").onkeydown = e => { if (e.key==="Enter") existingBlob ? unlock() : $("master2").focus(); };
$("master").oninput = () => paintMeter("master-meter","master-meter-label",$("master").value);
$("master2").onkeydown = e => { if (e.key==="Enter") unlock(); };
$("btn-logout-1").onclick = logout;
$("btn-logout-2").onclick = logout;
$("btn-totp").onclick = submitTotp;
$("totp-code").onkeydown = e => { if (e.key==="Enter") submitTotp(); };
$("totp-lost").onclick = resetTotp;
$("btn-logout").onclick = logout;
$("btn-lock").onclick = () => lock();
$("btn-add").onclick = () => openEntry();
$("search").oninput = render;
$("e-save").onclick = saveEntry;
$("e-cancel").onclick = closeModals;
$("e-delete").onclick = deleteEntry;
$("e-toggle").onclick = () => { $("e-pass").type = $("e-pass").type==="password" ? "text" : "password"; };
$("e-pass").oninput = () => paintMeter("e-meter","e-meter-label",$("e-pass").value);
$("e-gen-toggle").onclick = () => {
  const box = $("e-gen"), open = box.classList.contains("hidden");
  show("e-gen", open);
  if (open) buildGenerator(box, v => { $("e-pass").value = v; $("e-pass").type="text"; paintMeter("e-meter","e-meter-label",v); show("e-gen",false); });
};
$("tool-gen").onclick = () => { buildGenerator($("gen-standalone")); show("modal-gen"); };
$("gen-close").onclick = closeModals;
$("tool-export").onclick = exportVault;
$("tool-import").onclick = () => $("import-file").click();
$("import-file").onchange = e => e.target.files[0] && importVault(e.target.files[0]);
$("tool-changepw").onclick = () => { $("cp-err").textContent=""; show("modal-changepw"); };
$("cp-cancel").onclick = closeModals;
$("cp-save").onclick = changeMaster;
$("recovery-link").onclick = () => { recoveryMode = !recoveryMode; prepareUnlock(); };
$("recovery-code").onkeydown = e => { if (e.key === "Enter") unlock(); };
$("tool-passkeys").onclick = openPasskeys;
$("pk-add").onclick = onAddPasskey;
$("pk-close").onclick = () => show("modal-passkeys", false);
$("pk-regen").onclick = async () => {
  if (!confirm("Se generará un código de recuperación nuevo y el anterior dejará de servir. ¿Continuar?")) return;
  try { const code = await regenerateRecovery(); show("modal-passkeys", false); showRecoveryCode(code); } catch (e){ $("pk-err").textContent = e.message; }
};
$("up-now").onclick = () => { show("modal-upgrade", false); openPasskeys(); };
$("up-later").onclick = () => { show("modal-upgrade", false); toast("Puedes activarla cuando quieras en 🔑 Llaves de acceso", 4000); };
$("rc-ack").onchange = () => { $("rc-close").disabled = !$("rc-ack").checked; };
$("rc-close").onclick = () => { if ($("rc-ack").checked){ show("modal-recovery", false); $("rc-code").textContent = ""; } };
$("rc-copy").onclick = () => copy($("rc-code").textContent, "Código de recuperación");
$("rc-download").onclick = () => {
  const txt = "Código de recuperación de la Bóveda de contraseñas\n" + $("rc-code").textContent + "\n\nGuárdalo fuera de la bóveda (papel, caja fuerte). Junto con tu contraseña maestra permite abrir la bóveda si pierdes tu llave de acceso.\n";
  const a = el("a",{ href: URL.createObjectURL(new Blob([txt],{type:"text/plain"})), download: "boveda-codigo-recuperacion.txt" });
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
$("btn-reconnect").onclick = reconnect;
$("pw-ok").onclick = () => finishPassword($("pw-input").value);
$("pw-cancel").onclick = () => finishPassword(null);
$("pw-input").onkeydown = e => { if (e.key === "Enter") finishPassword($("pw-input").value); };
document.querySelectorAll(".overlay").forEach(o => o.addEventListener("mousedown", e => { if (e.target === o && o.id !== "modal-recovery") closeModals(); }));
document.addEventListener("keydown", e => {
  if (e.key === "Escape") closeModals();
  if (e.ctrlKey && e.key.toLowerCase() === "l" && vaultKey){ e.preventDefault(); lock(); }
});
// Bloquea al ocultar la pestaña durante más de 1 minuto
let hiddenAt = 0;
document.addEventListener("visibilitychange", () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (vaultKey && Date.now() - hiddenAt > 60000) lock();
});

/* ===================== App instalable (PWA) ===================== */
let installEvt = null;
window.addEventListener("beforeinstallprompt", e => { e.preventDefault(); installEvt = e; show("btn-install"); });
window.addEventListener("appinstalled", () => { installEvt = null; show("btn-install", false); toast("App instalada"); });
$("btn-install").onclick = async () => { if (!installEvt) return; installEvt.prompt(); await installEvt.userChoice; installEvt = null; show("btn-install", false); };
if ("serviceWorker" in navigator && window.isSecureContext){
  navigator.serviceWorker.register("sw.js").catch(() => {});
}

if (!window.isSecureContext){
  document.body.innerHTML = "<div class='center'><div class='card'><h1>Se requiere HTTPS</h1><p>Esta app usa Web Crypto y Google Identity Services, que solo funcionan en https:// o en http://localhost.</p></div></div>";
} else if (window.google && google.accounts) { initGoogle(); }
else { const g = document.getElementById("gis"); if (g) g.addEventListener("load", initGoogle); }

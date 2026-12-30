(() => {
  "use strict";

  // Wire frame flag bits
  const FLAG_DATA = 0x01;
  const FLAG_FINAL = 0x02;
  const FLAG_COMPRESSED = 0x04;
  const FLAG_ENCRYPTED = 0x08;
  const HEADER_BYTES = 5; // [1B flags][4B uint32 BE chunk_index]
  const WS_CHUNK_SIZE = 960 * 1024; // 960 KB (just under 1 MB WS limit — halves Render CPU overhead!)
  const RTC_FALLBACK_MS = 8000;     // Give Jio/Airtel mobile CGNAT/IPv6 enough time to punch P2P!
  const SESSION_KEY = "direct_tunnel_session_v2";

  const BASE32_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  const SAS_EMOJIS = [
    "🦊", "🌊", "🚀", "🍀", "⚡", "🎯", "🔥", "🌙",
    "🐳", "🌲", "💎", "🎵", "🦋", "☀️", "🧩", "🛡️",
  ];
  const SKIP_COMPRESS_EXT = /\.(zip|gz|tgz|bz2|xz|7z|rar|zst|mov|mp4|mkv|webm|avi|jpg|jpeg|png|webp|gif|heic|mp3|aac|flac|pdf)$/i;

  const isMobile = /iPhone|iPad|iPod|Android/i.test(navigator.userAgent)
    || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  const hasCrypto = Boolean(window.isSecureContext && window.crypto && window.crypto.subtle);
  const hasSavePicker = Boolean(window.isSecureContext && typeof window.showSaveFilePicker === "function");
  const hasDecompressStream = typeof DecompressionStream === "function";

  // --- DOM Helpers (strict textContent, never innerHTML) ---
  const $ = (id) => document.getElementById(id);
  const el = {
    statusPill: $("statusPill"),
    statusText: $("statusText"),
    insecureBanner: $("insecureBanner"),
    modeSendBtn: $("modeSendBtn"),
    modeRecvBtn: $("modeRecvBtn"),
    roomInput: $("roomInput"),
    connectBtn: $("connectBtn"),
    shareActions: $("shareActions"),
    shareSummary: $("shareSummary"),
    copyLinkBtn: $("copyLinkBtn"),
    newRoomBtn: $("newRoomBtn"),
    sasBar: $("sasBar"),
    sasEmoji: $("sasEmoji"),
    sendView: $("sendView"),
    dropzone: $("dropzone"),
    dropTitle: $("dropTitle"),
    fileInput: $("fileInput"),
    sendQueueBox: $("sendQueueBox"),
    sendActiveRow: $("sendActiveRow"),
    sendFileName: $("sendFileName"),
    sendFileMeta: $("sendFileMeta"),
    sendPauseBtn: $("sendPauseBtn"),
    sendProgressFill: $("sendProgressFill"),
    recvView: $("recvView"),
    recvWaiting: $("recvWaiting"),
    approveCard: $("approveCard"),
    approveName: $("approveName"),
    approveMeta: $("approveMeta"),
    approveNote: $("approveNote"),
    acceptBtn: $("acceptBtn"),
    acceptStreamBtn: $("acceptStreamBtn"),
    declineBtn: $("declineBtn"),
    recvActiveRow: $("recvActiveRow"),
    recvFileName: $("recvFileName"),
    recvFileMeta: $("recvFileMeta"),
    recvPauseBtn: $("recvPauseBtn"),
    recvProgressFill: $("recvProgressFill"),
    statusLine: $("statusLine"),
    completedList: $("completedList"),
  };

  // --- Session & Crypto State ---
  let mode = "send"; // "send" | "receiver"
  let roomId = "";
  let urlKeyBytes = null;     // 32B key from #k= fragment
  let aesKey = null;          // CryptoKey (AES-256-GCM) for binary chunks (counter nonce)
  let ctrlKey = null;         // Separate CryptoKey (AES-256-GCM) for control JSON (random 12B IV)
  let noncePrefix = null;     // Uint8Array(8)
  let ecdhPair = null;        // Reused per room
  let keyReady = false;
  let peerToken = null;
  let ws = null;
  let authCompleted = false;
  let connectAttempts = 0;
  let reconnectTimer = null;
  let pingTimer = null;
  let peerOnline = false;
  let insecureLanAllowed = false;

  // WebRTC state
  let pc = null;
  let dcCtrl = null;
  let dcData = null;
  let pendingIce = [];
  let remoteDescSet = false;
  let transport = "none"; // "webrtc" | "ws" | "none" (NEVER mutated to "tier2"!)
  let rtcFallbackTimer = null;
  let rtcDisconnectTimer = null;
  let rtcStarted = false;

  // Transfer state
  const sendQueue = [];
  let activeSend = null;
  let activeRecv = null;
  let pendingManifest = null;
  let recvChain = Promise.resolve();
  let wakeLock = null;
  let audioCtx = null;
  let transferBusy = false;
  const baseTitle = document.title;

  function fmtBytes(b) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let v = Math.max(0, Number(b) || 0);
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return (i === 0 ? Math.round(v) : v.toFixed(v < 10 && i >= 2 ? 2 : 1)) + " " + units[i];
  }

  function fmtEta(sec) {
    if (!isFinite(sec) || sec <= 0) return "";
    const s = Math.round(sec);
    if (s < 60) return s + "s left";
    const m = Math.floor(s / 60);
    return m + "m " + (s % 60) + "s left";
  }

  function setPill(text, cls) {
    el.statusText.textContent = text;
    el.statusPill.className = "pill " + cls;
  }

  function setStatus(text, cls = "") {
    el.statusLine.textContent = text;
    el.statusLine.className = "status-line" + (cls ? " " + cls : "");
  }

  function setTabProgress(pct, speedBps) {
    if (pct === null) {
      document.title = baseTitle;
      return;
    }
    if (pct >= 100) {
      document.title = "✓ Done — " + baseTitle;
      return;
    }
    document.title = pct.toFixed(0) + "% • " + fmtBytes(speedBps) + "/s — " + baseTitle;
  }

  function unlockAudio() {
    if (!audioCtx && (window.AudioContext || window.webkitAudioContext)) {
      try {
        audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      } catch (_) {}
    }
    if (audioCtx && audioCtx.state === "suspended") {
      audioCtx.resume().catch(() => {});
    }
  }

  document.addEventListener("pointerdown", unlockAudio, { once: true, passive: true });

  function playChime() {
    try {
      if (!audioCtx) return;
      if (audioCtx.state === "suspended") audioCtx.resume().catch(() => {});
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(660, audioCtx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(880, audioCtx.currentTime + 0.14);
      gain.gain.setValueAtTime(0.05, audioCtx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + 0.25);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start();
      osc.stop(audioCtx.currentTime + 0.26);
    } catch (_) {}
  }

  async function requestWakeLock() {
    if (!("wakeLock" in navigator)) return;
    try {
      wakeLock = await navigator.wakeLock.request("screen");
      wakeLock.addEventListener("release", () => { wakeLock = null; });
    } catch (_) {}
  }

  async function releaseWakeLock() {
    if (wakeLock) {
      try { await wakeLock.release(); } catch (_) {}
      wakeLock = null;
    }
  }

  let userClosedRoom = false;

  function fmtSpeed(bps) {
    const mbps = (bps * 8) / 1000000;
    return fmtBytes(bps) + "/s (" + mbps.toFixed(mbps < 10 ? 1 : 0) + " Mbps)";
  }

  const SESSION_TTL_MS = 15 * 60 * 1000;

  function saveSession() {
    if (!roomId || !peerToken) return;
    try {
      localStorage.setItem(SESSION_KEY, JSON.stringify({
        roomId,
        mode,
        peerToken,
        key: urlKeyBytes ? toB64Url(urlKeyBytes) : null,
        savedAt: Date.now(),
      }));
    } catch (_) {}
  }

  function clearSession() {
    try { localStorage.removeItem(SESSION_KEY); } catch (_) {}
  }

  function loadSession() {
    try {
      const raw = localStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const data = JSON.parse(raw);
      if (!data || !data.savedAt || (Date.now() - data.savedAt) > SESSION_TTL_MS) {
        localStorage.removeItem(SESSION_KEY);
        return null;
      }
      return data;
    } catch (_) {
      return null;
    }
  }

  function triggerReconnectIfNeeded() {
    if (userClosedRoom || !roomId || !peerToken) return;
    if (!ws || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING) {
      clearTimeout(reconnectTimer);
      connectRoom(mode === "send" ? "create" : "join", true);
    } else if (ws.readyState === WebSocket.OPEN) {
      try { ws.send('{"type":"ping"}'); } catch (_) {}
    }
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      if (transferBusy && !wakeLock) requestWakeLock();
      triggerReconnectIfNeeded();
    }
  });

  window.addEventListener("online", () => {
    triggerReconnectIfNeeded();
  });

  window.addEventListener("beforeunload", (e) => {
    if (transferBusy) {
      e.preventDefault();
      e.returnValue = "";
    }
  });

  // --- Base64URL & Room Code Helpers ---
  function toB64Url(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function fromB64Url(str) {
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function generateRoomCode() {
    const buf = new Uint8Array(8);
    crypto.getRandomValues(buf);
    let raw = "";
    for (let i = 0; i < 8; i++) raw += BASE32_ALPHABET[buf[i] & 31];
    return raw.slice(0, 4) + "-" + raw.slice(4);
  }

  function normalizeRoomId(input) {
    const stripped = input.trim().replace(/[^A-Za-z0-9_-]/g, "").slice(0, 48);
    // Uppercase 8-char manual Base32 codes so mobile keyboard casing never fails lookup
    if (stripped.length === 8 && /^[A-Za-z0-9]+$/.test(stripped)) {
      return stripped.toUpperCase();
    }
    return stripped;
  }

  function buildShareUrl() {
    const url = new URL(window.location.href);
    url.search = "?room=" + encodeURIComponent(roomId);
    url.hash = urlKeyBytes ? "k=" + toB64Url(urlKeyBytes) : "";
    return url.toString();
  }

  function sanitizePickerName(name) {
    const cleaned = String(name || "download.bin").replace(/[\\/:*?"<>|\r\n\u202a-\u202e\u2066-\u2069]/g, "_").replace(/^\.+/, "").trim();
    return cleaned || "download.bin";
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {}
    }
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      ta.style.fontSize = "16px";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      ta.setSelectionRange(0, text.length);
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    } catch (_) {
      return false;
    }
  }

  // --- Crypto (Dedicated chunk AES key + control AES key + unique per-transfer nonces) ---
  async function deriveSessionMaterial(rawSecretBytes, infoLabel) {
    const baseKey = await crypto.subtle.importKey("raw", rawSecretBytes, "HKDF", false, ["deriveBits", "deriveKey"]);
    const salt = new TextEncoder().encode("direct-tunnel-v2|" + roomId);

    aesKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: new TextEncoder().encode(infoLabel + "|chunk") },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    ctrlKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: new TextEncoder().encode(infoLabel + "|ctrl") },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    const prefixBits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt, info: new TextEncoder().encode(infoLabel + "|nonce") },
      baseKey,
      64
    );
    noncePrefix = new Uint8Array(prefixBits);
    keyReady = true;

    // 4-emoji SAS (16 bits) derived from shared key transcript
    const sasBits = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt, info: new TextEncoder().encode("sas-v2") },
        baseKey,
        32
      )
    );
    const emojis = [0, 1, 2, 3].map((i) => SAS_EMOJIS[sasBits[i] % SAS_EMOJIS.length]).join(" ");
    el.sasEmoji.textContent = emojis;
    el.sasBar.classList.remove("hidden");
  }

  function makeChunkNonce(transferIdBytes, chunkIndex) {
    // XOR transferIdBytes (8B random per file) into noncePrefix -> globally unique per (file, chunk)!
    const nonce = new Uint8Array(12);
    for (let i = 0; i < 8; i++) {
      nonce[i] = noncePrefix[i] ^ transferIdBytes[i];
    }
    new DataView(nonce.buffer).setUint32(8, chunkIndex >>> 0, false);
    return nonce;
  }

  function makeAad(transferIdBytes, chunkIndex, flags, totalSize) {
    const aad = new Uint8Array(21);
    aad.set(transferIdBytes, 0);
    const dv = new DataView(aad.buffer);
    dv.setUint32(8, chunkIndex >>> 0, false);
    dv.setUint8(12, flags);
    dv.setUint32(13, Math.floor(totalSize / 0x100000000), false);
    dv.setUint32(17, totalSize >>> 0, false);
    return aad;
  }

  async function encryptChunk(plainBytes, transferIdBytes, chunkIndex, flags, totalSize) {
    const iv = makeChunkNonce(transferIdBytes, chunkIndex);
    const aad = makeAad(transferIdBytes, chunkIndex, flags, totalSize);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, aesKey, plainBytes);
    return new Uint8Array(ct);
  }

  async function decryptChunk(cipherBytes, transferIdBytes, chunkIndex, flags, totalSize) {
    const iv = makeChunkNonce(transferIdBytes, chunkIndex);
    const aad = makeAad(transferIdBytes, chunkIndex, flags, totalSize);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, aesKey, cipherBytes);
    return new Uint8Array(pt);
  }

  async function encryptCtrlJson(obj) {
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const pt = new TextEncoder().encode(JSON.stringify(obj));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, ctrlKey, pt));
    return { iv: toB64Url(iv), ct: toB64Url(ct) };
  }

  async function decryptCtrlJson(enc) {
    const iv = fromB64Url(enc.iv);
    const ct = fromB64Url(enc.ct);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, ctrlKey, ct);
    return JSON.parse(new TextDecoder().decode(pt));
  }

  async function sha256Bytes(bytes) {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  }

  async function sha256Hex(bytes) {
    const d = await sha256Bytes(bytes);
    return Array.from(d).map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function probeCompressible(file) {
    if (SKIP_COMPRESS_EXT.test(file.name)) return false;
    if (typeof CompressionStream !== "function") return false;
    if (file.size < 64 * 1024) return false;
    try {
      const sample = file.slice(0, 64 * 1024);
      const stream = sample.stream().pipeThrough(new CompressionStream("gzip"));
      const compressed = await new Response(stream).arrayBuffer();
      return compressed.byteLength < 64 * 1024 * 0.8;
    } catch (_) {
      return false;
    }
  }

  async function packFrame(flags, chunkIndex, payloadBytes, transferIdBytes, totalSize, encrypt) {
    const finalFlags = encrypt ? (flags | FLAG_ENCRYPTED) : (flags & ~FLAG_ENCRYPTED);
    const body = encrypt
      ? await encryptChunk(payloadBytes, transferIdBytes, chunkIndex, finalFlags, totalSize)
      : payloadBytes;
    const frame = new Uint8Array(HEADER_BYTES + body.byteLength);
    frame[0] = finalFlags;
    new DataView(frame.buffer).setUint32(1, chunkIndex >>> 0, false);
    frame.set(body, HEADER_BYTES);
    return frame;
  }

  // --- Mode Switching ---
  function setMode(nextMode) {
    mode = nextMode;
    const isSend = mode === "send";
    el.modeSendBtn.classList.toggle("active", isSend);
    el.modeRecvBtn.classList.toggle("active", !isSend);
    el.modeSendBtn.setAttribute("aria-selected", String(isSend));
    el.modeRecvBtn.setAttribute("aria-selected", String(!isSend));
    el.sendView.classList.toggle("hidden", !isSend);
    el.recvView.classList.toggle("hidden", isSend);
    if (!ws) {
      el.connectBtn.textContent = isSend ? "Create" : "Join";
    }
  }

  function lockConnectionControls(locked) {
    el.modeSendBtn.disabled = locked;
    el.modeRecvBtn.disabled = locked;
    el.roomInput.disabled = locked;
    el.connectBtn.disabled = locked;
  }

  el.modeSendBtn.addEventListener("click", () => { if (!ws) setMode("send"); });
  el.modeRecvBtn.addEventListener("click", () => { if (!ws) setMode("receiver"); });
  el.roomInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !el.connectBtn.disabled) {
      e.preventDefault();
      el.connectBtn.click();
    }
  });

  // --- Signaling & Room Connect (with Render Free cold-start wake-up retry) ---
  function sendCtrl(obj) {
    if (transport === "webrtc" && dcCtrl && dcCtrl.readyState === "open") {
      dcCtrl.send(JSON.stringify(obj));
      return true;
    }
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(obj));
      return true;
    }
    return false;
  }

  function sendWsJson(obj) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(obj));
      return true;
    }
    return false;
  }

  function connectRoom(action, isRetry = false) {
    if (!hasCrypto && !insecureLanAllowed) {
      setStatus("HTTPS required for end-to-end encryption.", "err");
      return;
    }
    const raw = normalizeRoomId(el.roomInput.value);
    if (raw.length < 8) {
      if (action === "create") {
        const generated = generateRoomCode();
        el.roomInput.value = generated;
        roomId = normalizeRoomId(generated);
      } else {
        setStatus("Enter a valid 8+ character room code.", "err");
        return;
      }
    } else {
      if (roomId && roomId !== raw) {
        peerToken = null;
        ecdhPair = null;
        keyReady = false;
        aesKey = null;
        ctrlKey = null;
      }
      roomId = raw;
    }

    clearTimeout(reconnectTimer);
    if (!isRetry) connectAttempts = 0;
    authCompleted = false;

    const wsScheme = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = wsScheme + "//" + window.location.host + "/ws/" + encodeURIComponent(roomId);
    setPill(isRetry ? "Waking server…" : "Connecting…", "pill-wait");
    setStatus(isRetry ? "Server is waking up (free tier cold start) — retrying…" : "Opening room…");
    lockConnectionControls(true);

    const socket = new WebSocket(wsUrl);
    ws = socket;
    socket.binaryType = "arraybuffer";

    socket.onopen = () => {
      if (ws !== socket) return;
      socket.send(JSON.stringify({
        type: "auth",
        action,
        role: mode === "send" ? "sender" : "receiver",
        peer_token: peerToken || undefined,
      }));
      clearInterval(pingTimer);
      pingTimer = setInterval(() => {
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send('{"type":"ping"}');
        }
      }, 20000);
    };

    socket.onmessage = (ev) => {
      if (ws !== socket) return;
      if (ev.data instanceof ArrayBuffer) {
        if (mode === "receiver") {
          const copy = new Uint8Array(ev.data);
          recvChain = recvChain
            .then(() => handleIncomingBinary(copy))
            .catch((err) => abortReceiving("Receive error: " + (err && err.message ? err.message : err)));
        }
        return;
      }
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_) { return; }
      handleControlMessage(msg).catch((err) => {
        setStatus("Error: " + (err && err.message ? err.message : err), "err");
      });
    };

    socket.onerror = () => {};

    socket.onclose = (ev) => {
      if (ws !== socket) return;
      clearInterval(pingTimer);
      ws = null;

      // Auto-reconnect both on Render cold start AND after tab-switch / network blips!
      const shouldRetry = !userClosedRoom && ev.code !== 1000 && ev.code !== 1008;
      if (shouldRetry && connectAttempts < 12) {
        connectAttempts++;
        const delay = Math.min(8000, 1000 * connectAttempts);
        if (activeSend) {
          activeSend.pausedByDisconnect = true;
          if (!activeSend.disconnectPauseStart) activeSend.disconnectPauseStart = Date.now();
        }
        if (activeRecv && !activeRecv.disconnectPauseStart) {
          activeRecv.disconnectPauseStart = Date.now();
        }
        setPill(authCompleted ? "Reconnecting…" : "Waking server…", "pill-wait");
        setStatus(
          authCompleted
            ? "Connection paused — reconnecting in " + Math.round(delay / 1000) + "s (progress saved)…"
            : "Server is waking up — retrying in " + Math.round(delay / 1000) + "s…"
        );
        reconnectTimer = setTimeout(() => connectRoom(action, true), delay);
        return;
      }

      const rtcAlive = transport === "webrtc" && dcData && dcData.readyState === "open";
      if (!rtcAlive) {
        peerOnline = false;
        if (ev.code === 1000 || ev.code === 1008) {
          clearSession();
          abortActiveSend(ev.reason || "Room closed.");
          abortReceiving(ev.reason || "Room closed.");
          if (pendingManifest) {
            pendingManifest = null;
            el.approveCard.classList.add("hidden");
            el.recvWaiting.classList.remove("hidden");
          }
        }
        lockConnectionControls(false);
        el.connectBtn.textContent = mode === "send" ? "Create" : "Join";
        if (ev.code === 1000) {
          setPill("Closed", "pill-warn");
          setStatus(ev.reason || "Room closed.");
        } else {
          setPill("Disconnected", "pill-err");
          if (!el.statusLine.textContent) setStatus("Connection lost — tap Connect to resume.", "err");
        }
      }
    };
  }

  async function initKeyExchange() {
    if (!hasCrypto) return;
    if (keyReady) return;
    if (urlKeyBytes) {
      await deriveSessionMaterial(urlKeyBytes, "link-e2ee");
      return;
    }
    if (!ecdhPair) {
      ecdhPair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    }
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", ecdhPair.publicKey));
    sendWsJson({ type: "ecdh_pub", pub: toB64Url(rawPub) });
  }

  async function handleEcdhPub(pubB64) {
    if (!hasCrypto) return;
    // Block silent downgrade of a #k= link room into unauthenticated ECDH!
    if (urlKeyBytes) {
      const ok = window.confirm(
        "The other device joined with the room code instead of the full encrypted link.\n" +
        "Switch to code-based encryption? Compare the 4 icons on both screens before accepting!"
      );
      if (!ok) {
        setStatus("Blocked downgrade — ask the other device to open the full copied link.", "err");
        return;
      }
      urlKeyBytes = null;
      keyReady = false;
    }
    try {
      if (!ecdhPair) {
        ecdhPair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
        const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", ecdhPair.publicKey));
        sendWsJson({ type: "ecdh_pub", pub: toB64Url(rawPub) });
      }
      const peerPub = await crypto.subtle.importKey(
        "raw",
        fromB64Url(pubB64),
        { name: "ECDH", namedCurve: "P-256" },
        false,
        []
      );
      const shared = new Uint8Array(
        await crypto.subtle.deriveBits({ name: "ECDH", public: peerPub }, ecdhPair.privateKey, 256)
      );
      await deriveSessionMaterial(shared, "ecdh-e2ee");
      if (mode === "send" && peerOnline && !rtcStarted && transport === "none") {
        tryStartWebRTC();
      }
    } catch (_) {
      setStatus("Key exchange failed.", "err");
    }
  }

  // --- Hybrid Fast-Path: WebRTC P2P (with 3.5s fallback to WS Relay) ---
  function closeWebRTC() {
    clearTimeout(rtcFallbackTimer);
    clearTimeout(rtcDisconnectTimer);
    pendingIce = [];
    remoteDescSet = false;
    if (dcCtrl) {
      dcCtrl.onopen = null; dcCtrl.onmessage = null; dcCtrl.onclose = null; dcCtrl.onerror = null;
      try { dcCtrl.close(); } catch (_) {}
      dcCtrl = null;
    }
    if (dcData) {
      dcData.onopen = null; dcData.onmessage = null; dcData.onclose = null; dcData.onerror = null;
      try { dcData.close(); } catch (_) {}
      dcData = null;
    }
    if (pc) {
      pc.onicecandidate = null; pc.oniceconnectionstatechange = null; pc.ondatachannel = null;
      try { pc.close(); } catch (_) {}
      pc = null;
    }
    rtcStarted = false;
  }

  function flushPendingIce() {
    if (!pc || !remoteDescSet) return;
    while (pendingIce.length > 0) {
      const cand = pendingIce.shift();
      pc.addIceCandidate(new RTCIceCandidate(cand)).catch(() => {});
    }
  }

  function createPeerConnection() {
    const conn = new RTCPeerConnection({
      iceCandidatePoolSize: 4,
      iceServers: [
        { urls: "stun:stun.l.google.com:19302" },
        { urls: "stun:stun1.l.google.com:19302" },
        { urls: "stun:stun.cloudflare.com:3478" },
        { urls: "stun:global.stun.twilio.com:3478" },
      ],
    });
    conn.onicecandidate = (e) => {
      if (e.candidate) {
        sendWsJson({ type: "rtc_ice", candidate: e.candidate });
      }
    };
    conn.oniceconnectionstatechange = () => {
      const st = conn.iceConnectionState;
      if (st === "connected" || st === "completed") {
        clearTimeout(rtcDisconnectTimer);
      } else if (st === "failed") {
        if (transport !== "ws") activateWsRelayFallback(true);
      } else if (st === "disconnected") {
        clearTimeout(rtcDisconnectTimer);
        rtcDisconnectTimer = setTimeout(() => {
          if (conn.iceConnectionState === "disconnected" && transport !== "ws") {
            activateWsRelayFallback(true);
          }
        }, 3500);
      }
    };
    return conn;
  }

  function activateWsRelayFallback(notifyPeer = false) {
    if (transport === "ws") return;
    closeWebRTC();
    transport = "ws";
    setPill("Connected • Relay", "pill-ready");
    setStatus("Using zero-storage encrypted relay.");
    if (notifyPeer) sendWsJson({ type: "use_relay" });
    if (mode === "send") processSendQueue();
  }

  function checkWebRtcReady() {
    if (transport !== "none") return;
    if (dcCtrl && dcCtrl.readyState === "open" && dcData && dcData.readyState === "open") {
      clearTimeout(rtcFallbackTimer);
      transport = "webrtc";
      setPill("Connected • P2P Direct", "pill-ready");
      setStatus("Direct peer-to-peer link active (0 bytes touch our server).", "ok");
      if (mode === "send") processSendQueue();
    }
  }

  async function tryStartWebRTC() {
    if (rtcStarted || transport !== "none") return;
    if (typeof RTCPeerConnection !== "function") {
      activateWsRelayFallback(true);
      return;
    }
    rtcStarted = true;
    setPill("Connecting P2P…", "pill-wait");
    pc = createPeerConnection();
    // Default ordered:true until receiver explicitly advertises random-access support!
    dcCtrl = pc.createDataChannel("ctrl", { ordered: true });
    dcData = pc.createDataChannel("data", { ordered: true });
    dcData.binaryType = "arraybuffer";
    dcData.bufferedAmountLowThreshold = 256 * 1024;

    dcCtrl.onopen = checkWebRtcReady;
    dcData.onopen = checkWebRtcReady;
    dcCtrl.onmessage = (ev) => {
      try {
        handleControlMessage(JSON.parse(ev.data)).catch(() => {});
      } catch (_) {}
    };
    dcData.onclose = () => { if (transport === "webrtc") activateWsRelayFallback(true); };
    dcData.onerror = () => { if (transport === "webrtc") activateWsRelayFallback(true); };
    dcCtrl.onclose = () => { if (transport === "webrtc") activateWsRelayFallback(true); };

    rtcFallbackTimer = setTimeout(() => {
      if (transport === "none") activateWsRelayFallback(true);
    }, RTC_FALLBACK_MS);

    try {
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      sendWsJson({ type: "rtc_offer", sdp: offer });
    } catch (_) {
      activateWsRelayFallback(true);
    }
  }

  async function handleRtcOffer(msg) {
    if (transport === "ws" || typeof RTCPeerConnection !== "function") return;
    closeWebRTC();
    rtcStarted = true;
    pc = createPeerConnection();
    pc.ondatachannel = (ev) => {
      const ch = ev.channel;
      if (ch.label === "ctrl") {
        dcCtrl = ch;
        dcCtrl.onopen = checkWebRtcReady;
        dcCtrl.onmessage = (e) => {
          try {
            handleControlMessage(JSON.parse(e.data)).catch(() => {});
          } catch (_) {}
        };
        dcCtrl.onclose = () => { if (transport === "webrtc") activateWsRelayFallback(false); };
      } else if (ch.label === "data") {
        dcData = ch;
        dcData.binaryType = "arraybuffer";
        dcData.onopen = checkWebRtcReady;
        dcData.onclose = () => { if (transport === "webrtc") activateWsRelayFallback(false); };
        dcData.onerror = () => { if (transport === "webrtc") activateWsRelayFallback(false); };
        dcData.onmessage = (e) => {
          if (e.data instanceof ArrayBuffer) {
            const copy = new Uint8Array(e.data);
            recvChain = recvChain
              .then(() => handleIncomingBinary(copy))
              .catch((err) => abortReceiving("Receive error: " + (err && err.message ? err.message : err)));
          }
        };
      }
    };
    rtcFallbackTimer = setTimeout(() => {
      if (transport === "none") activateWsRelayFallback(false);
    }, RTC_FALLBACK_MS + 1500);
    try {
      await pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
      remoteDescSet = true;
      flushPendingIce();
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      sendWsJson({ type: "rtc_answer", sdp: answer });
    } catch (_) {
      activateWsRelayFallback(false);
    }
  }

  async function handleControlMessage(msg) {
    if (!msg || typeof msg !== "object" || msg.type === "pong") return;

    if (msg.type === "error") {
      if (msg.code === "tier2_stalled" && activeSend) {
        activeSend.aborted = true;
      }
      if (msg.code === "not_found" || msg.code === "occupied") {
        clearSession();
        peerToken = null;
      }
      setPill("Error", "pill-err");
      setStatus(msg.message || "Connection error", "err");
      return;
    }

    if (msg.type === "auth_ok") {
      authCompleted = true;
      connectAttempts = 0;
      peerToken = msg.peer_token;
      peerOnline = Boolean(msg.peer_online);
      saveSession();
      el.connectBtn.textContent = "Connected";
      el.shareActions.classList.remove("hidden");
      el.shareSummary.textContent = "Room: " + roomId;
      await initKeyExchange();
      if (peerOnline) {
        if (activeRecv && mode === "receiver") {
          setPill(transport === "webrtc" ? "Connected • P2P Direct" : "Connected • Relay", "pill-ready");
          if (activeRecv.disconnectPauseStart) {
            activeRecv.pausedMs += Date.now() - activeRecv.disconnectPauseStart;
            activeRecv.disconnectPauseStart = 0;
          }
          sendResumeAck();
          setStatus("Reconnected — resuming transfer…", "ok");
        } else if (activeSend && mode === "send") {
          setPill(transport === "webrtc" ? "Connected • P2P Direct" : "Connected • Relay", "pill-ready");
          setStatus("Reconnected — waiting for resume position…");
        } else {
          setPill("Paired", "pill-wait");
          if (mode === "send" && (keyReady || !hasCrypto)) {
            if (transport === "none") tryStartWebRTC();
            else processSendQueue();
          }
        }
      } else {
        setPill("Waiting for peer", "pill-wait");
        setStatus("Share the link or room code with the other device.");
      }
      return;
    }

    if (msg.type === "peer_joined") {
      peerOnline = true;
      if (activeRecv && mode === "receiver") {
        setPill(transport === "webrtc" ? "Connected • P2P Direct" : "Connected • Relay", "pill-ready");
        if (activeRecv.disconnectPauseStart) {
          activeRecv.pausedMs += Date.now() - activeRecv.disconnectPauseStart;
          activeRecv.disconnectPauseStart = 0;
        }
        sendResumeAck();
        setStatus("Peer returned — resuming transfer…", "ok");
        return;
      }
      if (activeSend && mode === "send") {
        setPill(transport === "webrtc" ? "Connected • P2P Direct" : "Connected • Relay", "pill-ready");
        setStatus("Peer returned — resuming from exact byte…");
        return;
      }
      setPill("Peer joined", "pill-wait");
      if (hasCrypto && !keyReady) {
        await initKeyExchange();
      } else if (mode === "send" && (keyReady || !hasCrypto)) {
        if (transport === "none") tryStartWebRTC();
        else processSendQueue();
      }
      return;
    }

    if (msg.type === "peer_offline") {
      peerOnline = false;
      setPill("Peer away", "pill-warn");
      if (activeSend) {
        activeSend.pausedByDisconnect = true;
        if (!activeSend.disconnectPauseStart) activeSend.disconnectPauseStart = Date.now();
        setStatus("Other device switched apps — paused safely, auto-resumes on return.");
      } else if (activeRecv) {
        if (!activeRecv.disconnectPauseStart) activeRecv.disconnectPauseStart = Date.now();
        setStatus("Sender switched apps — waiting to auto-resume…");
      } else {
        setStatus("Other device temporarily away — room stays open for 5 min.");
      }
      return;
    }

    if (msg.type === "resume_ack" && mode === "send" && activeSend) {
      if (msg.transferId === activeSend.transferId && Number.isInteger(msg.nextChunkIndex) && msg.nextChunkIndex >= 0) {
        activeSend.resumeFromChunk = msg.nextChunkIndex;
        if (activeSend.disconnectPauseStart) {
          activeSend.pausedMs += Date.now() - activeSend.disconnectPauseStart;
          activeSend.disconnectPauseStart = 0;
        }
        activeSend.pausedByDisconnect = false;
        setStatus("Resumed seamlessly from chunk #" + msg.nextChunkIndex + "!", "ok");
      }
      return;
    }

    if (msg.type === "use_relay") {
      activateWsRelayFallback(false);
      return;
    }

    if (msg.type === "ecdh_pub") {
      await handleEcdhPub(msg.pub);
      return;
    }

    if (msg.type === "rtc_offer" && mode === "receiver") {
      await handleRtcOffer(msg);
      return;
    }

    if (msg.type === "rtc_answer" && mode === "send" && pc && pc.signalingState === "have-local-offer") {
      try {
        await pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
        remoteDescSet = true;
        flushPendingIce();
      } catch (_) {
        activateWsRelayFallback(true);
      }
      return;
    }

    if (msg.type === "rtc_ice" && msg.candidate) {
      if (pc && remoteDescSet) {
        pc.addIceCandidate(new RTCIceCandidate(msg.candidate)).catch(() => {});
      } else {
        pendingIce.push(msg.candidate);
      }
      return;
    }

    if (msg.type === "manifest_enc" && mode === "receiver") {
      if (!hasCrypto || !ctrlKey) {
        setStatus("Encryption key not ready.", "err");
        return;
      }
      const data = await decryptCtrlJson(msg);
      await onReceiveManifest(data);
      return;
    }

    if (msg.type === "manifest" && mode === "receiver") {
      if (hasCrypto) {
        setStatus("Rejected unencrypted metadata.", "err");
        return;
      }
      await onReceiveManifest(msg.data);
      return;
    }

    if (msg.type === "accept" && mode === "send" && activeSend) {
      activeSend.accepted = true;
      activeSend.useTier2 = Boolean(msg.tier2);
      activeSend.canDecompress = Boolean(msg.canDecompress);
      activeSend.reject = false;
      return;
    }

    if (msg.type === "reject" && mode === "send" && activeSend) {
      activeSend.reject = true;
      return;
    }

    if (msg.type === "pause") {
      if (mode === "send" && activeSend) {
        activeSend.pausedByPeer = true;
        activeSend.pauseStart = Date.now();
        setStatus("Paused by receiver.");
      } else if (mode === "receiver" && activeRecv) {
        activeRecv.pausedByPeer = true;
        activeRecv.pauseStart = Date.now();
        setStatus("Paused by sender.");
      }
      return;
    }

    if (msg.type === "resume") {
      if (mode === "send" && activeSend) {
        if (activeSend.pauseStart) activeSend.pausedMs += Date.now() - activeSend.pauseStart;
        activeSend.pauseStart = 0;
        activeSend.pausedByPeer = false;
        setStatus("Resumed by receiver.");
      } else if (mode === "receiver" && activeRecv) {
        if (activeRecv.pauseStart) activeRecv.pausedMs += Date.now() - activeRecv.pauseStart;
        activeRecv.pauseStart = 0;
        activeRecv.pausedByPeer = false;
        setStatus("Resumed by sender.");
      }
      return;
    }

    if (msg.type === "done" && mode === "receiver") {
      recvChain = recvChain
        .then(async () => {
          if (!activeRecv) return;
          activeRecv.doneReceived = true;
          activeRecv.expectedChunks = Number.isInteger(msg.chunks) ? msg.chunks : activeRecv.expectedChunks;
          activeRecv.doneRoot = typeof msg.root === "string" ? msg.root : null;
          await maybeFinishReceiving();
        })
        .catch((err) => abortReceiving("Verification failed: " + err.message));
      return;
    }

    if (msg.type === "verified" && mode === "send") {
      if (activeSend && msg.transferId === activeSend.transferId) {
        activeSend.peerVerified = true;
      }
      setStatus("Transfer verified by receiver!", "ok");
      return;
    }
  }

  // --- Send Queue UI & Streaming Engine ---
  el.dropzone.addEventListener("click", () => el.fileInput.click());
  el.dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      el.fileInput.click();
    }
  });
  el.fileInput.addEventListener("change", () => {
    enqueueFiles(el.fileInput.files);
    el.fileInput.value = "";
  });
  el.dropzone.addEventListener("dragover", (e) => { e.preventDefault(); el.dropzone.classList.add("drag"); });
  el.dropzone.addEventListener("dragleave", () => el.dropzone.classList.remove("drag"));
  el.dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    el.dropzone.classList.remove("drag");
    enqueueFiles(e.dataTransfer.files);
  });

  function renderSendQueue() {
    el.sendQueueBox.textContent = "";
    if (sendQueue.length === 0) {
      el.sendQueueBox.classList.add("hidden");
      el.dropTitle.textContent = "Drop files here or click to browse";
      return;
    }
    el.sendQueueBox.classList.remove("hidden");
    el.dropTitle.textContent = sendQueue.length + " file(s) queued — drop more to add";
    sendQueue.forEach((f, idx) => {
      const row = document.createElement("div");
      row.className = "queue-item";
      const label = document.createElement("span");
      label.className = "fname";
      label.textContent = f.name + " (" + fmtBytes(f.size) + ")";
      const rm = document.createElement("button");
      rm.type = "button";
      rm.className = "btn btn-ghost";
      rm.textContent = "Remove";
      rm.addEventListener("click", () => {
        sendQueue.splice(idx, 1);
        renderSendQueue();
      });
      row.appendChild(label);
      row.appendChild(rm);
      el.sendQueueBox.appendChild(row);
    });
  }

  function enqueueFiles(fileList) {
    for (const f of fileList) sendQueue.push(f);
    renderSendQueue();
    if (transport !== "none" && peerOnline) processSendQueue();
  }

  function abortActiveSend(reason) {
    if (!activeSend) return;
    activeSend.aborted = true;
    setStatus(reason, "err");
  }

  el.sendPauseBtn.addEventListener("click", () => {
    if (!activeSend) return;
    activeSend.pausedBySelf = !activeSend.pausedBySelf;
    if (activeSend.pausedBySelf) {
      activeSend.selfPauseStart = Date.now();
    } else if (activeSend.selfPauseStart) {
      activeSend.pausedMs += Date.now() - activeSend.selfPauseStart;
      activeSend.selfPauseStart = 0;
    }
    el.sendPauseBtn.textContent = activeSend.pausedBySelf ? "Resume" : "Pause";
    sendCtrl({ type: activeSend.pausedBySelf ? "pause" : "resume" });
  });

  async function waitWhilePaused(ctx) {
    while ((ctx.pausedBySelf || ctx.pausedByPeer || ctx.pausedByDisconnect) && !ctx.aborted) {
      await new Promise((r) => setTimeout(r, 120));
    }
  }

  function activeDataOpen() {
    if (transport === "webrtc") return Boolean(dcData && dcData.readyState === "open");
    return Boolean(ws && ws.readyState === WebSocket.OPEN);
  }

  async function waitSendBuffer(ctx, targetBytes) {
    if (transport === "webrtc" && dcData) {
      const limit = targetBytes === 0 ? 0 : (isMobile ? 2 * 1024 * 1024 : 4 * 1024 * 1024);
      while (dcData && dcData.readyState === "open" && dcData.bufferedAmount > limit && !ctx.aborted && !ctx.pausedByDisconnect) {
        await new Promise((resolve) => {
          const done = () => {
            if (dcData) dcData.removeEventListener("bufferedamountlow", done);
            clearTimeout(t);
            resolve();
          };
          dcData.addEventListener("bufferedamountlow", done, { once: true });
          const t = setTimeout(done, 40);
        });
      }
    } else if (ws) {
      const limit = targetBytes === 0 ? 0 : 4 * 1024 * 1024;
      while (ws && ws.readyState === WebSocket.OPEN && ws.bufferedAmount > limit && !ctx.aborted && !ctx.pausedByDisconnect) {
        await new Promise((r) => setTimeout(r, 10));
      }
    }
  }

  async function sendBinary(ctx, buffer) {
    if (ctx.aborted || !activeDataOpen()) {
      throw new Error("Connection closed");
    }
    if (transport === "webrtc" && dcData && dcData.readyState === "open") {
      dcData.send(buffer);
    } else if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(buffer);
    } else {
      throw new Error("No open transport");
    }
  }

  async function processSendQueue() {
    if (activeSend || sendQueue.length === 0 || !peerOnline || transport === "none") return;
    if (hasCrypto && (!keyReady || !aesKey || !ctrlKey)) {
      setStatus("Waiting for encryption handshake…");
      return;
    }

    const file = sendQueue.shift();
    renderSendQueue();
    transferBusy = true;
    await requestWakeLock();

    const transferIdBytes = new Uint8Array(8);
    if (window.crypto) crypto.getRandomValues(transferIdBytes);
    const transferId = toB64Url(transferIdBytes);
    const wantCompress = await probeCompressible(file);
    const rtcMax = (pc && pc.sctp && pc.sctp.maxMessageSize) || 64 * 1024;
    const chunkSize = transport === "webrtc"
      ? Math.max(16 * 1024, Math.min(128 * 1024, rtcMax) - 64)
      : WS_CHUNK_SIZE;

    const manifestPayload = {
      name: file.name,
      size: file.size,
      compressed: wantCompress,
      transferId,
      chunkSize,
    };

    const ctx = {
      file,
      transferId,
      accepted: false,
      reject: false,
      aborted: false,
      useTier2: false,
      canDecompress: false,
      pausedBySelf: false,
      pausedByPeer: false,
      pausedByDisconnect: false,
      disconnectPauseStart: 0,
      resumeFromChunk: null,
      pauseStart: 0,
      selfPauseStart: 0,
      pausedMs: 0,
      peerVerified: false,
    };
    activeSend = ctx;

    el.sendActiveRow.classList.remove("hidden");
    el.sendFileName.textContent = file.name;
    el.sendFileMeta.textContent = "Waiting for receiver to accept…";
    el.sendProgressFill.style.width = "0%";
    el.sendPauseBtn.textContent = "Pause";

    try {
      if (hasCrypto) {
        const enc = await encryptCtrlJson(manifestPayload);
        sendCtrl({ type: "manifest_enc", iv: enc.iv, ct: enc.ct });
      } else {
        sendCtrl({ type: "manifest", data: manifestPayload });
      }

      while (!ctx.accepted && !ctx.reject && !ctx.aborted) {
        await new Promise((r) => setTimeout(r, 150));
      }
      if (ctx.aborted) throw new Error("Transfer cancelled");
      if (ctx.reject) {
        setStatus("Receiver declined " + file.name, "err");
        return;
      }

      const useTier2 = ctx.useTier2;
      const doCompress = wantCompress && !useTier2 && ctx.canDecompress;
      // Skip double AES-GCM on WebRTC (already DTLS-encrypted!); always encrypt WS Relay!
      const useEncrypt = hasCrypto && !useTier2 && transport === "ws";
      el.sendFileName.textContent = file.name + (doCompress ? " (auto-compressed)" : "");

      const startedAt = Date.now();
      let sentRaw = 0;
      let chunkIndex = 0;
      let sentFinal = false;
      const chunkDigests = [];

      if (doCompress) {
        // Count raw uncompressed bytes BEFORE gzip for accurate % & ETA
        const counter = new TransformStream({
          transform(chunk, controller) {
            sentRaw += chunk.byteLength;
            controller.enqueue(chunk);
          },
        });
        const reader = file.stream().pipeThrough(counter).pipeThrough(new CompressionStream("gzip")).getReader();
        let pending = new Uint8Array(0);

        while (true) {
          await waitWhilePaused(ctx);
          if (ctx.aborted) throw new Error("Transfer cancelled");
          const { value, done } = await reader.read();
          if (value && value.byteLength > 0) {
            const merged = new Uint8Array(pending.byteLength + value.byteLength);
            merged.set(pending, 0);
            merged.set(value, pending.byteLength);
            pending = merged;
          }
          while (pending.byteLength >= chunkSize || (done && pending.byteLength > 0)) {
            await waitWhilePaused(ctx);
            if (ctx.aborted) throw new Error("Transfer cancelled");
            const sliceLen = Math.min(chunkSize, pending.byteLength);
            const piece = pending.slice(0, sliceLen);
            pending = pending.slice(sliceLen);
            const isFinal = done && pending.byteLength === 0;
            const flags = FLAG_DATA | FLAG_COMPRESSED | (isFinal ? FLAG_FINAL : 0);
            if (hasCrypto) chunkDigests.push(await sha256Bytes(piece));
            const frame = await packFrame(flags, chunkIndex, piece, transferIdBytes, file.size, useEncrypt);
            await waitSendBuffer(ctx, 1);
            await sendBinary(ctx, frame.buffer);
            chunkIndex++;
            if (isFinal) sentFinal = true;
            updateSendProgress(ctx, sentRaw, file.size, startedAt);
          }
          if (done) break;
        }
        // Guarantee FLAG_FINAL even when compressed size was an exact multiple of chunkSize
        if (!sentFinal) {
          const empty = new Uint8Array(0);
          const flags = FLAG_DATA | FLAG_COMPRESSED | FLAG_FINAL;
          if (hasCrypto) chunkDigests.push(await sha256Bytes(empty));
          const frame = await packFrame(flags, chunkIndex, empty, transferIdBytes, file.size, useEncrypt);
          await waitSendBuffer(ctx, 1);
          await sendBinary(ctx, frame.buffer);
          chunkIndex++;
        }
      } else if (file.size === 0) {
        if (useTier2) {
          sendWsJson({ type: "tier2_eof" });
        } else {
          const empty = new Uint8Array(0);
          const flags = FLAG_DATA | FLAG_FINAL;
          if (hasCrypto) chunkDigests.push(await sha256Bytes(empty));
          const frame = await packFrame(flags, 0, empty, transferIdBytes, 0, useEncrypt);
          await sendBinary(ctx, frame.buffer);
          chunkIndex = 1;
        }
        updateSendProgress(ctx, 0, 0, startedAt);
      } else {
        // Double-buffered read-ahead pipelining + seamless chunk resume after tab switch!
        let offset = 0;
        let nextRead = file.slice(0, Math.min(chunkSize, file.size)).arrayBuffer();
        while (offset < file.size) {
          await waitWhilePaused(ctx);
          if (ctx.aborted) throw new Error("Transfer cancelled");

          if (ctx.resumeFromChunk !== null) {
            chunkIndex = ctx.resumeFromChunk;
            ctx.resumeFromChunk = null;
            offset = Math.min(file.size, chunkIndex * chunkSize);
            chunkDigests.length = Math.min(chunkDigests.length, chunkIndex);
            if (offset >= file.size) break;
            nextRead = file.slice(offset, Math.min(offset + chunkSize, file.size)).arrayBuffer();
          }

          const piece = new Uint8Array(await nextRead);
          const curOffset = offset;
          offset += piece.byteLength;
          if (offset < file.size) {
            nextRead = file.slice(offset, Math.min(offset + chunkSize, file.size)).arrayBuffer();
          }
          const isFinal = offset >= file.size;

          try {
            if (useTier2) {
              await waitSendBuffer(ctx, 1);
              if (!ws || ws.readyState !== WebSocket.OPEN) throw new Error("Relay reconnecting");
              ws.send(piece.buffer);
            } else {
              const flags = FLAG_DATA | (isFinal ? FLAG_FINAL : 0);
              const encNow = hasCrypto && !useTier2 && transport === "ws";
              if (hasCrypto && chunkDigests.length <= chunkIndex) {
                chunkDigests[chunkIndex] = await sha256Bytes(piece);
              }
              const frame = await packFrame(flags, chunkIndex, piece, transferIdBytes, file.size, encNow);
              await waitSendBuffer(ctx, 1);
              await sendBinary(ctx, frame.buffer);
            }
          } catch (_sendErr) {
            // Transient drop (e.g. phone switched to WhatsApp): pause & rewind instead of aborting!
            if (ctx.aborted || useTier2) throw _sendErr;
            offset = curOffset;
            ctx.pausedByDisconnect = true;
            if (!ctx.disconnectPauseStart) ctx.disconnectPauseStart = Date.now();
            nextRead = file.slice(offset, Math.min(offset + chunkSize, file.size)).arrayBuffer();
            continue;
          }

          chunkIndex++;
          sentRaw = offset;
          updateSendProgress(ctx, sentRaw, file.size, startedAt);
        }
        if (useTier2) sendWsJson({ type: "tier2_eof" });
      }

      // Wait until socket send buffer actually drains before announcing completion
      await waitSendBuffer(ctx, 0);

      if (!useTier2 && hasCrypto && chunkDigests.length > 0) {
        const flat = new Uint8Array(chunkDigests.length * 32);
        chunkDigests.forEach((d, i) => flat.set(d, i * 32));
        const merkleRoot = await sha256Hex(flat);
        sendCtrl({ type: "done", transferId, root: merkleRoot, chunks: chunkIndex });
      } else {
        sendCtrl({ type: "done", transferId, chunks: chunkIndex });
      }

      addCompletedRow(file.name, file.size, "Sent", null);
      setStatus("Sent " + file.name, "ok");
      setTabProgress(100, 0);
      playChime();
    } catch (err) {
      if (err && err.message !== "Transfer cancelled") {
        setStatus("Send error: " + err.message, "err");
      }
    } finally {
      activeSend = null;
      transferBusy = false;
      await releaseWakeLock();
      el.sendActiveRow.classList.add("hidden");
      if (sendQueue.length > 0 && peerOnline && transport !== "none") {
        processSendQueue();
      }
    }
  }

  function updateSendProgress(ctx, sent, total, startedAt) {
    const activeMs = Math.max(100, Date.now() - startedAt - ctx.pausedMs);
    const speed = sent / (activeMs / 1000);
    const pct = total === 0 ? 100 : Math.min(100, (sent / total) * 100);
    el.sendProgressFill.style.width = pct + "%";
    el.sendFileMeta.textContent = pct.toFixed(1) + "% • " + fmtBytes(sent) + " / " + fmtBytes(total) + " • " + fmtSpeed(speed) + " • " + fmtEta((total - sent) / speed);
    setTabProgress(pct, speed);
  }

  // --- Receiver Flow (3-Tier 5 GB+ Safe + Real Merkle Check) ---
  async function onReceiveManifest(m) {
    if (!m || typeof m.name !== "string" || typeof m.size !== "number" || m.size < 0 || !Number.isInteger(m.chunkSize) || m.chunkSize <= 0 || typeof m.transferId !== "string") {
      setStatus("Received invalid file manifest.", "err");
      return;
    }
    if (activeRecv || pendingManifest) {
      // Busy: ignore overlapping manifest cleanly
      return;
    }
    pendingManifest = m;
    el.acceptBtn.disabled = false;
    el.acceptStreamBtn.disabled = false;
    el.recvWaiting.classList.add("hidden");
    el.approveCard.classList.remove("hidden");
    el.approveName.textContent = m.name;
    el.approveMeta.textContent = fmtBytes(m.size) + (m.compressed && hasDecompressStream ? " • auto-compress supported" : "");

    const maxBlobBytes = m.compressed ? 64 * 1024 * 1024 : (isMobile ? 250 * 1024 * 1024 : 1024 * 1024 * 1024);
    const tooBigForBlob = m.size > maxBlobBytes;

    if (hasSavePicker && !m.compressed) {
      el.acceptBtn.classList.remove("hidden");
      el.acceptStreamBtn.classList.toggle("hidden", transport === "webrtc");
      el.approveNote.textContent = "Streams straight to your chosen file (0 RAM).";
    } else if (tooBigForBlob && transport !== "webrtc") {
      el.acceptBtn.classList.add("hidden");
      el.acceptStreamBtn.classList.remove("hidden");
      el.approveNote.textContent = "Large file on this browser: use Direct Download (0 MB RAM, TLS-encrypted, zero server storage).";
    } else if (tooBigForBlob && transport === "webrtc") {
      el.acceptBtn.classList.add("hidden");
      el.acceptStreamBtn.classList.add("hidden");
      el.approveNote.textContent = "File is too large to buffer in RAM on this browser. Switch to Chrome/Edge desktop for direct disk save.";
    } else {
      el.acceptBtn.classList.remove("hidden");
      el.acceptStreamBtn.classList.toggle("hidden", transport === "webrtc");
      el.approveNote.textContent = "Click Accept to save directly to this device.";
    }
  }

  el.acceptBtn.addEventListener("click", async () => {
    if (!pendingManifest) return;
    if (hasCrypto && (!keyReady || !aesKey)) {
      setStatus("Encryption key not ready.", "err");
      return;
    }
    const m = pendingManifest;
    el.acceptBtn.disabled = true;
    el.acceptStreamBtn.disabled = true;
    let writable = null;
    if (hasSavePicker && !m.compressed) {
      try {
        const handle = await window.showSaveFilePicker({ suggestedName: sanitizePickerName(m.name) });
        writable = await handle.createWritable();
      } catch (_) {
        el.acceptBtn.disabled = false;
        el.acceptStreamBtn.disabled = false;
        return;
      }
    }
    startReceiving(m, writable);
  });

  el.acceptStreamBtn.addEventListener("click", async () => {
    if (!pendingManifest || !ws || ws.readyState !== WebSocket.OPEN) return;
    const m = pendingManifest;
    el.acceptBtn.disabled = true;
    el.acceptStreamBtn.disabled = true;
    try {
      const resp = await fetch("/api/rooms/" + encodeURIComponent(roomId) + "/tier2", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": "Bearer " + peerToken,
        },
        body: JSON.stringify({ filename: m.name, size: m.size }),
      });
      if (!resp.ok) throw new Error("Could not prepare direct download");
      const data = await resp.json();
      if (!data.download_url || typeof data.download_url !== "string" || !data.download_url.startsWith("/api/rooms/")) {
        throw new Error("Invalid download URL from server");
      }
      el.approveCard.classList.add("hidden");
      el.recvWaiting.classList.remove("hidden");
      const a = document.createElement("a");
      a.href = data.download_url;
      a.download = sanitizePickerName(m.name);
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      // Do NOT mutate global `transport` — pass tier2 flag per transfer only!
      sendCtrl({ type: "accept", tier2: true, canDecompress: false });
      addCompletedRow(m.name, m.size, "Downloading", data.download_url);
      setStatus("Direct browser download started — check your Downloads!", "ok");
      pendingManifest = null;
    } catch (err) {
      el.acceptBtn.disabled = false;
      el.acceptStreamBtn.disabled = false;
      setStatus("Stream error: " + err.message, "err");
    }
  });

  el.declineBtn.addEventListener("click", () => {
    sendCtrl({ type: "reject" });
    el.approveCard.classList.add("hidden");
    el.recvWaiting.classList.remove("hidden");
    pendingManifest = null;
  });

  el.recvPauseBtn.addEventListener("click", () => {
    if (!activeRecv) return;
    activeRecv.pausedBySelf = !activeRecv.pausedBySelf;
    if (activeRecv.pausedBySelf) {
      activeRecv.selfPauseStart = Date.now();
    } else if (activeRecv.selfPauseStart) {
      activeRecv.pausedMs += Date.now() - activeRecv.selfPauseStart;
      activeRecv.selfPauseStart = 0;
    }
    el.recvPauseBtn.textContent = activeRecv.pausedBySelf ? "Resume" : "Pause";
    sendCtrl({ type: activeRecv.pausedBySelf ? "pause" : "resume" });
    setStatus(activeRecv.pausedBySelf ? "Transfer paused." : "Resumed.");
  });

  function startReceiving(m, writable) {
    activeRecv = {
      meta: m,
      transferIdBytes: fromB64Url(m.transferId),
      writable,
      chunks: writable ? null : new Map(),
      digests: [],
      seenChunks: new Set(),
      receivedBytes: 0,
      expectedChunks: null,
      doneReceived: false,
      doneRoot: null,
      startedAt: Date.now(),
      pausedBySelf: false,
      pausedByPeer: false,
      pauseStart: 0,
      selfPauseStart: 0,
      pausedMs: 0,
    };
    transferBusy = true;
    requestWakeLock();
    el.approveCard.classList.add("hidden");
    el.recvActiveRow.classList.remove("hidden");
    el.recvFileName.textContent = m.name;
    el.recvFileMeta.textContent = "Starting…";
    el.recvProgressFill.style.width = "0%";
    el.recvPauseBtn.textContent = "Pause";
    sendCtrl({ type: "accept", tier2: false, canDecompress: hasDecompressStream });
    pendingManifest = null;
  }

  function sendResumeAck() {
    if (!activeRecv) return;
    let nextIdx = 0;
    while (activeRecv.seenChunks.has(nextIdx)) {
      nextIdx++;
    }
    sendCtrl({
      type: "resume_ack",
      transferId: activeRecv.meta.transferId,
      nextChunkIndex: nextIdx,
    });
  }

  async function abortReceiving(reason) {
    const r = activeRecv;
    activeRecv = null;
    if (r && r.writable) {
      try { await r.writable.abort(); } catch (_) {}
    }
    transferBusy = false;
    await releaseWakeLock();
    el.recvActiveRow.classList.add("hidden");
    el.recvWaiting.classList.remove("hidden");
    if (reason) setStatus(reason, "err");
  }

  async function handleIncomingBinary(frame) {
    const r = activeRecv;
    if (!r) return;
    if (frame.byteLength < HEADER_BYTES) {
      await abortReceiving("Received malformed short frame.");
      return;
    }

    const flags = frame[0];
    const chunkIndex = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(1, false);
    const body = frame.subarray(HEADER_BYTES);
    const frameEncrypted = (flags & FLAG_ENCRYPTED) !== 0;

    let plain;
    if (hasCrypto && frameEncrypted) {
      if (!aesKey) {
        await abortReceiving("Missing encryption key.");
        return;
      }
      try {
        plain = await decryptChunk(body, r.transferIdBytes, chunkIndex, flags, r.meta.size);
      } catch (_) {
        await abortReceiving("Security check failed — chunk tampered or out of sync.");
        return;
      }
    } else if (hasCrypto && transport !== "webrtc") {
      // Never accept unencrypted frames over the WS relay when HTTPS/E2EE is active!
      await abortReceiving("Rejected unencrypted frame over relay.");
      return;
    } else {
      plain = body;
    }

    if (r.seenChunks.has(chunkIndex)) return;
    r.seenChunks.add(chunkIndex);

    if (hasCrypto) {
      r.digests[chunkIndex] = await sha256Bytes(plain);
    }

    if (r.writable) {
      await r.writable.write({ type: "write", position: chunkIndex * r.meta.chunkSize, data: plain });
    } else {
      r.chunks.set(chunkIndex, plain);
    }

    r.receivedBytes += plain.byteLength;
    const activeMs = Math.max(100, Date.now() - r.startedAt - r.pausedMs);
    const speed = r.receivedBytes / (activeMs / 1000);
    const isComp = (flags & FLAG_COMPRESSED) !== 0;
    const pct = isComp ? Math.min(99, (r.receivedBytes / Math.max(1, r.meta.size)) * 100) : (r.meta.size === 0 ? 100 : Math.min(100, (r.receivedBytes / r.meta.size) * 100));
    el.recvProgressFill.style.width = pct + "%";
    el.recvFileMeta.textContent = isComp
      ? fmtBytes(r.receivedBytes) + " received (compressed) • " + fmtSpeed(speed)
      : pct.toFixed(1) + "% • " + fmtBytes(r.receivedBytes) + " / " + fmtBytes(r.meta.size) + " • " + fmtSpeed(speed) + " • " + fmtEta((r.meta.size - r.receivedBytes) / speed);
    setTabProgress(pct, speed);

    if ((flags & FLAG_FINAL) !== 0) {
      r.expectedChunks = chunkIndex + 1;
    }
    await maybeFinishReceiving();
  }

  async function maybeFinishReceiving() {
    const r = activeRecv;
    if (!r) return;
    if (r.expectedChunks === null || !r.doneReceived) return;
    if (r.seenChunks.size !== r.expectedChunks) return;

    // REAL Merkle SHA-256 verification before saving/closing!
    let label = "Complete";
    if (hasCrypto && r.doneRoot) {
      const flat = new Uint8Array(r.expectedChunks * 32);
      for (let i = 0; i < r.expectedChunks; i++) {
        if (!r.digests[i]) {
          await abortReceiving("Integrity check failed: missing chunk #" + i);
          return;
        }
        flat.set(r.digests[i], i * 32);
      }
      const computedRoot = await sha256Hex(flat);
      if (computedRoot !== r.doneRoot) {
        await abortReceiving("Integrity check failed — file corrupted in transit!");
        return;
      }
      label = "Verified";
    }

    activeRecv = null;
    try {
      let downloadHref = null;
      if (r.writable) {
        await r.writable.close();
      } else {
        const ordered = [];
        for (let i = 0; i < r.expectedChunks; i++) {
          if (r.chunks.has(i)) ordered.push(r.chunks.get(i));
        }
        let blob = new Blob(ordered);
        if (r.meta.compressed && hasDecompressStream) {
          blob = await new Response(blob.stream().pipeThrough(new DecompressionStream("gzip"))).blob();
        }
        downloadHref = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = downloadHref;
        a.download = sanitizePickerName(r.meta.name);
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(() => URL.revokeObjectURL(downloadHref), 60000);
      }

      addCompletedRow(r.meta.name, r.meta.size, label, downloadHref);
      sendCtrl({ type: "verified", transferId: r.meta.transferId, label });
      setStatus("Saved " + r.meta.name, "ok");
      setTabProgress(100, 0);
      playChime();
    } catch (err) {
      setStatus("Save error: " + err.message, "err");
    } finally {
      transferBusy = false;
      await releaseWakeLock();
      el.recvActiveRow.classList.add("hidden");
      el.recvWaiting.classList.remove("hidden");
    }
  }

  function addCompletedRow(name, size, badgeText, downloadHref) {
    const row = document.createElement("div");
    row.className = "completed-item";
    const info = document.createElement("div");
    info.className = "completed-name";
    info.textContent = name + " • " + fmtBytes(size);
    const right = document.createElement("div");
    right.className = "completed-actions";
    if (downloadHref) {
      const link = document.createElement("a");
      link.className = "download-link";
      link.href = downloadHref;
      link.download = sanitizePickerName(name);
      link.textContent = "Save";
      right.appendChild(link);
    }
    const badge = document.createElement("span");
    badge.className = "verified-badge";
    badge.textContent = "✓ " + badgeText;
    right.appendChild(badge);
    row.appendChild(info);
    row.appendChild(right);
    el.completedList.prepend(row);
  }

  // --- Wire up Buttons & URL Auto-Join ---
  el.connectBtn.addEventListener("click", () => {
    if (ws) return;
    if (mode === "send") {
      if (hasCrypto && !urlKeyBytes) {
        urlKeyBytes = new Uint8Array(32);
        crypto.getRandomValues(urlKeyBytes);
      }
      connectRoom("create");
    } else {
      connectRoom("join");
    }
  });

  el.copyLinkBtn.addEventListener("click", async () => {
    const ok = await copyText(buildShareUrl());
    el.copyLinkBtn.textContent = ok ? "Copied!" : "Copy failed";
    setTimeout(() => { el.copyLinkBtn.textContent = "Copy Link"; }, 1800);
  });

  el.newRoomBtn.addEventListener("click", () => {
    userClosedRoom = true;
    clearSession();
    window.location.href = "/";
  });

  async function bootstrap() {
    const params = new URLSearchParams(window.location.search);
    const qRoom = params.get("room");
    const hashMatch = window.location.hash.match(/(?:^|[#&])k=([A-Za-z0-9_-]+)(?:&|$)/);
    if (hashMatch) {
      try {
        const parsed = fromB64Url(hashMatch[1]);
        if (parsed.byteLength === 32) {
          urlKeyBytes = parsed;
        }
      } catch (_) {}
    }

    if (!hasCrypto) {
      try {
        const cfg = await (await fetch("/api/config")).json();
        insecureLanAllowed = Boolean(cfg.insecure_lan_allowed);
      } catch (_) {}
      el.insecureBanner.classList.remove("hidden");
      el.insecureBanner.textContent = insecureLanAllowed
        ? "Local Wi-Fi (HTTP): Folder picker, Wake Lock, and JS E2EE unavailable — files download normally."
        : "This page requires HTTPS (or localhost) for end-to-end encryption.";
    }

    if (qRoom) {
      const saved = loadSession();
      if (saved && saved.roomId === normalizeRoomId(qRoom)) {
        peerToken = saved.peerToken;
        setMode(saved.mode === "send" ? "send" : "receiver");
        if (!urlKeyBytes && saved.key) {
          try {
            const parsed = fromB64Url(saved.key);
            if (parsed.byteLength === 32) urlKeyBytes = parsed;
          } catch (_) {}
        }
      } else {
        setMode("receiver");
      }
      el.roomInput.value = qRoom;
      connectRoom(mode === "send" ? "create" : "join");
      return;
    }

    // Restore active session after an accidental mobile tab reload!
    const saved = loadSession();
    if (saved && saved.roomId && saved.peerToken) {
      roomId = saved.roomId;
      peerToken = saved.peerToken;
      setMode(saved.mode === "send" ? "send" : "receiver");
      el.roomInput.value = saved.roomId;
      if (!urlKeyBytes && saved.key) {
        try {
          const parsed = fromB64Url(saved.key);
          if (parsed.byteLength === 32) urlKeyBytes = parsed;
        } catch (_) {}
      }
      connectRoom(mode === "send" ? "create" : "join", true);
    }
  }

  bootstrap();
})();

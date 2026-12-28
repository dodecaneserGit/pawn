/**
 * PAWN — Main Application Entry Point.
 * Wires PawnSession, URL fragment hygiene, visualViewport mobile keyboard sync,
 * theme switching, PWA service worker registration, and safe DOM views.
 */

import './styles/tokens.css';
import './styles/app.css';

import {
  PawnSession,
  parseInviteHash,
  DEFAULT_NOSTR_RELAYS,
  buildTurnUrls,
} from './net/index.js';

import { el, clearNode, copyText, formatTime } from './ui/dom.js';
import {
  renderTopBar,
  renderLandingView,
  renderWaitingView,
  renderOfflineView,
  createChatView,
  openSettingsDialog,
  openEphemeralDialog,
  openSecuritySheet,
  openDiagnosticsDialog,
  openQrScannerDialog,
  openBurnConfirmDialog,
} from './ui/views.js';

const appRoot = document.getElementById('app');

// Toast container (outside appRoot so view re-renders never destroy active toasts)
const toastContainer = el('div', {
  className: 'toast-container',
  role: 'status',
  'aria-live': 'polite',
});
document.body.appendChild(toastContainer);

function showToast(message, type = 'info', durationMs = 2600) {
  const toast = el('div', { className: `toast ${type}`.trim(), text: message });
  toastContainer.appendChild(toast);
  window.setTimeout(() => {
    toast.remove();
  }, durationMs);
}

// ============================================================
// APPLICATION STATE (100% in-memory, zero persistence)
// ============================================================

const prefersLight = typeof window.matchMedia === 'function'
  && window.matchMedia('(prefers-color-scheme: light)').matches;

const state = {
  theme: prefersLight ? 'light' : 'dark',
  screen: 'landing', // 'landing' | 'waiting' | 'offline' | 'chat'
  busy: false,
  errorMessage: '',

  // Network config (in-memory only)
  netConfig: {
    turnUrl: '',
    turnAuthMode: 'static',
    turnUser: '',
    turnPass: '',
    turnSecret: '',
    forceRelay: false,
    shareTurnWithPeer: true,
    allowRelayFallback: true,
    preferRelayFallback: false,
    relays: [...DEFAULT_NOSTR_RELAYS],
  },

  // Waiting / Pairing state
  waitingRole: 'host', // 'host' | 'guest'
  roomCode: '',
  inviteUrl: '',
  stageIndex: 1,
  stageDetail: '',
  timeoutHint: '',

  // Offline 2-step state
  offlineMode: 'host', // 'host' | 'guest'
  offerToken: '',
  answerToken: '',
  offlineStatus: '',

  // Chat state
  ephSeconds: 30,
  verified: false,
  sas: null,
  routeInfo: null,
  inspectorOpen: window.innerWidth >= 1024,
  logs: [],
};

/** @type {PawnSession | null} */
let session = null;
/** @type {ReturnType<typeof createChatView> | null} */
let chatView = null;
let connectTimeoutId = null;

// ============================================================
// THEME & VIEWPORT SYNC
// ============================================================

function applyTheme(theme) {
  state.theme = theme;
  document.documentElement.setAttribute('data-theme', theme);
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) {
    metaTheme.setAttribute('content', theme === 'light' ? '#F8FAFC' : '#0B0F14');
  }
}

function toggleTheme() {
  applyTheme(state.theme === 'dark' ? 'light' : 'dark');
  if (state.screen !== 'chat') {
    render();
  }
}

function setupViewportSync() {
  const syncHeight = () => {
    const h = window.visualViewport ? window.visualViewport.height : window.innerHeight;
    document.documentElement.style.setProperty('--app-height', `${Math.round(h)}px`);
    if (chatView) {
      chatView.scrollToBottom();
    }
  };

  syncHeight();
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', syncHeight);
    window.visualViewport.addEventListener('scroll', syncHeight);
  } else {
    window.addEventListener('resize', syncHeight);
  }
}

// ============================================================
// LOGGING & TIMEOUT HELPERS
// ============================================================

function pushLog(level, message, ts = Date.now()) {
  const entry = `[${formatTime(ts)}] ${level.toUpperCase()}: ${message}`;
  state.logs.push(entry);
  if (state.logs.length > 200) {
    state.logs.splice(0, state.logs.length - 200);
  }
  refreshInspector();
}

function clearConnectTimeout() {
  if (connectTimeoutId !== null) {
    clearTimeout(connectTimeoutId);
    connectTimeoutId = null;
  }
  state.timeoutHint = '';
}

function armConnectTimeout() {
  clearConnectTimeout();
  connectTimeoutId = window.setTimeout(() => {
    if (state.screen === 'waiting' && state.stageIndex >= 2 && state.stageIndex < 4) {
      state.timeoutHint = 'La conexión P2P está tardando más de lo normal. En redes 4G/5G o corporativas con NAT simétrico, configura un servidor TURN.';
      render();
    }
  }, 12000);
}

// ============================================================
// SESSION MANAGEMENT
// ============================================================

function createFreshSession() {
  if (session) {
    session.burn();
    session = null;
  }

  const s = new PawnSession();
  // Propagate configuration errors (e.g. invalid TURN URL or missing credentials) instead of silently dropping TURN
  s.setNetworkConfig(state.netConfig);

  s.on('log', ({ ts, level, message }) => {
    pushLog(level, message, ts);
  });

  s.on('error', ({ code, message }) => {
    if (code === 'ICE_FAILED' || code === 'TURN_AUTH_ERROR') {
      clearConnectTimeout();
    }
    const msg = message || 'Error de conexión';
    state.errorMessage = msg;
    state.busy = false;
    showToast(msg, 'error', 4200);
    if (state.screen !== 'chat') {
      render();
    }
  });

  s.on('stage', ({ stage, detail }) => {
    state.stageDetail = detail || '';

    if (stage === 'creating') {
      state.stageIndex = 1;
      if (state.screen === 'offline') {
        state.offlineStatus = detail || 'Preparando...';
        render();
      }
    } else if (stage === 'waiting' || stage === 'signaling') {
      state.stageIndex = 1;
      state.busy = false;
      if (state.screen === 'offline') {
        state.offlineStatus = detail || '';
      }
      if (state.screen !== 'chat') render();
    } else if (stage === 'connecting') {
      state.stageIndex = 2;
      armConnectTimeout();
      if (state.screen === 'offline') {
        state.offlineStatus = detail || 'Conectando P2P...';
      }
      if (state.screen !== 'chat') render();
    } else if (stage === 'handshaking') {
      state.stageIndex = 3;
      if (state.screen !== 'chat') render();
    } else if (stage === 'connected') {
      clearConnectTimeout();
      state.stageIndex = 4;
      state.busy = false;
      state.errorMessage = '';
      // Clear sensitive offline tokens from memory/UI once connected
      state.offerToken = '';
      state.answerToken = '';
      state.inviteUrl = '';

      if (state.screen !== 'chat') {
        enterChatScreen();
      } else if (chatView) {
        chatView.setConnectionState('connected');
        chatView.appendSystemMessage(detail || 'Conexión restablecida (cifrado Double Ratchet preservado).');
      }
    } else if (stage === 'reconnecting') {
      if (chatView) {
        chatView.setConnectionState('reconnecting', detail);
      }
    } else if (stage === 'disconnected') {
      if (chatView) {
        chatView.setConnectionState('offline', detail);
      }
    }
  });

  s.on('security', (sec) => {
    state.sas = {
      emojis: sec.emojis || [],
      fingerprint: sec.fingerprint || '',
      localDtlsFp: sec.localDtlsFp || '',
      remoteDtlsFp: sec.remoteDtlsFp || '',
    };
    state.verified = Boolean(sec.verified);
    if (chatView) {
      chatView.setSecurityState(state.verified);
    }
    refreshInspector();
  });

  s.on('route', (stats) => {
    state.routeInfo = stats;
    refreshInspector();
  });

  s.on('message', (msg) => {
    if (!chatView) return;
    chatView.setTyping(false);
    chatView.appendMessage({
      id: msg.id,
      text: msg.text,
      direction: 'in',
      timestamp: msg.timestamp || Date.now(),
      ephSeconds: typeof msg.eph === 'number' ? msg.eph : 0,
    });
    session?.sendAck(msg.id);
  });

  s.on('ack', ({ id }) => {
    chatView?.markDelivered(id);
  });

  s.on('typing', ({ active }) => {
    chatView?.setTyping(Boolean(active));
  });

  session = s;
  return s;
}

// ============================================================
// USER ACTIONS
// ============================================================

async function handleCreateRoom() {
  state.errorMessage = '';
  state.busy = true;
  state.waitingRole = 'host';
  state.roomCode = '';
  state.inviteUrl = '';
  state.stageIndex = 1;
  state.stageDetail = 'Generando claves y conectando a relays...';
  state.timeoutHint = '';
  state.screen = 'waiting';
  render();

  try {
    const s = createFreshSession();
    const res = await s.createRoom();
    state.roomCode = res.roomCode || '';
    state.inviteUrl = res.inviteUrl || '';
    state.busy = false;
    render();
  } catch (err) {
    state.busy = false;
    state.screen = 'landing';
    state.errorMessage = err?.message || 'No se pudo crear la sala privada.';
    render();
  }
}

async function handleJoinRawInput(rawInput) {
  state.errorMessage = '';
  const trimmed = (rawInput || '').trim();
  if (!trimmed) return;

  // Check if user pasted an offline PAWN1 token on the landing screen
  if (trimmed.startsWith('PAWN1:')) {
    state.screen = 'offline';
    state.offlineMode = 'guest';
    state.offerToken = '';
    state.answerToken = '';
    render();
    await handleAcceptOfflineOffer(trimmed);
    return;
  }

  // Detect short visual reference code (XXX-XXX) which lacks the 256-bit PSK
  if (/^[A-Z0-9]{3}-[A-Z0-9]{3}$/i.test(trimmed)) {
    state.errorMessage = 'El código corto (XXX-XXX) es solo una referencia visual de la sala y no contiene la clave de cifrado de 256 bits. Pide a tu contacto el enlace completo de invitación (#r=...&k=...) o escanea su código QR.';
    render();
    return;
  }

  const parsed = parseInviteHash(trimmed);
  if (!parsed) {
    state.errorMessage = 'Enlace o token inválido. Pega un enlace de invitación completo de PAWN (#r=...&k=...), un token PAWN1:... o escanea el código QR.';
    render();
    return;
  }

  await joinParsedRoom(parsed);
}

async function joinParsedRoom({ roomId, pskB64 }) {
  state.errorMessage = '';
  state.busy = true;
  state.waitingRole = 'guest';
  state.roomCode = '';
  state.inviteUrl = '';
  state.stageIndex = 1;
  state.stageDetail = 'Conectando a relays de señalización...';
  state.timeoutHint = '';
  state.screen = 'waiting';
  render();

  try {
    const s = createFreshSession();
    await s.joinRoom({ roomId, pskB64 });
    state.busy = false;
    render();
  } catch (err) {
    state.busy = false;
    state.screen = 'landing';
    state.errorMessage = err?.message || 'No se pudo unir a la sala.';
    render();
  }
}

function handleCancelToLanding() {
  clearConnectTimeout();
  if (session) {
    session.burn();
    session = null;
  }
  if (chatView) {
    chatView.destroy();
    chatView = null;
  }
  state.screen = 'landing';
  state.busy = false;
  state.errorMessage = '';
  state.roomCode = '';
  state.inviteUrl = '';
  state.offerToken = '';
  state.answerToken = '';
  state.offlineStatus = '';
  state.sas = null;
  state.verified = false;
  state.routeInfo = null;
  render();
}

function handleBurnSession() {
  openBurnConfirmDialog({
    onConfirm: () => {
      // Wipe TURN credentials on explicit burn too
      state.netConfig.turnUrl = '';
      state.netConfig.turnUser = '';
      state.netConfig.turnPass = '';
      state.netConfig.turnSecret = '';
      state.logs = [];
      handleCancelToLanding();
      showToast('Sesión quemada y claves eliminadas de memoria.', 'success');
    },
  });
}

// ============================================================
// OFFLINE 2-STEP ACTIONS
// ============================================================

async function handleGenerateOfflineOffer() {
  state.errorMessage = '';
  state.busy = true;
  state.offlineStatus = 'Recopilando candidatos ICE...';
  render();

  try {
    const s = createFreshSession();
    const { token } = await s.createOfflineOffer();
    state.offerToken = token;
    state.busy = false;
    state.offlineStatus = 'Oferta lista. Comparte el QR o texto con tu contacto.';
    render();
  } catch (err) {
    state.busy = false;
    state.errorMessage = err?.message || 'No se pudo generar la oferta offline.';
    state.offlineStatus = '';
    render();
  }
}

async function handleAcceptOfflineOffer(token, clearInputCb) {
  state.errorMessage = '';
  state.busy = true;
  state.offlineStatus = 'Procesando oferta y recopilando rutas ICE...';
  render();

  try {
    const s = createFreshSession();
    const { token: answerToken } = await s.acceptOfflineOffer(token);
    if (clearInputCb) clearInputCb();
    state.answerToken = answerToken;
    state.busy = false;
    state.offlineStatus = 'Respuesta lista. Muéstrala al anfitrión para conectar.';
    render();
  } catch (err) {
    state.busy = false;
    state.errorMessage = err?.message || 'Token de oferta inválido.';
    state.offlineStatus = '';
    render();
  }
}

async function handleCompleteOfflineAnswer(token, clearInputCb) {
  state.errorMessage = '';
  state.busy = true;
  state.offlineStatus = 'Aplicando respuesta y abriendo canal cifrado...';
  render();

  try {
    if (!session) throw new Error('Primero genera una oferta offline.');
    await session.completeOfflineAnswer(token);
    if (clearInputCb) clearInputCb();
    state.busy = false;
  } catch (err) {
    state.busy = false;
    state.errorMessage = err?.message || 'Token de respuesta inválido.';
    state.offlineStatus = '';
    render();
  }
}

// ============================================================
// CHAT & INSPECTOR HELPERS
// ============================================================

function getInspectorProps() {
  return {
    sas: state.sas,
    verified: state.verified,
    routeInfo: state.routeInfo,
    logs: state.logs,
    onToggleVerified: () => {
      state.verified = !state.verified;
      chatView?.setSecurityState(state.verified);
      refreshInspector();
      showToast(
        state.verified ? 'Identidad SAS marcada como verificada.' : 'Verificación SAS desmarcada.',
        state.verified ? 'success' : 'info',
      );
    },
    onCopyFingerprint: async (fp) => {
      const ok = await copyText(fp);
      showToast(ok ? 'Huella copiada al portapapeles.' : 'No se pudo copiar la huella.', ok ? 'success' : 'error');
    },
    onClearLogs: () => {
      state.logs = [];
      refreshInspector();
    },
  };
}

function refreshInspector() {
  if (chatView) {
    chatView.updateInspector(getInspectorProps());
  }
}

function openInspectorOrSheet() {
  if (window.innerWidth >= 900) {
    state.inspectorOpen = !state.inspectorOpen;
    chatView?.setInspectorOpen(state.inspectorOpen);
  } else {
    openSecuritySheet(getInspectorProps());
  }
}

function enterChatScreen() {
  state.screen = 'chat';
  if (chatView) {
    chatView.destroy();
  }

  chatView = createChatView({
    initialEphSeconds: state.ephSeconds,
    inspectorOpen: state.inspectorOpen,
    callbacks: {
      onOpenSecurity: () => {
        if (window.innerWidth >= 900) {
          state.inspectorOpen = true;
          chatView?.setInspectorOpen(true);
        } else {
          openSecuritySheet(getInspectorProps());
        }
      },
      onOpenEphemeral: () => {
        openEphemeralDialog({
          currentSeconds: state.ephSeconds,
          onSelect: (sec) => {
            state.ephSeconds = sec;
            chatView?.setEphemeralState(sec);
            showToast(
              sec > 0 ? `Mensajes efímeros: ${sec}s` : 'Mensajes efímeros desactivados',
              'info',
            );
          },
        });
      },
      onToggleInspector: openInspectorOrSheet,
      onBurnSession: handleBurnSession,
      onManualReconnect: async () => {
        try {
          await session?.reconnect();
          showToast('Reintentando conexión P2P...', 'info');
        } catch (err) {
          showToast(err?.message || 'No se pudo reconectar.', 'error');
        }
      },
      onTyping: (active) => {
        session?.sendTyping(active);
      },
      onSendMessage: async (text) => {
        if (!session) return;
        try {
          const sent = await session.sendMessage(text, { ephSeconds: state.ephSeconds });
          chatView?.appendMessage({
            id: sent.id,
            text: sent.text,
            direction: 'out',
            timestamp: sent.timestamp,
            ephSeconds: sent.eph,
          });
        } catch (err) {
          showToast(err?.message || 'Error al enviar el mensaje.', 'error');
        }
      },
    },
  });

  appRoot.classList.add('in-chat');
  clearNode(appRoot);
  appRoot.appendChild(chatView.root);

  chatView.setSecurityState(state.verified);
  refreshInspector();
  const isFallback = state.routeInfo?.route === 'nostr-relay';
  chatView.appendSystemMessage(
    isFallback
      ? 'Canal cifrado con Double Ratchet activo vía Relay Efímero E2EE (WSS 443 — compatible con VPN y 4G/5G). Verifica los 6 símbolos SAS en la píldora de seguridad.'
      : 'Canal cifrado con Double Ratchet activo. Verifica los 6 símbolos SAS en la píldora de seguridad.',
  );
}

// ============================================================
// RENDER DISPATCHER (Landing / Waiting / Offline)
// ============================================================

function openSettings() {
  openSettingsDialog({
    config: state.netConfig,
    defaultRelays: DEFAULT_NOSTR_RELAYS,
    onSave: (nextCfg) => {
      state.netConfig = { ...nextCfg };
      if (session) {
        try {
          session.setNetworkConfig(state.netConfig);
        } catch (err) {
          showToast(err?.message || 'Error en configuración de red.', 'error');
          return;
        }
      }
      if (state.screen === 'waiting') {
        showToast(
          'Configuración guardada. Cancela y vuelve a crear o unirte a la sala para aplicar los cambios.',
          'info',
          4200,
        );
      } else {
        showToast('Configuración de red guardada en memoria.', 'success');
      }
      render();
    },
  });
}

function render() {
  if (state.screen === 'chat') return;

  const hasTurn = buildTurnUrls(state.netConfig.turnUrl).length > 0;
  appRoot.classList.remove('in-chat');
  const shell = el('div', { className: 'page-shell' },
    renderTopBar({
      theme: state.theme,
      hasTurn,
      onToggleTheme: toggleTheme,
      onOpenSettings: openSettings,
      onOpenLogs: () => openDiagnosticsDialog({
        logs: state.logs,
        onClear: () => { state.logs = []; },
      }),
    }),
  );

  if (state.screen === 'landing') {
    shell.appendChild(
      renderLandingView({
        errorMessage: state.errorMessage,
        isBusy: state.busy,
        onCreateRoom: handleCreateRoom,
        onJoinSubmit: handleJoinRawInput,
        onClipboardDenied: () => showToast(
          'El navegador bloqueó el portapapeles automático. Pega el código manualmente en el campo.',
          'info',
          3400,
        ),
        onScanQr: () => openQrScannerDialog({
          title: 'Escanear QR de Sala',
          onDetect: (decoded) => {
            handleJoinRawInput(decoded);
          },
        }),
        onOpenOffline: () => {
          state.errorMessage = '';
          state.offlineStatus = '';
          state.offerToken = '';
          state.answerToken = '';
          state.offlineMode = 'host';
          state.screen = 'offline';
          render();
        },
      }),
    );
  } else if (state.screen === 'waiting') {
    const isLocalhost = ['localhost', '127.0.0.1', '::1'].includes(window.location.hostname);
    const localhostHint = state.waitingRole === 'host' && isLocalhost
      ? 'Estás abriendo PAWN en localhost. Un móvil no podrá abrir este enlace QR; usa la versión desplegada en HTTPS (ej. GitHub Pages o Cloudflare Pages).'
      : '';

    shell.appendChild(
      renderWaitingView({
        role: state.waitingRole,
        roomCode: state.roomCode,
        inviteUrl: state.inviteUrl,
        stageIndex: state.stageIndex,
        stageDetail: state.stageDetail,
        timeoutHint: state.timeoutHint,
        localhostHint,
        errorMessage: state.errorMessage,
        onCancel: handleCancelToLanding,
        onCopyLink: async () => {
          const isHttpLink = /^https?:\/\//i.test(state.inviteUrl);
          const ok = await copyText(state.inviteUrl);
          showToast(
            ok
              ? (isHttpLink ? 'Enlace seguro copiado.' : 'Código de sala copiado.')
              : (isHttpLink ? 'No se pudo copiar el enlace.' : 'No se pudo copiar el código.'),
            ok ? 'success' : 'error',
          );
        },
        onShareLink: async () => {
          if (typeof navigator.share === 'function' && state.inviteUrl) {
            const isHttpLink = /^https?:\/\//i.test(state.inviteUrl);
            try {
              if (isHttpLink) {
                await navigator.share({
                  title: 'PAWN — Sala Privada Cifrada',
                  text: `Únete a mi sala privada en PAWN${state.roomCode ? ` (${state.roomCode})` : ''}:`,
                  url: state.inviteUrl,
                });
              } else {
                await navigator.share({
                  title: 'PAWN — Código de Sala Privada',
                  text: state.inviteUrl,
                });
              }
            } catch {
              // User cancelled native share sheet
            }
          }
        },
        onOpenSettings: openSettings,
      }),
    );
  } else if (state.screen === 'offline') {
    shell.appendChild(
      renderOfflineView({
        mode: state.offlineMode,
        offerToken: state.offerToken,
        answerToken: state.answerToken,
        statusText: state.offlineStatus,
        errorMessage: state.errorMessage,
        isBusy: state.busy,
        onClipboardDenied: () => showToast(
          'El navegador bloqueó el portapapeles automático. Pega el código manualmente en el campo.',
          'info',
          3400,
        ),
        onSelectMode: (mode) => {
          if (state.offlineMode === mode) return;
          if (session) {
            session.burn();
            session = null;
          }
          state.offlineMode = mode;
          state.offerToken = '';
          state.answerToken = '';
          state.errorMessage = '';
          state.offlineStatus = '';
          render();
        },
        onGenerateOffer: handleGenerateOfflineOffer,
        onAcceptOffer: handleAcceptOfflineOffer,
        onCompleteAnswer: handleCompleteOfflineAnswer,
        onScanForTarget: (cb) => openQrScannerDialog({
          title: 'Escanear Token Offline',
          onDetect: cb,
        }),
        onCopyToken: async (tok) => {
          const ok = await copyText(tok);
          showToast(ok ? 'Token copiado al portapapeles.' : 'No se pudo copiar el token.', ok ? 'success' : 'error');
        },
        onBack: handleCancelToLanding,
      }),
    );
  }

  clearNode(appRoot);
  appRoot.appendChild(shell);
}

// ============================================================
// BOOTSTRAP: URL FRAGMENT HYGIENE, PAGEHIDE, PWA SW
// ============================================================

function registerServiceWorker() {
  const proto = window.location.protocol;
  if ((proto === 'http:' || proto === 'https:') && 'serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {
      // Silently ignore SW registration errors (e.g. dev/self-signed)
    });
  }
}

function bootstrap() {
  applyTheme(state.theme);
  setupViewportSync();
  registerServiceWorker();

  // Ensure teardown on pagehide (skip when mobile browser enters bfcache)
  window.addEventListener('pagehide', (event) => {
    if (event?.persisted) return;
    clearConnectTimeout();
    if (chatView) {
      chatView.destroy();
      chatView = null;
    }
    if (session) {
      session.burn();
      session = null;
    }
  });

  // Warn clearly if Web Crypto API is disabled (e.g. Android content:// or http://192.168.x.x)
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    state.errorMessage =
      'Web Crypto está desactivado en este contexto. Si abriste pawn.html en Android desde Descargas o WhatsApp (content://), Chrome bloquea el cifrado: ábrelo desde Firefox Android, mediante ruta file://, o por HTTPS. Si usas una IP local (http://192.168.x.x), requiere HTTPS.';
    render();
    return;
  }

  // URL Fragment Hygiene: parse invite hash and immediately strip from address bar
  const rawHash = window.location.hash;
  const invite = parseInviteHash(rawHash);
  if (rawHash) {
    try {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    } catch {
      // Ignore replaceState failures on restricted origins (e.g. opaque file://)
    }
  }

  if (invite) {
    joinParsedRoom(invite);
  } else {
    render();
  }
}

bootstrap();

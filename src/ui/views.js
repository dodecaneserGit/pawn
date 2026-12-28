/**
 * PAWN UI Views & Modals.
 * Built strictly with safe DOM helpers (ZERO innerHTML).
 * Spanish UI matching the repository language.
 */

import {
  el,
  clearNode,
  svgIcon,
  copyText,
  pasteText,
  formatTime,
  formatCountdown,
} from './dom.js';
import { renderQrToCanvas, startQrScanner } from './qr.js';
import { resolveIceConfig, testTurnServer } from '../net/index.js';

/**
 * Top bar for Landing / Waiting / Offline views.
 */
export function renderTopBar({ theme, hasTurn = false, onToggleTheme, onOpenSettings, onOpenLogs }) {
  return el('header', { className: 'top-bar' },
    el('div', { className: 'brand' },
      el('span', { className: 'brand-mark' }, svgIcon('shield', 18)),
      el('span', { text: 'PAWN' }),
    ),
    el('div', { className: 'top-actions' },
      el('button', {
        type: 'button',
        className: 'btn-icon',
        'aria-label': 'Registros de diagnóstico',
        title: 'Registros de diagnóstico',
        onClick: onOpenLogs,
      }, svgIcon('terminal', 20)),
      el('button', {
        type: 'button',
        className: `btn-icon ${hasTurn ? 'active' : ''}`.trim(),
        'aria-label': hasTurn ? 'Configuración de red y TURN (TURN activo)' : 'Configuración de red y TURN',
        title: hasTurn ? 'Configuración de red y TURN (TURN activo)' : 'Configuración de red y TURN',
        onClick: onOpenSettings,
      }, svgIcon('settings', 20)),
      el('button', {
        type: 'button',
        className: 'btn-icon',
        'aria-label': theme === 'dark' ? 'Cambiar a tema claro' : 'Cambiar a tema oscuro',
        title: theme === 'dark' ? 'Tema claro' : 'Tema oscuro',
        onClick: onToggleTheme,
      }, svgIcon(theme === 'dark' ? 'sun' : 'moon', 20)),
    ),
  );
}

/**
 * Landing View ("Conectar y Listo").
 */
export function renderLandingView({
  onCreateRoom,
  onJoinSubmit,
  onScanQr,
  onOpenOffline,
  onClipboardDenied,
  errorMessage,
  isBusy,
}) {
  const joinInput = el('input', {
    type: 'text',
    id: 'join-input',
    className: 'mono-input',
    placeholder: 'Pega enlace de invitación (#r=...&k=...) o token PAWN1:...',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
    spellcheck: 'false',
    'aria-label': 'Enlace de invitación o token PAWN1',
  });

  const handleJoin = (e) => {
    if (e) e.preventDefault();
    const val = joinInput.value.trim();
    if (val) {
      onJoinSubmit(val);
    } else {
      joinInput.focus();
    }
  };

  const handlePasteJoin = async () => {
    const text = await pasteText();
    if (text && text.trim()) {
      joinInput.value = text.trim();
      onJoinSubmit(text.trim());
    } else {
      joinInput.focus();
      onClipboardDenied?.();
    }
  };

  return el('main', { className: 'scroll-main' },
    el('div', { className: 'container-narrow' },
      el('section', { className: 'hero' },
        el('div', { className: 'hero-badge' },
          svgIcon('lock', 13),
          el('span', { text: 'Double Ratchet · P2P · Sin servidores' }),
        ),
        el('h1', { className: 'hero-title', text: 'Chat privado, directo y efímero' }),
        el('p', {
          className: 'hero-subtitle',
          text: 'Cifrado de extremo a extremo en tu navegador. Cero cuentas, cero historial y cero rastros al cerrar.',
        }),
      ),

      errorMessage
        ? el('div', { className: 'alert-banner error', role: 'alert' },
            svgIcon('alert', 18),
            el('span', { text: errorMessage }),
          )
        : null,

      el('section', { className: 'card' },
        el('button', {
          type: 'button',
          className: 'btn btn-primary btn-block',
          disabled: isBusy,
          onClick: onCreateRoom,
        },
          svgIcon('shield', 18),
          el('span', { text: isBusy ? 'Preparando sala...' : 'Crear Sala Privada' }),
        ),

        el('div', { className: 'divider-text', text: 'o únete a una sala existente' }),

        el('form', { className: 'token-box', onSubmit: handleJoin },
          el('div', { className: 'join-row' },
            joinInput,
          ),
          el('div', { className: 'join-actions' },
            el('button', {
              type: 'submit',
              className: 'btn btn-secondary',
              disabled: isBusy,
            },
              svgIcon('link', 17),
              el('span', { text: 'Unirse a Sala' }),
            ),
            el('button', {
              type: 'button',
              className: 'btn btn-secondary',
              disabled: isBusy,
              onClick: onScanQr,
            },
              svgIcon('camera', 17),
              el('span', { text: 'Escanear QR' }),
            ),
          ),
          el('button', {
            type: 'button',
            className: 'btn btn-ghost btn-block',
            disabled: isBusy,
            onClick: handlePasteJoin,
          },
            svgIcon('paste', 16),
            el('span', { text: 'Pegar enlace del portapapeles y conectar' }),
          ),
        ),
      ),

      el('div', { className: 'landing-footer-link' },
        el('button', {
          type: 'button',
          className: 'btn btn-ghost',
          disabled: isBusy,
          onClick: onOpenOffline,
        },
          svgIcon('wifiOff', 16),
          el('span', { text: 'Modo Offline / Manual (Sin relays)' }),
        ),
      ),

      el('div', { className: 'feature-pills', 'aria-label': 'Características de seguridad' },
        el('span', { className: 'feature-pill' }, svgIcon('lock', 13), 'AES-256-GCM'),
        el('span', { className: 'feature-pill' }, svgIcon('shieldCheck', 13), 'Verificación SAS'),
        el('span', { className: 'feature-pill' }, svgIcon('clock', 13), 'Mensajes efímeros'),
      ),
    ),
  );
}

/**
 * 4-stage connection stepper definitions.
 */
const STAGES = [
  { id: 1, label: 'Sala lista' },
  { id: 2, label: 'Par conectado' },
  { id: 3, label: 'Enlazando P2P' },
  { id: 4, label: 'Cifrado E2EE' },
];

/**
 * Waiting / Pairing View (Host & Guest).
 */
export function renderWaitingView({
  role,
  roomCode,
  inviteUrl,
  stageIndex,
  stageDetail,
  timeoutHint,
  localhostHint,
  errorMessage,
  onCancel,
  onCopyLink,
  onShareLink,
  onOpenSettings,
}) {
  const qrCanvas = el('canvas', {
    'aria-label': 'Código QR de invitación a la sala',
  });

  if (inviteUrl) {
    renderQrToCanvas(qrCanvas, inviteUrl, { size: 224 });
  }

  const isHttpLink = typeof inviteUrl === 'string' && /^https?:\/\//i.test(inviteUrl);
  const canNativeShare = typeof navigator.share === 'function';

  const stepper = el('ol', {
    className: 'stepper',
    'aria-label': 'Progreso de conexión',
    style: { listStyle: 'none', margin: '0' },
  },
    ...STAGES.map((st) => {
      const stateClass = stageIndex > st.id ? 'done' : stageIndex === st.id ? 'active' : '';
      return el('li', { className: `step-item ${stateClass}`.trim() },
        el('span', { className: 'step-dot', 'aria-hidden': 'true' },
          stageIndex > st.id ? svgIcon('check', 13) : String(st.id),
        ),
        el('span', { text: st.label }),
      );
    }),
  );

  return el('main', { className: 'scroll-main' },
    el('div', { className: 'container-narrow' },
      el('div', { className: 'view-nav' },
        el('button', {
          type: 'button',
          className: 'btn btn-ghost',
          onClick: onCancel,
        },
          svgIcon('arrowLeft', 18),
          el('span', { text: 'Cancelar y volver' }),
        ),
      ),

      localhostHint
        ? el('div', { className: 'alert-banner warn', role: 'status' },
            svgIcon('alert', 18),
            el('span', { text: localhostHint }),
          )
        : null,

      errorMessage
        ? el('div', { className: 'alert-banner error', role: 'alert' },
            svgIcon('alert', 18),
            el('div', { style: { display: 'flex', flexDirection: 'column', gap: '8px' } },
              el('span', { text: errorMessage }),
              el('button', {
                type: 'button',
                className: 'btn btn-secondary',
                style: { alignSelf: 'flex-start' },
                onClick: onOpenSettings,
              },
                svgIcon('settings', 16),
                el('span', { text: 'Configurar TURN / Red' }),
              ),
            ),
          )
        : null,

      el('section', { className: 'card' },
        el('h2', {
          className: 'card-title',
          text: role === 'host' ? 'Invita a tu contacto' : 'Conectando a la sala...',
        }),

        role === 'host' && inviteUrl
          ? el('div', { className: 'qr-frame' },
              el('div', { className: 'qr-canvas-box' }, qrCanvas),
              roomCode
                ? el('div', { className: 'room-code-box' },
                    el('span', { className: 'room-code-label', text: 'Referencia visual de sala' }),
                    el('span', { className: 'room-code-value', text: roomCode }),
                  )
                : null,
              !isHttpLink
                ? el('input', {
                    type: 'text',
                    className: 'mono-input',
                    readonly: true,
                    value: inviteUrl,
                    'aria-label': 'Código de invitación de sala',
                    onClick: (e) => e.target.select(),
                  })
                : null,
              el('p', {
                className: 'form-hint',
                style: { textAlign: 'center', margin: '0' },
                text: isHttpLink
                  ? 'Escanea el QR o comparte el enlace seguro. La clave viaja solo en el fragmento (#) y nunca toca ningún servidor.'
                  : 'Modo archivo local (pawn.html): copia este código (#r=...&k=...) y pégalo en «Unirse a Sala» dentro del pawn.html del otro dispositivo.',
              }),
            )
          : el('p', {
              className: 'muted',
              style: { margin: '0' },
              text: stageDetail || 'Negociando conexión cifrada punto a punto...',
            }),

        role === 'host' && inviteUrl
          ? el('div', { className: 'share-actions' },
              canNativeShare
                ? el('button', {
                    type: 'button',
                    className: 'btn btn-primary',
                    onClick: onShareLink,
                  },
                    svgIcon('share', 17),
                    el('span', { text: isHttpLink ? 'Compartir enlace' : 'Compartir código' }),
                  )
                : null,
              el('button', {
                type: 'button',
                className: canNativeShare ? 'btn btn-secondary' : 'btn btn-primary',
                onClick: onCopyLink,
              },
                svgIcon('copy', 17),
                el('span', { text: isHttpLink ? 'Copiar enlace' : 'Copiar código' }),
              ),
            )
          : null,

        stepper,

        stageDetail
          ? el('p', {
              className: 'form-hint',
              style: { margin: '0', textAlign: 'center' },
              'aria-live': 'polite',
              text: stageDetail,
            })
          : null,

        timeoutHint
          ? el('div', { className: 'alert-banner warn' },
              svgIcon('wifi', 18),
              el('div', { style: { display: 'flex', flexDirection: 'column', gap: '8px' } },
                el('span', { text: timeoutHint }),
                el('button', {
                  type: 'button',
                  className: 'btn btn-secondary',
                  style: { alignSelf: 'flex-start' },
                  onClick: onOpenSettings,
                },
                  svgIcon('settings', 16),
                  el('span', { text: 'Configurar TURN / Red' }),
                ),
              ),
            )
          : null,
      ),
    ),
  );
}

/**
 * Offline / Manual 2-Step QR + Copy/Paste View (Zero Relays).
 */
export function renderOfflineView({
  mode, // 'host' | 'guest'
  offerToken,
  answerToken,
  statusText,
  errorMessage,
  isBusy,
  onSelectMode,
  onGenerateOffer,
  onAcceptOffer,
  onCompleteAnswer,
  onScanForTarget,
  onCopyToken,
  onClipboardDenied,
  onBack,
}) {
  const remoteInput = el('textarea', {
    id: 'offline-remote-token',
    className: 'mono-input',
    rows: '4',
    placeholder: mode === 'host'
      ? 'Pega aquí el token de respuesta (PAWN1:...) de tu contacto...'
      : 'Pega aquí el token de oferta (PAWN1:...) recibido...',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
    spellcheck: 'false',
  });

  const activeOutToken = mode === 'host' ? offerToken : answerToken;
  const qrCanvas = el('canvas', {
    'aria-label': mode === 'host' ? 'QR de oferta offline' : 'QR de respuesta offline',
  });
  if (activeOutToken) {
    renderQrToCanvas(qrCanvas, activeOutToken, { size: 224, errorCorrectionLevel: 'L' });
  }

  const handlePaste = async () => {
    const txt = await pasteText();
    if (txt && txt.trim()) {
      remoteInput.value = txt.trim();
    } else {
      remoteInput.focus();
      onClipboardDenied?.();
    }
  };

  const handleSubmitRemote = () => {
    const val = remoteInput.value.trim();
    if (!val) {
      remoteInput.focus();
      return;
    }
    if (mode === 'host') {
      onCompleteAnswer(val, () => { remoteInput.value = ''; });
    } else {
      onAcceptOffer(val, () => { remoteInput.value = ''; });
    }
  };

  return el('main', { className: 'scroll-main' },
    el('div', { className: 'container-narrow' },
      el('div', { className: 'view-nav' },
        el('button', {
          type: 'button',
          className: 'btn btn-ghost',
          onClick: onBack,
        },
          svgIcon('arrowLeft', 18),
          el('span', { text: 'Volver al inicio' }),
        ),
      ),

      el('div', { className: 'segmented-tabs', role: 'tablist' },
        el('button', {
          type: 'button',
          role: 'tab',
          'aria-selected': String(mode === 'host'),
          className: `seg-tab ${mode === 'host' ? 'active' : ''}`.trim(),
          onClick: () => onSelectMode('host'),
          text: '1. Crear Oferta (Anfitrión)',
        }),
        el('button', {
          type: 'button',
          role: 'tab',
          'aria-selected': String(mode === 'guest'),
          className: `seg-tab ${mode === 'guest' ? 'active' : ''}`.trim(),
          onClick: () => onSelectMode('guest'),
          text: '2. Responder (Invitado)',
        }),
      ),

      errorMessage
        ? el('div', { className: 'alert-banner error', role: 'alert' },
            svgIcon('alert', 18),
            el('span', { text: errorMessage }),
          )
        : null,

      statusText
        ? el('div', { className: 'alert-banner info', 'aria-live': 'polite' },
            svgIcon('info', 18),
            el('span', { text: statusText }),
          )
        : null,

      mode === 'host'
        ? el('section', { className: 'card' },
            el('h2', { className: 'card-title', text: 'Paso 1: Genera y envía tu oferta' }),
            !offerToken
              ? el('button', {
                  type: 'button',
                  className: 'btn btn-primary btn-block',
                  disabled: isBusy,
                  onClick: onGenerateOffer,
                },
                  svgIcon('qr', 18),
                  el('span', { text: isBusy ? 'Recopilando rutas ICE...' : 'Generar Oferta Offline' }),
                )
              : el('div', { className: 'token-box' },
                  el('div', { className: 'qr-frame' },
                    el('div', { className: 'qr-canvas-box' }, qrCanvas),
                  ),
                  el('textarea', {
                    className: 'mono-input',
                    rows: '3',
                    readonly: true,
                    value: offerToken,
                    'aria-label': 'Token de oferta generado',
                  }),
                  el('div', { className: 'field-actions' },
                    el('button', {
                      type: 'button',
                      className: 'btn btn-primary',
                      style: { flex: '1' },
                      onClick: () => onCopyToken(offerToken),
                    },
                      svgIcon('copy', 17),
                      el('span', { text: 'Copiar Oferta' }),
                    ),
                  ),
                ),

            offerToken
              ? el('div', { className: 'token-box', style: { marginTop: '8px' } },
                  el('h3', { className: 'card-title', text: 'Paso 2: Recibe la respuesta' }),
                  remoteInput,
                  el('div', { className: 'field-actions' },
                    el('button', {
                      type: 'button',
                      className: 'btn btn-secondary',
                      onClick: handlePaste,
                    }, svgIcon('paste', 16), 'Pegar'),
                    el('button', {
                      type: 'button',
                      className: 'btn btn-secondary',
                      onClick: () => onScanForTarget((decoded) => {
                        remoteInput.value = decoded;
                        onCompleteAnswer(decoded, () => { remoteInput.value = ''; });
                      }),
                    }, svgIcon('camera', 16), 'Escanear QR'),
                    el('button', {
                      type: 'button',
                      className: 'btn btn-primary',
                      style: { flex: '1' },
                      disabled: isBusy,
                      onClick: handleSubmitRemote,
                    }, svgIcon('check', 17), 'Conectar'),
                  ),
                )
              : null,
          )
        : el('section', { className: 'card' },
            el('h2', { className: 'card-title', text: 'Paso 1: Pega o escanea la oferta' }),
            !answerToken
              ? el('div', { className: 'token-box' },
                  remoteInput,
                  el('div', { className: 'field-actions' },
                    el('button', {
                      type: 'button',
                      className: 'btn btn-secondary',
                      onClick: handlePaste,
                    }, svgIcon('paste', 16), 'Pegar'),
                    el('button', {
                      type: 'button',
                      className: 'btn btn-secondary',
                      onClick: () => onScanForTarget((decoded) => {
                        remoteInput.value = decoded;
                        onAcceptOffer(decoded, () => { remoteInput.value = ''; });
                      }),
                    }, svgIcon('camera', 16), 'Escanear QR'),
                    el('button', {
                      type: 'button',
                      className: 'btn btn-primary',
                      style: { flex: '1' },
                      disabled: isBusy,
                      onClick: handleSubmitRemote,
                    }, svgIcon('qr', 17), isBusy ? 'Generando...' : 'Generar Respuesta'),
                  ),
                )
              : el('div', { className: 'token-box' },
                  el('p', {
                    className: 'form-hint',
                    style: { margin: '0' },
                    text: 'Envía este QR o token al anfitrión. El chat se abrirá automáticamente al conectar.',
                  }),
                  el('div', { className: 'qr-frame' },
                    el('div', { className: 'qr-canvas-box' }, qrCanvas),
                  ),
                  el('textarea', {
                    className: 'mono-input',
                    rows: '3',
                    readonly: true,
                    value: answerToken,
                    'aria-label': 'Token de respuesta generado',
                  }),
                  el('button', {
                    type: 'button',
                    className: 'btn btn-primary btn-block',
                    onClick: () => onCopyToken(answerToken),
                  },
                    svgIcon('copy', 17),
                    el('span', { text: 'Copiar Respuesta' }),
                  ),
                ),
          ),
    ),
  );
}

/**
 * Shared Security / Session Inspector content (used in Desktop sidebar & Mobile bottom-sheet).
 */
export function buildInspectorContent({
  sas,
  verified,
  routeInfo,
  logs,
  onToggleVerified,
  onCopyFingerprint,
  onClearLogs,
}) {
  const emojis = sas && Array.isArray(sas.emojis) ? sas.emojis : [];
  const fingerprint = sas && sas.fingerprint ? sas.fingerprint : 'Calculando...';

  const routeLabel = routeInfo?.route === 'p2p'
    ? 'P2P Directo'
    : routeInfo?.route === 'relay'
      ? 'TURN Relay'
      : routeInfo?.route === 'nostr-relay'
        ? 'Relay Efímero (E2EE)'
        : 'Detectando...';

  const rttLabel = typeof routeInfo?.rttMs === 'number' && Number.isFinite(routeInfo.rttMs)
    ? `${Math.round(routeInfo.rttMs)} ms`
    : '—';

  return el('div', { className: 'inspector-content' },
    // SAS Verification Section
    el('section', { className: 'inspector-section' },
      el('div', { className: 'section-label', text: 'Verificación de Identidad (SAS)' }),
      el('p', {
        className: 'form-hint',
        style: { margin: '0' },
        text: 'Compara estos 6 símbolos con tu contacto por voz o en persona para descartar intermediarios (MITM).',
      }),
      emojis.length > 0
        ? el('div', { className: 'sas-grid' },
            ...emojis.map((item) => {
              const emojiChar = typeof item === 'string' ? item : item.emoji;
              const wordLabel = typeof item === 'string' ? '' : (item.label || '');
              return el('div', { className: 'sas-item' },
                el('span', { className: 'sas-emoji', 'aria-hidden': 'true', text: emojiChar }),
                el('span', { className: 'sas-word', text: wordLabel }),
              );
            }),
          )
        : el('p', { className: 'muted', text: 'Esperando intercambio de claves...' }),

      el('button', {
        type: 'button',
        className: verified ? 'btn btn-secondary btn-block' : 'btn btn-primary btn-block',
        disabled: emojis.length === 0,
        onClick: onToggleVerified,
      },
        svgIcon(verified ? 'shieldCheck' : 'check', 18),
        el('span', { text: verified ? 'Verificación confirmada ✓' : 'Confirmar coincidencia' }),
      ),
    ),

    // Connection & Route Section
    el('section', { className: 'inspector-section' },
      el('div', { className: 'section-label', text: 'Conexión y Cifrado' }),
      el('div', { className: 'kv-list' },
        el('div', { className: 'kv-row' },
          el('span', { className: 'kv-key', text: 'Cifrado' }),
          el('span', { className: 'kv-val', text: 'Double Ratchet · AES-256' }),
        ),
        el('div', { className: 'kv-row' },
          el('span', { className: 'kv-key', text: 'Ruta' }),
          el('span', { className: 'kv-val', text: routeLabel }),
        ),
        el('div', { className: 'kv-row' },
          el('span', { className: 'kv-key', text: 'Latencia (RTT)' }),
          el('span', { className: 'kv-val mono', text: rttLabel }),
        ),
      ),
    ),

    // Fingerprint Section
    el('section', { className: 'inspector-section' },
      el('div', { className: 'section-label', text: 'Huella Criptográfica' }),
      el('div', { className: 'fp-box', text: fingerprint }),
      el('button', {
        type: 'button',
        className: 'btn btn-secondary btn-block',
        disabled: !sas?.fingerprint,
        onClick: () => onCopyFingerprint(fingerprint),
      },
        svgIcon('copy', 16),
        el('span', { text: 'Copiar huella' }),
      ),
    ),

    // Diagnostics Logs Section
    el('section', { className: 'inspector-section' },
      el('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between' } },
        el('span', { className: 'section-label', text: 'Registros (IPs ocultas)' }),
        el('button', {
          type: 'button',
          className: 'btn btn-ghost',
          style: { minHeight: '36px', padding: '0 8px', fontSize: '12px' },
          onClick: onClearLogs,
          text: 'Limpiar',
        }),
      ),
      el('div', { className: 'log-list', role: 'log', 'aria-live': 'off' },
        ...(logs.length > 0
          ? logs.slice(-60).map((line) => el('div', { text: line }))
          : [el('div', { className: 'muted', text: 'Sin eventos registrados.' })]),
      ),
    ),
  );
}

/**
 * Chat Workspace View Controller.
 * Manages incremental DOM updates for messages, single ephemeral timer per message,
 * typing indicator, reconnect banner, and desktop/mobile inspector.
 */
export function createChatView({
  initialEphSeconds,
  inspectorOpen,
  callbacks,
}) {
  const statusDot = el('span', { className: 'status-dot', 'aria-hidden': 'true' });
  const statusText = el('span', { text: 'Conectado' });

  const securityPillIcon = svgIcon('lock', 15);
  const securityPillLabel = el('span', { text: 'Verificar' });
  const securityPill = el('button', {
    type: 'button',
    className: 'pill-btn verify-pending',
    'aria-label': 'Verificar seguridad SAS',
    onClick: callbacks.onOpenSecurity,
  }, securityPillIcon, securityPillLabel);

  const ephPillLabel = el('span', {
    className: 'mono',
    text: initialEphSeconds > 0 ? formatCountdown(initialEphSeconds) : 'OFF',
  });
  const ephPill = el('button', {
    type: 'button',
    className: `pill-btn ${initialEphSeconds > 0 ? 'eph-active' : ''}`.trim(),
    'aria-label': 'Configurar mensajes efímeros',
    onClick: callbacks.onOpenEphemeral,
  }, svgIcon('clock', 15), ephPillLabel);

  const inspectorBtn = el('button', {
    type: 'button',
    className: 'btn-icon',
    'aria-label': 'Detalles e inspector de sesión',
    title: 'Inspector de sesión',
    onClick: callbacks.onToggleInspector,
  }, svgIcon('sidebar', 20));

  const burnBtn = el('button', {
    type: 'button',
    className: 'btn-icon danger',
    'aria-label': 'Quemar sesión y borrar todo',
    title: 'Quemar sesión',
    onClick: callbacks.onBurnSession,
  }, svgIcon('flame', 20));

  const header = el('header', { className: 'chat-header' },
    el('div', { className: 'chat-header-left' },
      el('div', { className: 'peer-status' }, statusDot, statusText),
    ),
    el('div', { className: 'chat-header-actions' },
      securityPill,
      ephPill,
      inspectorBtn,
      burnBtn,
    ),
  );

  // Reconnect Banner (hidden by default)
  const reconnectMsg = el('span', { text: 'Conexión interrumpida. Reconectando...' });
  const reconnectActionBtn = el('button', {
    type: 'button',
    className: 'btn btn-secondary',
    style: { minHeight: '36px', padding: '0 12px', fontSize: '13px' },
    onClick: callbacks.onManualReconnect,
  }, svgIcon('refresh', 14), 'Reintentar');

  const reconnectBanner = el('div', {
    className: 'reconnect-banner',
    role: 'status',
    hidden: true,
  },
    el('div', { className: 'reconnect-banner-text' }, svgIcon('wifiOff', 16), reconnectMsg),
    reconnectActionBtn,
  );

  // Messages Stream
  const streamEl = el('div', {
    className: 'messages-stream',
    role: 'log',
    'aria-live': 'polite',
    'aria-relevant': 'additions',
  });

  // Typing indicator node (appended/removed at bottom of stream)
  const typingEl = el('div', {
    className: 'typing-row',
    'aria-label': 'El contacto está escribiendo',
    hidden: true,
  },
    el('span', { className: 'typing-dot' }),
    el('span', { className: 'typing-dot' }),
    el('span', { className: 'typing-dot' }),
  );
  streamEl.appendChild(typingEl);

  // Composer
  const inputEl = el('textarea', {
    className: 'composer-input',
    rows: '1',
    placeholder: 'Escribe un mensaje cifrado...',
    'aria-label': 'Mensaje',
    autocomplete: 'off',
  });

  const sendBtn = el('button', {
    type: 'submit',
    className: 'composer-send',
    'aria-label': 'Enviar mensaje',
    disabled: true,
  }, svgIcon('send', 19));

  const autoResize = () => {
    inputEl.style.height = 'auto';
    inputEl.style.height = `${Math.min(inputEl.scrollHeight, 132)}px`;
  };

  let typingTimer = null;
  let isTypingSent = false;

  const notifyTyping = (active) => {
    if (active === isTypingSent) return;
    isTypingSent = active;
    callbacks.onTyping(active);
  };

  inputEl.addEventListener('input', () => {
    autoResize();
    const hasText = inputEl.value.trim().length > 0;
    sendBtn.disabled = !hasText;
    if (hasText) {
      notifyTyping(true);
      clearTimeout(typingTimer);
      typingTimer = setTimeout(() => notifyTyping(false), 2500);
    } else {
      clearTimeout(typingTimer);
      notifyTyping(false);
    }
  });

  const submitMessage = (e) => {
    if (e) e.preventDefault();
    const text = inputEl.value.trim();
    if (!text) return;
    clearTimeout(typingTimer);
    notifyTyping(false);
    callbacks.onSendMessage(text);
    inputEl.value = '';
    autoResize();
    sendBtn.disabled = true;
    inputEl.focus();
  };

  inputEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      submitMessage();
    }
  });

  const composerForm = el('form', { className: 'composer', onSubmit: submitMessage },
    inputEl,
    sendBtn,
  );

  // Desktop collapsible Inspector Panel
  const inspectorPanel = el('aside', {
    className: `inspector-panel ${inspectorOpen ? '' : 'collapsed'}`.trim(),
    'aria-label': 'Inspector de sesión',
  });

  const root = el('div', { className: 'chat-frame' },
    header,
    el('div', { className: 'chat-body' },
      el('div', { className: 'chat-column' },
        reconnectBanner,
        streamEl,
        composerForm,
      ),
      inspectorPanel,
    ),
  );

  // Message tracking: strictly ONE timer per message ID!
  /** @type {Map<string, { rowEl: HTMLElement, textEl: HTMLElement, ackEl: HTMLElement|null, timerId: number|null }>} */
  const messagesMap = new Map();
  let lastSender = null;

  const scrollToBottom = () => {
    streamEl.scrollTop = streamEl.scrollHeight;
  };

  const purgeMessage = (id) => {
    const entry = messagesMap.get(id);
    if (!entry) return;
    if (entry.timerId !== null) {
      clearInterval(entry.timerId);
      entry.timerId = null;
    }
    messagesMap.delete(id);

    // Overwrite sensitive plaintext immediately before removal
    entry.textEl.textContent = '';
    entry.rowEl.classList.add('expiring');

    const prefersReduced = typeof window.matchMedia === 'function'
      && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (prefersReduced) {
      entry.rowEl.remove();
    } else {
      setTimeout(() => {
        entry.rowEl.remove();
      }, 220);
    }
  };

  const appendSystemMessage = (text) => {
    lastSender = null;
    const notice = el('div', { className: 'sys-notice', text });
    streamEl.insertBefore(notice, typingEl);
    scrollToBottom();
  };

  const appendMessage = ({ id, text, direction, timestamp = Date.now(), ephSeconds = 0 }) => {
    // Prevent duplicate DOM nodes / duplicate timers for the same ID
    if (messagesMap.has(id)) return;

    const isGrouped = lastSender === direction;
    lastSender = direction;

    const textEl = el('p', { className: 'msg-text', text });
    const timeEl = el('span', { className: 'mono', text: formatTime(timestamp) });

    let ackEl = null;
    if (direction === 'out') {
      ackEl = el('span', { className: 'msg-ack', 'aria-label': 'Enviado' }, svgIcon('check', 14));
    }

    let ephPillEl = null;
    let ephTextEl = null;
    if (ephSeconds > 0) {
      ephTextEl = el('span', { text: formatCountdown(ephSeconds) });
      ephPillEl = el('span', {
        className: `eph-pill ${ephSeconds <= 5 ? 'urgent' : ''}`.trim(),
        'aria-label': `Se autodestruye en ${ephSeconds} segundos`,
      }, svgIcon('clock', 11), ephTextEl);
    }

    const metaEl = el('div', { className: 'msg-meta' },
      ephPillEl,
      timeEl,
      ackEl,
    );

    const rowEl = el('div', {
      className: `msg-row ${direction} ${isGrouped ? 'grouped' : ''}`.trim(),
    },
      el('div', { className: 'msg-bubble' }, textEl, metaEl),
    );

    streamEl.insertBefore(rowEl, typingEl);

    let timerId = null;
    if (ephSeconds > 0 && ephPillEl && ephTextEl) {
      const expiresAt = Date.now() + ephSeconds * 1000;
      timerId = window.setInterval(() => {
        const remaining = Math.ceil((expiresAt - Date.now()) / 1000);
        if (remaining <= 0) {
          purgeMessage(id);
          return;
        }
        ephTextEl.textContent = formatCountdown(remaining);
        if (remaining <= 5) {
          ephPillEl.classList.add('urgent');
        }
      }, 500);
    }

    messagesMap.set(id, { rowEl, textEl, ackEl, timerId });
    scrollToBottom();
  };

  const markDelivered = (id) => {
    const entry = messagesMap.get(id);
    if (!entry || !entry.ackEl) return;
    clearNode(entry.ackEl);
    entry.ackEl.appendChild(svgIcon('checkDouble', 14));
    entry.ackEl.classList.add('delivered');
    entry.ackEl.setAttribute('aria-label', 'Entregado');
  };

  const setTyping = (active) => {
    typingEl.hidden = !active;
    if (active) scrollToBottom();
  };

  const setConnectionState = (state, detail) => {
    statusDot.classList.remove('reconnecting', 'offline');
    if (state === 'connected') {
      statusText.textContent = 'Conectado';
      reconnectBanner.hidden = true;
    } else if (state === 'reconnecting') {
      statusDot.classList.add('reconnecting');
      statusText.textContent = 'Reconectando...';
      reconnectMsg.textContent = detail || 'Conexión interrumpida. Intentando reconectar...';
      reconnectBanner.hidden = false;
    } else {
      statusDot.classList.add('offline');
      statusText.textContent = 'Desconectado';
      reconnectMsg.textContent = detail || 'Se perdió la conexión con el contacto.';
      reconnectBanner.hidden = false;
    }
  };

  const setSecurityState = (verified) => {
    securityPill.classList.toggle('verified', verified);
    securityPill.classList.toggle('verify-pending', !verified);
    securityPillLabel.textContent = verified ? 'Verificado' : 'Verificar';
  };

  const setEphemeralState = (seconds) => {
    ephPill.classList.toggle('eph-active', seconds > 0);
    ephPillLabel.textContent = seconds > 0 ? formatCountdown(seconds) : 'OFF';
  };

  const setInspectorOpen = (open) => {
    inspectorPanel.classList.toggle('collapsed', !open);
  };

  const updateInspector = (props) => {
    clearNode(inspectorPanel);
    inspectorPanel.appendChild(buildInspectorContent(props));
  };

  const destroy = () => {
    clearTimeout(typingTimer);
    for (const entry of messagesMap.values()) {
      if (entry.timerId !== null) clearInterval(entry.timerId);
      entry.textEl.textContent = '';
    }
    messagesMap.clear();
  };

  return {
    root,
    appendSystemMessage,
    appendMessage,
    markDelivered,
    setTyping,
    setConnectionState,
    setSecurityState,
    setEphemeralState,
    setInspectorOpen,
    updateInspector,
    scrollToBottom,
    destroy,
  };
}

/* ============================================================
   MODALS / DIALOGS
   ============================================================ */

function createDialogShell(title, iconName, { sheetMobile = true, onClose } = {}) {
  const dialog = el('dialog', {
    className: `modal-dialog ${sheetMobile ? 'sheet-mobile' : ''}`.trim(),
  });

  const close = () => {
    if (dialog.open) dialog.close();
    dialog.remove();
    if (onClose) onClose();
  };

  dialog.addEventListener('cancel', (e) => {
    e.preventDefault();
    close();
  });

  dialog.addEventListener('click', (e) => {
    if (e.target === dialog) close();
  });

  const header = el('div', { className: 'modal-header' },
    el('h2', { className: 'modal-title' }, svgIcon(iconName, 18), el('span', { text: title })),
    el('button', {
      type: 'button',
      className: 'btn-icon',
      'aria-label': 'Cerrar',
      onClick: close,
    }, svgIcon('close', 20)),
  );

  const body = el('div', { className: 'modal-body' });
  dialog.append(header, body);
  document.body.appendChild(dialog);
  dialog.showModal();

  return { dialog, body, close };
}

/**
 * Network / TURN / Nostr Relays Settings Modal.
 */
export function openSettingsDialog({ config, defaultRelays, onSave }) {
  const { body, close } = createDialogShell('Configuración de Red y TURN', 'settings');

  let authMode = config.turnAuthMode === 'secret' ? 'secret' : 'static';

  const turnUrlInput = el('input', {
    type: 'text',
    id: 'cfg-turn-url',
    className: 'mono-input',
    placeholder: 'turn:relay.ejemplo.com:3478 o turns:...:443',
    value: config.turnUrl || '',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
    spellcheck: 'false',
  });

  const turnUserInput = el('input', {
    type: 'text',
    id: 'cfg-turn-user',
    placeholder: 'Usuario TURN',
    value: config.turnUser || '',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
  });

  const createSecretField = ({ id, placeholder, value }) => {
    const input = el('input', {
      type: 'password',
      id,
      placeholder,
      value: value || '',
      autocomplete: 'off',
      style: { flex: '1' },
    });
    let revealed = false;
    const toggleBtn = el('button', {
      type: 'button',
      className: 'btn-icon',
      'aria-label': 'Mostrar contraseña',
      title: 'Mostrar/ocultar',
      onClick: () => {
        revealed = !revealed;
        input.type = revealed ? 'text' : 'password';
        toggleBtn.setAttribute('aria-label', revealed ? 'Ocultar contraseña' : 'Mostrar contraseña');
        clearNode(toggleBtn);
        toggleBtn.appendChild(svgIcon(revealed ? 'eyeOff' : 'eye', 18));
      },
    }, svgIcon('eye', 18));
    const wrap = el('div', { style: { display: 'flex', gap: '6px', alignItems: 'center' } }, input, toggleBtn);
    return { input, wrap };
  };

  const passField = createSecretField({
    id: 'cfg-turn-pass',
    placeholder: 'Contraseña / credencial TURN',
    value: config.turnPass || '',
  });
  const turnPassInput = passField.input;

  const secretField = createSecretField({
    id: 'cfg-turn-secret',
    placeholder: 'static-auth-secret de coturn',
    value: config.turnSecret || '',
  });
  const turnSecretInput = secretField.input;

  const staticFieldsWrap = el('div', { style: { display: 'flex', flexDirection: 'column', gap: '12px' } },
    el('div', { className: 'form-field' },
      el('label', { className: 'form-label', for: 'cfg-turn-user', text: 'Usuario TURN' }),
      turnUserInput,
    ),
    el('div', { className: 'form-field' },
      el('label', { className: 'form-label', for: 'cfg-turn-pass', text: 'Credencial TURN' }),
      passField.wrap,
    ),
  );

  const secretFieldsWrap = el('div', { className: 'form-field' },
    el('label', { className: 'form-label', for: 'cfg-turn-secret', text: 'Auth Secret (coturn use-auth-secret)' }),
    secretField.wrap,
    el('span', { className: 'form-hint', text: 'Genera credenciales HMAC-SHA1 temporales (1 h) en tu dispositivo. Nunca se comparte el secreto con el invitado.' }),
  );

  const tabStatic = el('button', {
    type: 'button',
    role: 'tab',
    className: 'seg-tab',
    text: 'Usuario y contraseña',
  });
  const tabSecret = el('button', {
    type: 'button',
    role: 'tab',
    className: 'seg-tab',
    text: 'Auth Secret (coturn)',
  });

  const syncAuthMode = () => {
    const isSecret = authMode === 'secret';
    tabStatic.classList.toggle('active', !isSecret);
    tabSecret.classList.toggle('active', isSecret);
    tabStatic.setAttribute('aria-selected', String(!isSecret));
    tabSecret.setAttribute('aria-selected', String(isSecret));
    staticFieldsWrap.hidden = isSecret;
    secretFieldsWrap.hidden = !isSecret;
  };
  tabStatic.addEventListener('click', () => { authMode = 'static'; syncAuthMode(); });
  tabSecret.addEventListener('click', () => { authMode = 'secret'; syncAuthMode(); });
  syncAuthMode();

  const forceRelayCheck = el('input', {
    type: 'checkbox',
    id: 'cfg-force-relay',
    checked: Boolean(config.forceRelay),
  });

  const shareTurnCheck = el('input', {
    type: 'checkbox',
    id: 'cfg-share-turn',
    checked: Boolean(config.shareTurnWithPeer),
  });

  const allowFallbackCheck = el('input', {
    type: 'checkbox',
    id: 'cfg-allow-fallback',
    checked: config.allowRelayFallback !== false,
  });

  const preferFallbackCheck = el('input', {
    type: 'checkbox',
    id: 'cfg-prefer-fallback',
    checked: Boolean(config.preferRelayFallback),
  });

  const relaysInput = el('textarea', {
    id: 'cfg-relays',
    className: 'mono-input',
    rows: '4',
    value: (config.relays && config.relays.length > 0 ? config.relays : defaultRelays).join('\n'),
    autocomplete: 'off',
    spellcheck: 'false',
  });

  const errBox = el('div', { className: 'alert-banner error', role: 'alert', hidden: true });
  const errText = el('span');
  errBox.append(svgIcon('alert', 18), errText);

  const testResultBox = el('div', { className: 'alert-banner info', role: 'status', hidden: true });
  testResultBox.append(svgIcon('info', 18), el('span'));

  const testTurnBtn = el('button', {
    type: 'button',
    className: 'btn btn-secondary btn-block',
  }, svgIcon('wifi', 16), el('span', { text: 'Probar servidor TURN' }));

  const showTestResult = (variant, iconName, text) => {
    testResultBox.className = `alert-banner ${variant}`;
    clearNode(testResultBox);
    testResultBox.append(svgIcon(iconName, 18), el('span', { text }));
    testResultBox.hidden = false;
  };

  testTurnBtn.addEventListener('click', async () => {
    errBox.hidden = true;
    const turnUrl = turnUrlInput.value.trim();
    const turnUser = turnUserInput.value.trim();
    const turnPass = turnPassInput.value;
    const turnSecret = turnSecretInput.value;

    testTurnBtn.disabled = true;
    clearNode(testTurnBtn);
    testTurnBtn.append(svgIcon('refresh', 16), el('span', { text: 'Probando TURN...' }));
    showTestResult('info', 'info', 'Comprobando alcance y credenciales del servidor TURN...');

    try {
      const res = await testTurnServer({
        turnUrl,
        turnAuthMode: authMode,
        turnUser,
        turnPass,
        turnSecret,
      });
      if (res.ok) {
        const protos = Array.isArray(res.protocols) && res.protocols.length > 0
          ? ` (${res.protocols.join('/').toUpperCase()})`
          : '';
        showTestResult(
          'success',
          'check',
          `TURN operativo — relay recibido en ${res.latencyMs} ms${protos}.`,
        );
      } else {
        showTestResult('error', 'alert', res.message || 'No se pudo conectar al servidor TURN.');
      }
    } catch (err) {
      showTestResult('error', 'alert', err?.message || 'Error al probar el servidor TURN.');
    } finally {
      testTurnBtn.disabled = false;
      clearNode(testTurnBtn);
      testTurnBtn.append(svgIcon('wifi', 16), el('span', { text: 'Probar servidor TURN' }));
    }
  });

  const form = el('form', {
    style: { display: 'flex', flexDirection: 'column', gap: '16px' },
    onSubmit: async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      const turnUrl = turnUrlInput.value.trim();
      const turnUser = turnUserInput.value.trim();
      const turnPass = turnPassInput.value;
      const turnSecret = turnSecretInput.value;
      const forceRelay = forceRelayCheck.checked;

      const relays = relaysInput.value
        .split('\n')
        .map((s) => s.trim())
        .filter((s) => s.startsWith('wss://'));

      const candidate = {
        turnUrl,
        turnAuthMode: authMode,
        turnUser,
        turnPass,
        turnSecret,
        forceRelay,
        shareTurnWithPeer: shareTurnCheck.checked,
        allowRelayFallback: allowFallbackCheck.checked,
        preferRelayFallback: preferFallbackCheck.checked,
        relays: relays.length > 0 ? relays : [...defaultRelays],
      };

      try {
        await resolveIceConfig(candidate);
      } catch (err) {
        errText.textContent = err?.message || 'Configuración TURN inválida.';
        errBox.hidden = false;
        turnUrlInput.focus();
        return;
      }

      onSave(candidate);
      close();
    },
  },
    errBox,
    el('label', { className: 'toggle-row' },
      el('div', null,
        el('div', { className: 'form-label', text: 'Respaldo automático VPN / 4G / 5G' }),
        el('div', { className: 'form-hint', text: 'Si P2P/TURN falla (ej. VPN o NAT simétrico), conecta por Relay Efímero E2EE (WSS 443, doble cifrado, cero almacenamiento).' }),
      ),
      allowFallbackCheck,
    ),
    el('label', { className: 'toggle-row' },
      el('div', null,
        el('div', { className: 'form-label', text: 'Usar Relay Efímero directo (modo VPN estricto)' }),
        el('div', { className: 'form-hint', text: 'Omite el intento P2P y conecta al instante por WSS 443 con Double Ratchet.' }),
      ),
      preferFallbackCheck,
    ),
    el('div', { className: 'form-field' },
      el('label', { className: 'form-label', for: 'cfg-turn-url', text: 'Servidor TURN propio (opcional)' }),
      turnUrlInput,
      el('span', { className: 'form-hint', text: 'Formatos: turn:servidor:3478 o turns:servidor:443 (sin usuario:pass@ en la URL).' }),
    ),
    el('div', { className: 'segmented-tabs', role: 'tablist', 'aria-label': 'Modo de autenticación TURN' },
      tabStatic,
      tabSecret,
    ),
    staticFieldsWrap,
    secretFieldsWrap,
    testTurnBtn,
    testResultBox,
    el('label', { className: 'toggle-row' },
      el('div', null,
        el('div', { className: 'form-label', text: 'Forzar TURN Relay (ocultar IP al par)' }),
        el('div', { className: 'form-hint', text: 'Omite STUN y desactiva el respaldo automático; exige TURN válido.' }),
      ),
      forceRelayCheck,
    ),
    el('label', { className: 'toggle-row' },
      el('div', null,
        el('div', { className: 'form-label', text: 'Compartir TURN cifrado con el invitado' }),
        el('div', { className: 'form-hint', text: 'El invitado móvil usará credenciales temporales derivadas sin configurar nada.' }),
      ),
      shareTurnCheck,
    ),
    el('div', { className: 'form-field' },
      el('label', { className: 'form-label', for: 'cfg-relays', text: 'Relays Nostr de señalización (uno por línea, wss://)' }),
      relaysInput,
    ),
    el('div', { style: { display: 'flex', gap: '8px' } },
      el('button', { type: 'button', className: 'btn btn-secondary', style: { flex: '1' }, onClick: close, text: 'Cancelar' }),
      el('button', { type: 'submit', className: 'btn btn-primary', style: { flex: '1' }, text: 'Guardar' }),
    ),
  );

  body.appendChild(form);
}

/**
 * Ephemeral Timer Selector Sheet.
 */
export function openEphemeralDialog({ currentSeconds, onSelect }) {
  const { body, close } = createDialogShell('Mensajes Efímeros', 'clock');
  const presets = [
    { label: 'Desactivado', value: 0 },
    { label: '10 seg', value: 10 },
    { label: '30 seg', value: 30 },
    { label: '1 min', value: 60 },
    { label: '5 min', value: 300 },
    { label: '1 hora', value: 3600 },
  ];

  body.append(
    el('p', {
      className: 'form-hint',
      style: { margin: '0' },
      text: 'Los mensajes nuevos se eliminarán completamente del DOM y de la memoria al llegar a 0.',
    }),
    el('div', { className: 'eph-options' },
      ...presets.map((p) =>
        el('button', {
          type: 'button',
          className: `eph-opt-btn ${currentSeconds === p.value ? 'active' : ''}`.trim(),
          onClick: () => {
            onSelect(p.value);
            close();
          },
          text: p.label,
        }),
      ),
    ),
  );
}

/**
 * Mobile Security & Inspector Bottom Sheet.
 */
export function openSecuritySheet(props) {
  const { body, close } = createDialogShell('Seguridad e Inspector', 'shieldCheck');
  const render = () => {
    clearNode(body);
    body.appendChild(buildInspectorContent({
      ...props,
      onToggleVerified: () => {
        props.onToggleVerified();
        props.verified = !props.verified;
        render();
      },
      onClearLogs: () => {
        props.onClearLogs();
        props.logs = [];
        render();
      },
    }));
  };
  render();
  return { close };
}

/**
 * Diagnostics Drawer Modal (for Landing/Waiting screens).
 */
export function openDiagnosticsDialog({ logs, onClear }) {
  const { body } = createDialogShell('Registros de Diagnóstico', 'terminal');
  const list = el('div', { className: 'log-list', style: { maxHeight: '360px' } },
    ...(logs.length > 0
      ? logs.slice(-100).map((l) => el('div', { text: l }))
      : [el('div', { className: 'muted', text: 'Sin registros todavía.' })]),
  );

  body.append(
    el('p', {
      className: 'form-hint',
      style: { margin: '0' },
      text: 'Las direcciones IP y credenciales se ocultan automáticamente.',
    }),
    list,
    el('button', {
      type: 'button',
      className: 'btn btn-secondary btn-block',
      onClick: () => {
        onClear();
        clearNode(list);
        list.appendChild(el('div', { className: 'muted', text: 'Registros limpiados.' }));
      },
      text: 'Limpiar registros',
    }),
  );
}

/**
 * Live Camera QR Scanner Modal.
 */
export function openQrScannerDialog({ title = 'Escanear código QR', onDetect }) {
  let scannerHandle = null;
  const { body, close } = createDialogShell(title, 'camera', {
    onClose: () => {
      if (scannerHandle) {
        scannerHandle.stop();
        scannerHandle = null;
      }
    },
  });

  const video = el('video', { playsinline: true, muted: true });
  const errBanner = el('div', { className: 'alert-banner error', role: 'alert', hidden: true });
  const errText = el('span');
  errBanner.append(svgIcon('alert', 18), errText);

  body.append(
    el('div', { className: 'scanner-viewport' },
      video,
      el('div', { className: 'scanner-reticle', 'aria-hidden': 'true' }),
    ),
    errBanner,
    el('p', {
      className: 'form-hint',
      style: { margin: '0', textAlign: 'center' },
      text: 'Apunta la cámara al código QR de PAWN en el otro dispositivo.',
    }),
    el('button', {
      type: 'button',
      className: 'btn btn-secondary btn-block',
      onClick: close,
      text: 'Cancelar',
    }),
  );

  startQrScanner(
    video,
    (decoded) => {
      close();
      onDetect(decoded);
    },
    (errMsg) => {
      errText.textContent = errMsg;
      errBanner.hidden = false;
    },
  ).then((handle) => {
    scannerHandle = handle;
  });
}

/**
 * Burn Session Confirmation Modal.
 */
export function openBurnConfirmDialog({ onConfirm }) {
  const { body, close } = createDialogShell('Quemar Sesión', 'flame');
  body.append(
    el('p', {
      style: { margin: '0', color: 'var(--text-secondary)' },
      text: 'Esto cerrará la conexión P2P inmediatamente, destruirá las claves criptográficas en memoria y borrará todos los mensajes de la pantalla.',
    }),
    el('div', { style: { display: 'flex', gap: '8px' } },
      el('button', { type: 'button', className: 'btn btn-secondary', style: { flex: '1' }, onClick: close, text: 'Cancelar' }),
      el('button', {
        type: 'button',
        className: 'btn btn-danger-solid',
        style: { flex: '1' },
        onClick: () => {
          close();
          onConfirm();
        },
      }, svgIcon('flame', 17), 'Quemar ahora'),
    ),
  );
}

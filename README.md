# [ PAWN ] v2

> Conexión directa. Cifrado extremo a extremo. Sin servidores propios. Sin logs. Sin rastro.

Chat peer-to-peer cifrado de extremo a extremo sobre WebRTC DataChannel, con **cascada de transporte serverless en 3 niveles** (`P2P Directo` → `TURN Relay` → `Relay Efímero E2EE` automático sobre WSS 443 para VPN y 4G/5G), **modo 100% offline sin relays**, **Double Ratchet endurecido** y **verificación SAS**. Disponible como **PWA instalable** y como **archivo HTML único autocontenido** (`pawn.html`).

---

## ⚡ Novedades de PAWN v2

### Señalización Híbrida Serverless («Conectar y Listo»)
- **⚡ Modo 1 Clic (Nostr Efímero E2EE)** — Crea una sala y comparte el enlace (`#r=...&k=...`), el código QR o usa la Web Share API. Los mensajes de señalización (ofertas/respuestas SDP, candidatos Trickle ICE en lote `ice-batch` y configuración TURN opcional) viajan cifrados con **AES-256-GCM + AAD** usando la clave del `#fragment` URL (que nunca se envía al servidor HTTP y se limpia al instante de la barra de direcciones con `history.replaceState`) sobre 5 relays Nostr públicos verificados (`kind: 25050`, eventos efímeros sin persistencia: `nos.lol`, `relay.primal.net`, `relay.snort.social`, `nostr.bitcoiner.social`, `offchain.pub`) y etiquetas `#t` cegadas por SHA-256. En cuanto abre el DataChannel P2P, **todos los WebSockets de señalización se desconectan inmediatamente**.
- **📴 Modo 100% Offline / Manual (Sin relays)** — Intercambio clásico en 2 pasos (Oferta / Respuesta) mediante QR + escáner de cámara (`BarcodeDetector` con respaldo `jsQR`) o copiar/pegar de tokens `PAWN1:` compactos con poda SDP y compresión `deflate-raw` acotada (límite anti-bomba de 64 KB).

### Cascada de Transporte de 3 Niveles (VPN + 4G/5G Ready)
1. **Nivel 1 — `P2P Directo` (WebRTC)**: conexión directa UDP/ICE entre ambos dispositivos; cierra todos los WebSockets al conectar.
2. **Nivel 2 — `TURN Relay` (opcional)**: soporta tanto **Usuario y contraseña** estáticos como **`Auth Secret` (`coturn` `use-auth-secret`, HMAC-SHA1)**, con botón de visibilidad de contraseña y prueba en vivo **Probar servidor TURN**.
3. **Nivel 3 — `Relay Efímero (E2EE)` automático (WSS 443)**: si P2P y TURN fallan (típico con **Firefox + VPN + NAT simétrico 4G/5G**), conmuta automáticamente a un túnel cifrado sobre los relays Nostr efímeros `kind: 25050` por puerto `443`, manteniendo intacto el **Double Ratchet (AES-256-GCM + AAD + SAS)** dentro del sobre cifrado `PSK` y cero almacenamiento. También puede activarse directamente con **Usar Relay Efímero directo (modo VPN estricto)**. *(Se desactiva estrictamente si se marca **Forzar TURN Relay**).*

### WebRTC y Conectividad Móvil / Multi-Dispositivo
- **🤝 WebRTC Perfect Negotiation** — Negociación simétrica (`polite`/`impolite`) sin colisiones: cualquiera de los dos extremos puede iniciar un ICE restart limpio tras un cambio de red (Wi-Fi ↔ 4G/5G).
- **🌊 Trickle ICE en lote + ICE Vanilla limpio** — Agrupación `ice-batch` con almacenamiento temporal de candidatos remotos tempranos para evitar carreras en redes lentas o móviles.
- **🌐 Soporte TURN completo (UDP, TCP y TLS 443)** — Normalización de URIs `turn:` / `turns:` (sin auto-añadir `turns:<IP>:443` en IPs literales sin certificado TLS), soporte `static` y `use-auth-secret` (HMAC-SHA1 con TTL de 1 h), y propagación cifrada de credenciales temporales (nunca se comparte el `static-auth-secret` con el invitado).
- **🛡️ Modo `Forzar TURN Relay` estricto** — Si se activa sin un servidor TURN válido, falla de forma explícita, omite STUN y desactiva el respaldo automático para evitar fugas de IP real.
- **💓 Heartbeat con detección real de caída y recuperación móvil** — `PING`/`PONG` adaptativo con reconexión automática tanto en WebRTC (ICE restart) como en Relay Efímero E2EE (`visibilitychange`), preservando intacto el estado del Double Ratchet.
- **📡 Inspector de ruta en vivo** — Muestra en tiempo real si el tráfico es `P2P Directo`, `TURN Relay` o `Relay Efímero (E2EE)` junto con el RTT.

### Criptografía y Endurecimiento de Seguridad
- **🔒 Double Ratchet completo (Signal Protocol)** —
  - Derivación inicial de Root Key vía **HKDF-SHA256** combinando secreto ECDH + PSK de sala + separador de dominio (`PAWN-DR-INIT-v1`).
  - Todas las claves ECDH P-256 generadas con **`extractable: false`** en Web Crypto API.
  - **Commit atómico post-AES-GCM**: el estado del ratchet solo avanza si la verificación criptográfica del tag GCM tiene éxito (inmune a desincronización por paquetes corruptos o manipulados).
  - Soporte de mensajes fuera de orden mediante **`MKSKIPPED`** acotado (`MAX_SKIP = 1000`, desalojo FIFO con borrado a cero).
  - Cabecera canónica `{ dh, n, pn }` y versión de protocolo autenticadas como **AAD**; el texto, `id` y temporizador `eph` viajan dentro del texto cifrado.
- **🛡️ Handshake Commit-then-Reveal + SAS vinculado a DTLS** —
  - Intercambio `COMMIT -> KEY -> REVEAL` con comparación en tiempo constante (`timingSafeEqual`) para neutralizar ataques MITM por cumpleaños.
  - Guardas anti-replay: rechaza cualquier reinyección de `COMMIT`/`KEY`/`REVEAL` una vez establecida la sesión.
  - **SAS de 6 emojis** (diccionario de 64 emojis con etiquetas en español, ≥ 36 bits) + **fingerprint hexadecimal de 64 bits**, derivados sobre claves públicas de ambos pares, huellas DTLS SHA-256 del SDP, secreto ECDH y PSK.
- **🧹 Purga real de memoria y DOM** —
  - **Cero `innerHTML`** con datos de usuario o del peer (construcción segura con `createElement` + `textContent`).
  - Los mensajes efímeros sobrescriben su texto y **eliminan completamente su nodo del DOM** (`el.remove()`) al llegar a 0.
  - Puesta a cero (`zeroize` / `.fill(0)`) de buffers de claves (`RK`, `CKs`, `CKr`, claves saltadas, PSK) y limpieza automática al salir (`pagehide` / botón **Quemar sesión**).
  - **CSP estricta** (`script-src 'self'` en la PWA y hash `'sha256-...'` exacto del script incrustado en el build single-file), sin handlers inline y sin almacenamiento persistente (`localStorage`/`IndexedDB`/cookies).
  - Redacción automática de direcciones IPv4/IPv6 y credenciales TURN en el panel de diagnóstico (cero `console.log`).

---

## 🏗️ Arquitectura Modular

```text
pawn/
├── index.html                  # Shell HTML con CSP estricta y metadatos PWA
├── public/
│   ├── manifest.webmanifest    # Manifiesto PWA instalable
│   ├── sw.js                   # Service Worker offline-first (sin cachear #fragments ni WS)
│   └── icon.svg                # Icono vectorial escudo/peón
├── src/
│   ├── crypto/                 # Double Ratchet, Commit-then-Reveal, SAS, AEAD señalización, deflate acotado
│   ├── net/                    # ICE/TURN estricto, Nostr efímero, tokens offline, WebRTC Perfect Negotiation, PawnSession
│   ├── ui/                     # DOM seguro, QR/escáner de cámara, vistas responsivas (dark/light)
│   ├── styles/                 # Design tokens y layout mobile-first (100dvh + visualViewport)
│   └── main.js                 # Punto de entrada, higiene de URL #fragment y registro SW
├── tests/                      # Suite de tests unitarios con Vitest (crypto + net)
├── vite.config.js              # Build PWA estática -> dist/
├── vite.config.singlefile.js   # Build HTML único con hash CSP -> dist-single/pawn.html
└── p2p-chat.html               # Versión monolítica legacy (v0.4, reemplazada por la arquitectura modular v2)
```

> **Nota sobre `p2p-chat.html`:** El archivo monolítico original `p2p-chat.html` corresponde a la versión legacy v0.4 y ha sido sustituido por la arquitectura modular v2 (`src/` + builds `dist/` y `dist-single/pawn.html`). Para despliegues nuevos o auditoría usa siempre el build v2.

---

## 🛠️ Instalación, Desarrollo y Compilación

Requisitos: **Node.js 22+** y **npm**.

```bash
# 1. Instalar dependencias
npm install

# 2. Servidor de desarrollo local (Vite)
npm run dev

# 3. Ejecutar la suite completa de tests unitarios (Vitest)
npm test

# 4. Compilar la PWA estática (salida en dist/)
npm run build

# 5. Compilar el archivo HTML único autocontenido (salida en dist-single/pawn.html)
npm run build:singlefile
```

### Dos formatos de distribución
1. **PWA estática (`dist/`)**: Ideal para desplegar en GitHub Pages, Cloudflare Pages o cualquier hosting estático HTTPS. Incluye soporte offline vía `sw.js`, cámara para escanear QR, Web Share API y portapapeles completo en móviles.
2. **Archivo único autocontenido (`dist-single/pawn.html`)**: Todo el código JS/CSS empaquetado en un solo HTML con hash CSP `'sha256-...'` calculado automáticamente en compilación, apto para distribución offline y verificación externa mediante `sha256sum`.

---

## 📖 Manual de Uso

### 1. Requisitos y cómo abrir PAWN
- **Navegadores compatibles**: Chrome, Firefox, Edge y Safari modernos (escritorio, Android e iOS).
- **Acceso recomendado (PWA en HTTPS)**: abre la URL desplegada en tu móvil u ordenador. Puedes instalarla como app nativa desde el menú del navegador (*«Añadir a pantalla de inicio»* en iOS/Android o *«Instalar PAWN»* en escritorio).
- **Uso sin conexión (`pawn.html`)**: también puedes abrir `dist-single/pawn.html` directamente en el navegador. Ten en cuenta que abrir archivos vía `file://` restringe en algunos móviles el acceso a la cámara o al portapapeles; para móvil↔móvil o móvil↔PC se recomienda usar la versión HTTPS/PWA.

---

### 2. Conexión rápida en 1 clic («Conectar y Listo»)
Funciona indistintamente entre **ordenador↔ordenador**, **móvil↔móvil** y **móvil↔ordenador**:

1. **Crear sala (Anfitrión / Peer A)**:
   - Pulsa **Crear Sala Privada** en la pantalla inicial.
   - Se mostrará al instante un **código QR de alto contraste**, un **enlace de invitación** (`#r=...&k=...`) y una **referencia visual de sala** (`XXX-XXX`).
   - Comparte la invitación con tu contacto:
     - **En persona o móvil↔PC**: deja que la otra persona escanee el **código QR** en pantalla.
     - **A distancia**: pulsa **Compartir** (Web Share API en móvil) o **Copiar enlace** y envíalo por tu canal habitual.
   - > **Nota**: la referencia visual `XXX-XXX` sirve solo para identificar la sala visualmente; para conectarse es necesario el **enlace completo o el QR**, ya que contienen la clave secreta de 256 bits (`#k=...`).

2. **Unirse a la sala (Invitado / Peer B)**:
   - **Desde el enlace**: simplemente ábrelo en tu navegador. PAWN lee la clave del fragmento `#`, la elimina al instante de la barra de direcciones (`history.replaceState`) y se conecta automáticamente.
   - **Desde la pantalla principal**: pega el enlace de invitación en el campo *«Unirse a Sala»* y pulsa **Unirse**, o pulsa **Escanear QR** para apuntar con la cámara al QR del anfitrión.

3. **Progreso automático**:
   - El indicador de 4 etapas avanza solo: `Sala lista` → `Contacto unido` → `Conectando P2P` → `Cifrado`.
   - En ~1–2 segundos el chat queda operativo y **todas las conexiones con los relays de señalización se cierran automáticamente**.
   - Puedes pulsar **Cancelar / Volver** en cualquier momento antes de conectar.

---

### 3. Modo Offline / Manual (100% sin relays)
Ideal para redes locales, entornos aislados o cuando no quieres usar ningún relay público de señalización:

1. En la pantalla principal selecciona **Modo Offline / Manual (Sin relays)**.
2. **Paso 1 — Peer A (Oferta)**: pulsa **Generar Oferta**. Se crea un token compacto `PAWN1:...` junto con su código QR. Compártelo o muéstralo a Peer B.
3. **Paso 2 — Peer B (Respuesta)**: entra en la pestaña **Responder**, pulsa **Escanear QR** o **Pegar** el token de oferta de Peer A y genera la **Respuesta** (`PAWN1:...`).
4. **Paso 3 — Peer A (Completar)**: escanea o pega la respuesta de Peer B y pulsa **Conectar**. Si pegas por error tu propia oferta o un token incompleto, la app te avisará con un mensaje claro.

---

### 4. Verificación de Seguridad (Anti-MITM) e Inspector
Una vez dentro del chat:

1. Pulsa la **Píldora de Seguridad** (`🔒 Verificar`, en ámbar) en la barra superior.
2. Se abrirá el **Inspector de Sesión** (panel lateral desplegable en escritorio o hoja inferior en móvil) con:
   - **6 emojis SAS con sus etiquetas en español** (p. ej., `🦊 Zorro`, `⚓ Ancla`, …).
   - **Fingerprint hexadecimal de 64 bits**.
   - **Ruta de red en vivo**: indica si el tráfico es `P2P Directo`, `TURN Relay` o `Relay Efímero (E2EE)` junto con la latencia (`RTT`).
3. Compara en voz alta o por un segundo canal que los 6 emojis coinciden exactamente en ambos dispositivos y pulsa **Confirmar coincidencia**. La píldora pasará a **`🔒 Verificado`** (verde esmeralda).

---

### 5. Controles durante el Chat
| Control | Qué hace |
| :--- | :--- |
| **⏱ Efímero (`10s` / `30s` / `1m` / `5m` / `OFF`)** | Activa la autodestrucción de mensajes (por defecto `30s`). Cada burbuja muestra su cuenta atrás y, al llegar a `0`, sobrescribe el texto y **elimina el nodo del DOM**. |
| **Estado de entrega (`✓` / `✓✓`)** | `✓` indica mensaje cifrado y enviado; `✓✓` (verde) confirma acuse de recibo autenticado del otro extremo. |
| **Indicador de escritura** | Burbuja animada de 3 puntos mientras la otra persona escribe. |
| **Tema Oscuro / Claro** | Botón en la cabecera para alternar entre modo oscuro (por defecto) y modo claro sin guardar preferencias en disco. |
| **Reconexión inteligente** | Si cambias de Wi-Fi a 4G/5G o bloqueas el móvil, PAWN detecta la caída (heartbeat `PING`/`PONG`) y ejecuta un ICE restart (o reconexión WSS en modo Relay Efímero) **conservando las claves del Double Ratchet**. |
| **🔥 Quemar sesión** | Cierra inmediatamente WebRTC y la señalización, borra todos los mensajes de la pantalla, pone a cero las claves en RAM y vuelve a la pantalla inicial. También ocurre automáticamente al cerrar la pestaña (`pagehide`). |

---

### 6. Configuración de Red (VPN, 4G/5G, NAT Simétrico y TURN)
Con **Respaldo automático VPN / 4G / 5G** activado por defecto, PAWN **no requiere configurar ningún servidor TURN** para funcionar detrás de VPN (incluyendo **Firefox + VPN**) o datos móviles:

- **Respaldo automático VPN / 4G / 5G** *(activo por defecto)*: si P2P directo y TURN fallan en los primeros segundos, cambia automáticamente a **Relay Efímero (E2EE)** sobre `wss://` puerto `443`.
- **Usar Relay Efímero directo (modo VPN estricto)**: omite el intento P2P inicial y conecta al instante por `wss://` `443` con Double Ratchet (útil si siempre usas VPN restrictiva y no quieres esperar el timeout ICE).

Si prefieres usar tu **propio servidor TURN** (por ejemplo, `coturn`):
1. Pulsa **⚙ Red** en la barra superior antes de crear la sala.
2. Introduce la **URL TURN**: `turn:tu-servidor.com:3478` o `turns:tu-servidor.com:443`.
3. Elige el modo de autenticación en las pestañas:
   - **Usuario y contraseña**: credenciales estáticas (`lt-cred-mech`).
   - **Auth Secret (`coturn`)**: pega tu `static-auth-secret` (`use-auth-secret`). PAWN genera credenciales temporales HMAC-SHA1 (1 h) en tu dispositivo y **nunca comparte el secreto con el invitado**.
   - Ambos campos incluyen botón de **mostrar/ocultar contraseña**.
4. Pulsa **Probar servidor TURN** para verificar conectividad y credenciales en vivo (latencia y protocolo o error exacto `401` / timeout).
5. Opciones adicionales:
   - **Compartir TURN cifrado con el contacto**: envía las credenciales (temporales si usas `Auth Secret`) dentro del sobre cifrado de señalización para que el invitado móvil no tenga que configurar nada.
   - **Forzar TURN Relay (ocultar IP al par)**: obliga a usar TURN, omite STUN y **desactiva el respaldo automático**. Exige un TURN válido.
6. *(Opcional)* También puedes personalizar la lista de **relays Nostr** desde este mismo panel y consultar el registro de eventos (con IPs y credenciales redactadas) en **Diagnóstico**.

---

### 7. Solución de problemas frecuentes
- **Firefox + VPN o 4G/5G**: el respaldo automático cambia a **Relay Efímero (E2EE)** sin configurar nada. Si tarda en intentar P2P primero, activa **Usar Relay Efímero directo (modo VPN estricto)** en **⚙ Red**.
- **Error `401 Unauthorized` al probar tu servidor `coturn`**: el servidor es alcanzable pero las credenciales o el modo de autenticación no coinciden en `/etc/turnserver.conf`. Comprueba en tu VPS con:
  `sudo grep -E '^(lt-cred-mech|use-auth-secret|static-auth-secret|user=|realm=)' /etc/turnserver.conf`
- **No se ven los últimos cambios en GitHub Pages**: recarga con **`Ctrl+F5`** (o cierra y reabre la pestaña) para actualizar el Service Worker (`pawn-shell-v2`).
- **No se abre la cámara al pulsar «Escanear QR»**: asegúrate de estar en `https://` (o `localhost`) y haber concedido permiso de cámara al navegador; siempre puedes usar el botón **Pegar** como alternativa.
- **Error al activar «Forzar TURN Relay»**: es intencional por seguridad — introduce primero una URL TURN válida antes de marcar *Forzar TURN Relay*.
- **El enlace muestra solo `#r=...&k=...` al abrir `pawn.html` local**: al ejecutarse desde `file://` no existe dominio web; el invitado puede abrir su propio `pawn.html` y pegar ese fragmento `#r=...&k=...` directamente en *Unirse a Sala*.

---

## 🔐 Capas de Seguridad

```text
Mensaje + metadatos { text, id, eph }
    ↓
Capa 1: Double Ratchet (ECDH P-256 no extraíble + HKDF-SHA256 + AES-256-GCM con AAD)
    ↓
Capa 2: DTLS 1.3 (en P2P / TURN)  ó  Sobre PSK AES-256-GCM + AAD (en Relay Efímero E2EE)
    ↓
Transporte: P2P Directo (UDP) → TURN Relay (UDP/TCP/TLS 443) → Relay Efímero (WSS 443)
```

- **Sin cuentas, sin backend propio, sin base de datos y sin telemetría.**
- Todas las claves viven únicamente en RAM y se borran a cero al quemar la sesión o cerrar la pestaña.

---

## 📜 Licencia

Este proyecto está bajo la licencia **GNU General Public License v3.0 (GPLv3)**. Consulta el archivo [LICENSE](LICENSE) para más detalles.

```text
[ PAWN ] - Peer-to-Peer Encrypted Zero-Server Chat
Copyright (C) 2026 David Osuna Calle (dodecaneser)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.
```

/**
 * QR Code generation (via `qrcode`) and live camera QR scanning
 * (native `BarcodeDetector` with `jsqr` canvas fallback).
 */

import QRCode from 'qrcode';
import jsQR from 'jsqr';

/**
 * Render a high-contrast QR code onto a <canvas> element.
 * Always uses pure black modules on pure white quiet-zone for maximum scannability
 * in both Dark and Light themes.
 *
 * @param {HTMLCanvasElement} canvas
 * @param {string} text
 * @param {{ size?: number, margin?: number, errorCorrectionLevel?: 'L'|'M'|'Q'|'H' }} [opts]
 * @returns {Promise<boolean>}
 */
export async function renderQrToCanvas(canvas, text, opts = {}) {
  const size = opts.size || 240;
  const margin = opts.margin ?? 2;
  const ecl = opts.errorCorrectionLevel || (text.length > 500 ? 'L' : 'M');

  try {
    await QRCode.toCanvas(canvas, text, {
      width: size,
      margin,
      errorCorrectionLevel: ecl,
      color: {
        dark: '#0B0F14',
        light: '#FFFFFF',
      },
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Start a live camera QR scanner on a <video> element.
 * Uses native `BarcodeDetector` when supported, falling back to `jsqr` on an offscreen canvas.
 *
 * @param {HTMLVideoElement} videoEl
 * @param {(decodedText: string) => void} onDetect
 * @param {(errMsg: string) => void} [onError]
 * @returns {Promise<{ stop: () => void }>}
 */
export async function startQrScanner(videoEl, onDetect, onError) {
  let stopped = false;
  let rafId = 0;
  let stream = null;

  const stop = () => {
    if (stopped) return;
    stopped = true;
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    if (stream) {
      for (const track of stream.getTracks()) {
        try {
          track.stop();
        } catch {
          // ignore
        }
      }
      stream = null;
    }
    if (videoEl) {
      try {
        videoEl.pause();
        videoEl.srcObject = null;
      } catch {
        // ignore
      }
    }
  };

  if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
    if (onError) {
      onError('La cámara no está disponible en este navegador o contexto (requiere HTTPS).');
    }
    return { stop };
  }

  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: {
        facingMode: { ideal: 'environment' },
        width: { ideal: 1280 },
        height: { ideal: 720 },
      },
      audio: false,
    });
  } catch (err) {
    const name = err && err.name ? err.name : '';
    let msg = 'No se pudo acceder a la cámara.';
    if (name === 'NotAllowedError' || name === 'PermissionDeniedError') {
      msg = 'Permiso de cámara denegado. Permite el acceso o pega el enlace/código manualmente.';
    } else if (name === 'NotFoundError' || name === 'DevicesNotFoundError') {
      msg = 'No se encontró ninguna cámara en este dispositivo.';
    }
    if (onError) onError(msg);
    return { stop };
  }

  if (stopped) {
    stop();
    return { stop };
  }

  videoEl.srcObject = stream;
  videoEl.setAttribute('playsinline', '');
  videoEl.muted = true;
  try {
    await videoEl.play();
  } catch {
    // Some browsers require autoplay muted; already muted
  }

  // Prefer native BarcodeDetector when available for QR codes
  let detector = null;
  if (typeof globalThis.BarcodeDetector === 'function') {
    try {
      const formats = typeof globalThis.BarcodeDetector.getSupportedFormats === 'function'
        ? await globalThis.BarcodeDetector.getSupportedFormats()
        : ['qr_code'];
      if (formats.includes('qr_code')) {
        detector = new globalThis.BarcodeDetector({ formats: ['qr_code'] });
      }
    } catch {
      detector = null;
    }
  }

  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  let lastScanAt = 0;

  const tick = async (now) => {
    if (stopped) return;

    // Throttle to ~8 scans/sec to save battery on mobile
    if (now - lastScanAt >= 120 && videoEl.readyState >= 2 && videoEl.videoWidth > 0) {
      lastScanAt = now;
      try {
        if (detector) {
          const codes = await detector.detect(videoEl);
          if (!stopped && codes && codes.length > 0 && codes[0].rawValue) {
            const val = codes[0].rawValue;
            stop();
            onDetect(val);
            return;
          }
        } else if (ctx) {
          const w = Math.min(videoEl.videoWidth, 640);
          const scale = w / videoEl.videoWidth;
          const h = Math.round(videoEl.videoHeight * scale);
          if (canvas.width !== w || canvas.height !== h) {
            canvas.width = w;
            canvas.height = h;
          }
          ctx.drawImage(videoEl, 0, 0, w, h);
          const imgData = ctx.getImageData(0, 0, w, h);
          const result = jsQR(imgData.data, w, h, { inversionAttempts: 'dontInvert' });
          if (!stopped && result && result.data) {
            const val = result.data;
            stop();
            onDetect(val);
            return;
          }
        }
      } catch {
        // Ignore single-frame decode errors and continue scanning
      }
    }

    if (!stopped) {
      rafId = requestAnimationFrame(tick);
    }
  };

  rafId = requestAnimationFrame(tick);
  return { stop };
}

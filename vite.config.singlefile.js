import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { defineConfig } from 'vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

function singlefileCspAndCopy() {
  return {
    name: 'pawn-singlefile-csp-and-copy',
    closeBundle() {
      const outDir = resolve(process.cwd(), 'dist-single');
      const indexPath = resolve(outDir, 'index.html');
      const pawnPath = resolve(outDir, 'pawn.html');

      let html = readFileSync(indexPath, 'utf8');

      // Remove external PWA manifest link (single-file pawn.html has no sibling files)
      html = html.replace(/\s*<link\s+rel="manifest"[^>]*>\s*/gi, '\n');

      // Inline public/icon.svg as a base64 data URI favicon
      const iconPath = resolve(process.cwd(), 'public', 'icon.svg');
      const iconB64 = readFileSync(iconPath).toString('base64');
      html = html.replace(
        /<link\s+rel="icon"\s+type="image\/svg\+xml"\s+href="\.\/icon\.svg"\s*\/?>/i,
        `<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,${iconB64}">`,
      );

      // Strip redundant crossorigin attribute from inlined module script tags
      html = html.replace(/<script\b([^>]*?)\s+crossorigin(?:="[^"]*")?([^>]*)>/gi, '<script$1$2>');

      // Remove manifest-src 'self'; from single-file CSP (manifest link removed above)
      html = html.replace(/\s*manifest-src\s+'self';/gi, '');

      // Compute exact SHA-256 CSP hashes for all inlined <script> blocks
      const scriptHashes = [];
      const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
      let match;
      while ((match = scriptRegex.exec(html)) !== null) {
        const attrs = match[1] || '';
        const body = match[2] || '';
        if (/\bsrc\s*=/i.test(attrs) || body.length === 0) continue;
        const hash = createHash('sha256').update(body, 'utf8').digest('base64');
        scriptHashes.push(`'sha256-${hash}'`);
      }

      if (scriptHashes.length > 0) {
        const hashesStr = scriptHashes.join(' ');
        html = html.replace(
          /(<meta\s+http-equiv="Content-Security-Policy"\s+content="[^"]*?\bscript-src\s+)([^;"]*)(;[^"]*")/i,
          (_, prefix, currentSrc, suffix) => {
            const cleanSrc = currentSrc.trim();
            return `${prefix}${cleanSrc} ${hashesStr}${suffix}`;
          }
        );
      }

      writeFileSync(indexPath, html, 'utf8');
      writeFileSync(pawnPath, html, 'utf8');
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [viteSingleFile(), singlefileCspAndCopy()],
  build: {
    outDir: 'dist-single',
    emptyOutDir: true,
    target: 'es2022',
    assetsInlineLimit: 100000000,
    cssCodeSplit: false,
  },
});

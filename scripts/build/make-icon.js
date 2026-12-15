// Renders the app icon (1024x1024 PNG) from the Aegis mark, the same shield the
// UI draws. Run with Electron: npx electron scripts/build/make-icon.js
// Output: desktop/build/icon.png (macOS packaging needs 512 or larger).
const fs = require('node:fs');
const path = require('node:path');
const { app, BrowserWindow } = require('electron');

const OUT = path.join(__dirname, '..', '..', 'desktop', 'build', 'icon.png');
const SIZE = 1024;

const html = `<!doctype html>
<html><head><meta charset="utf-8"></head>
<body style="margin:0;background:transparent">
<canvas id="icon" width="${SIZE}" height="${SIZE}"></canvas>
<script>
const S = ${SIZE};
const c = document.getElementById('icon');
const ctx = c.getContext('2d');

// Tile: rounded square with the app's dark teal ground and two soft lights.
ctx.beginPath();
ctx.roundRect(0, 0, S, S, 228);
ctx.clip();
const base = ctx.createLinearGradient(0, 0, S, S);
base.addColorStop(0, '#0e2329');
base.addColorStop(0.52, '#0a171c');
base.addColorStop(1, '#071013');
ctx.fillStyle = base;
ctx.fillRect(0, 0, S, S);
for (const [cx, cy, r, color] of [
  [0.26 * S, 0.18 * S, 720, 'rgba(94, 242, 192, 0.26)'],
  [0.82 * S, 0.88 * S, 560, 'rgba(56, 148, 255, 0.22)'],
]) {
  const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, r);
  g.addColorStop(0, color);
  g.addColorStop(1, 'rgba(0, 0, 0, 0)');
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, S, S);
}

// Mark: shield, tunnel ring, signal dot (32-unit viewBox scaled to 640 px).
const scale = 640 / 32;
ctx.translate((S - 640) / 2, (S - 640) / 2);
ctx.scale(scale, scale);
const ink = ctx.createLinearGradient(4, 2, 28, 30);
ink.addColorStop(0, '#a8ffe0');
ink.addColorStop(0.55, '#3ee6b0');
ink.addColorStop(1, '#12a67c');
ctx.shadowColor = 'rgba(46, 230, 168, 0.45)';
ctx.shadowBlur = 3.2 * scale * 0.5;
ctx.lineJoin = 'round';
ctx.lineCap = 'round';

const shield = new Path2D('M16 2.5 27.5 6.6v9.2c0 7-4.8 11.4-11.5 13.7C9.3 27.2 4.5 22.8 4.5 15.8V6.6L16 2.5Z');
ctx.fillStyle = 'rgba(62, 230, 176, 0.12)';
ctx.fill(shield);
ctx.strokeStyle = ink;
ctx.lineWidth = 1.5;
ctx.stroke(shield);

ctx.globalAlpha = 0.5;
ctx.beginPath();
ctx.arc(16, 15, 5.2, 0, Math.PI * 2);
ctx.lineWidth = 1.5;
ctx.stroke();
ctx.globalAlpha = 1;

ctx.shadowBlur = 0;
ctx.fillStyle = '#a8ffe0';
ctx.beginPath();
ctx.arc(16, 15, 1.9, 0, Math.PI * 2);
ctx.fill();
</script>
</body></html>`;

app.disableHardwareAcceleration();

app.whenReady().then(async () => {
  const win = new BrowserWindow({
    width: 400,
    height: 400,
    show: false,
    webPreferences: { offscreen: true },
  });
  await win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html));
  const dataUrl = await win.webContents.executeJavaScript(
    "document.getElementById('icon').toDataURL('image/png')",
  );
  const png = Buffer.from(String(dataUrl).split(',')[1], 'base64');
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, png);
  console.log('wrote', OUT, png.readUInt32BE(16) + 'x' + png.readUInt32BE(20));
  app.quit();
});

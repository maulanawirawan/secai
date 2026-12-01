// PROBE — secai's mascot, drawn entirely in code. A squishy violet block cursor (the CLI's own
// blinking ▌) with a magnifier on its antenna: it inspects, it does not shout. Pure function of S.
//
// drawProbe(ctx, S) paints in MODEL units: body centre x = 0, feet on y = 0, body ~ 220 wide,
// ~ 260 tall (y -260..0), +y down. The caller translates/scales first.
// S (all optional):
//   squash      -1 (tall) .. 1 (flat)      squash & stretch, volume preserved
//   lean        radians                     whole-body tilt about the feet
//   lookX/lookY -1..1                       pupil direction
//   blink       0 open .. 1 shut
//   eyes        'open' | 'happy' | 'squint' | 'wide' | 'x'
//   mouth       'smile' | 'flat' | 'o' | 'grin' | 'wobble'
//   blush       0..1
//   antenna     radians                     sway of the antenna (secondary motion)
//   armL, armR  radians                     0 = hanging, +PI/2 = straight out, PI = up
//   prop        null | 'lens' | 'stamp' | 'question' | 'shield'
//   propT       0..1                        prop animation (stamp press, ? pop)
//   earsCovered 0..1                        hands over the sides of the head ("too loud")
//   cursorOn    0..1                        the screen-glyph on its belly (a ▌ that blinks)
//   t           seconds (idle breathing)

export const PROBE = {
  body: '#9D5CFF', bodyShade: '#7A3EE0', bodyHi: '#C7A3FF', line: '#1B1030',
  eye: '#FFFFFF', pupil: '#0B0D10', cheek: '#FF8FB8', screen: '#0B0D10', cursor: '#C6FF4D',
  lens: '#BFE9FF', metal: '#E8E2F5', stamp: '#FF5D73', paper: '#ECEFF3',
};

const TAU = Math.PI * 2;
const lerp = (a, b, t) => a + (b - a) * t;

function rr(ctx, x, y, w, h, r) { ctx.beginPath(); ctx.roundRect(x, y, w, h, Math.max(0, Math.min(r, w / 2, h / 2))); }

function limb(ctx, x0, y0, ang, len, w, color, line) {
  const x1 = x0 + Math.sin(ang) * len, y1 = y0 + Math.cos(ang) * len;
  ctx.lineCap = 'round';
  ctx.strokeStyle = line; ctx.lineWidth = w + 10; ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.stroke();
  ctx.strokeStyle = color; ctx.lineWidth = w; ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.stroke();
  return [x1, y1];
}

function eye(ctx, x, y, S, side) {
  const P = PROBE;
  const mode = S.eyes || 'open';
  const lx = (S.lookX || 0) * 9, ly = (S.lookY || 0) * 8;
  ctx.lineWidth = 7; ctx.strokeStyle = P.line; ctx.lineCap = 'round';
  if (mode === 'happy') {
    ctx.beginPath(); ctx.arc(x, y + 10, 20, Math.PI * 1.15, Math.PI * 1.85); ctx.stroke(); return;
  }
  if (mode === 'x') {
    ctx.beginPath(); ctx.moveTo(x - 14, y - 14); ctx.lineTo(x + 14, y + 14); ctx.moveTo(x + 14, y - 14); ctx.lineTo(x - 14, y + 14); ctx.stroke(); return;
  }
  const rx = mode === 'wide' ? 27 : 23, ryFull = mode === 'wide' ? 33 : 28;
  const squint = mode === 'squint' ? 0.45 : 0;
  const shut = Math.max(S.blink || 0, squint);
  const ry = Math.max(2.5, ryFull * (1 - shut));
  if (ry <= 3) { ctx.beginPath(); ctx.moveTo(x - rx, y); ctx.lineTo(x + rx, y); ctx.stroke(); return; }
  ctx.fillStyle = P.eye; ctx.beginPath(); ctx.ellipse(x, y, rx, ry, 0, 0, TAU); ctx.fill(); ctx.stroke();
  ctx.save(); ctx.beginPath(); ctx.ellipse(x, y, rx - 2, ry - 2, 0, 0, TAU); ctx.clip();
  const pr = mode === 'wide' ? 10 : 13;
  ctx.fillStyle = P.pupil; ctx.beginPath(); ctx.ellipse(x + lx, y + ly + 3, pr, pr * 1.1, 0, 0, TAU); ctx.fill();
  ctx.fillStyle = '#fff'; ctx.beginPath(); ctx.arc(x + lx - 4, y + ly - 3, 4.2, 0, TAU); ctx.fill();
  ctx.restore();
  if (mode === 'squint') {        // skeptical brow: flat lid line on top
    ctx.beginPath(); ctx.moveTo(x - rx - 3, y - ry + 1 + (side < 0 ? 3 : -3)); ctx.lineTo(x + rx + 3, y - ry + 1 + (side < 0 ? -3 : 3)); ctx.stroke();
  }
}

function mouth(ctx, y, S) {
  const P = PROBE, m = S.mouth || 'smile';
  ctx.lineWidth = 7; ctx.strokeStyle = P.line; ctx.lineCap = 'round'; ctx.lineJoin = 'round';
  if (m === 'flat') { ctx.beginPath(); ctx.moveTo(-14, y); ctx.lineTo(14, y); ctx.stroke(); return; }
  if (m === 'o') { ctx.fillStyle = P.line; ctx.beginPath(); ctx.ellipse(0, y + 2, 9, 11, 0, 0, TAU); ctx.fill(); return; }
  if (m === 'grin') {
    ctx.fillStyle = P.line; ctx.beginPath(); ctx.moveTo(-22, y - 4); ctx.quadraticCurveTo(0, y + 26, 22, y - 4); ctx.closePath(); ctx.fill();
    ctx.fillStyle = P.cheek; ctx.beginPath(); ctx.ellipse(0, y + 10, 8, 4, 0, 0, TAU); ctx.fill(); return;
  }
  if (m === 'wobble') {
    ctx.beginPath(); ctx.moveTo(-18, y);
    for (let i = 1; i <= 6; i++) ctx.lineTo(-18 + i * 6, y + (i % 2 ? -4 : 4));
    ctx.stroke(); return;
  }
  ctx.beginPath(); ctx.moveTo(-15, y - 2); ctx.quadraticCurveTo(0, y + 12, 15, y - 2); ctx.stroke();
}

function prop(ctx, S, hx, hy) {
  const P = PROBE, p = S.prop, k = S.propT ?? 1;
  if (!p) return;
  ctx.save(); ctx.translate(hx, hy);
  if (p === 'lens') {
    ctx.rotate(-0.5);
    ctx.lineCap = 'round'; ctx.strokeStyle = P.line; ctx.lineWidth = 20; ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(0, -46); ctx.stroke();
    ctx.strokeStyle = P.metal; ctx.lineWidth = 11; ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(0, -46); ctx.stroke();
    ctx.fillStyle = P.lens; ctx.globalAlpha = 0.85; ctx.beginPath(); ctx.arc(0, -86, 38, 0, TAU); ctx.fill(); ctx.globalAlpha = 1;
    ctx.lineWidth = 8; ctx.strokeStyle = P.line; ctx.stroke();
    ctx.strokeStyle = '#fff'; ctx.lineWidth = 6; ctx.beginPath(); ctx.arc(0, -86, 24, Math.PI * 1.1, Math.PI * 1.45); ctx.stroke();
  } else if (p === 'stamp') {
    const press = Math.sin(Math.min(1, k) * Math.PI);           // down and back up
    ctx.translate(0, press * 26);
    ctx.fillStyle = P.line; rr(ctx, -12, -70, 24, 50, 10); ctx.fill();
    ctx.fillStyle = P.stamp; rr(ctx, -9, -67, 18, 44, 8); ctx.fill();
    ctx.fillStyle = P.line; rr(ctx, -40, -24, 80, 30, 6); ctx.fill();
    ctx.fillStyle = P.metal; rr(ctx, -36, -21, 72, 24, 5); ctx.fill();
  } else if (p === 'question') {
    const s = Math.min(1, k * 1.4), bob = Math.sin(k * TAU) * 4;
    ctx.translate(40, -150 + bob); ctx.scale(s, s);
    ctx.fillStyle = P.paper; ctx.strokeStyle = P.line; ctx.lineWidth = 7;
    ctx.beginPath(); ctx.ellipse(0, 0, 52, 46, 0, 0, TAU); ctx.fill(); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(-18, 38); ctx.lineTo(-34, 62); ctx.lineTo(-2, 44); ctx.closePath(); ctx.fillStyle = P.paper; ctx.fill(); ctx.stroke();
    ctx.fillStyle = P.line; ctx.font = '800 64px Display, sans-serif'; ctx.textAlign = 'center'; ctx.fillText('?', 0, 22);
  } else if (p === 'shield') {
    ctx.translate(0, -30);
    ctx.fillStyle = P.line;
    ctx.beginPath(); ctx.moveTo(0, -62); ctx.quadraticCurveTo(46, -54, 52, -44); ctx.quadraticCurveTo(50, 22, 0, 54); ctx.quadraticCurveTo(-50, 22, -52, -44); ctx.quadraticCurveTo(-46, -54, 0, -62); ctx.fill();
    ctx.fillStyle = P.cursor; ctx.scale(0.82, 0.82);
    ctx.beginPath(); ctx.moveTo(0, -62); ctx.quadraticCurveTo(46, -54, 52, -44); ctx.quadraticCurveTo(50, 22, 0, 54); ctx.quadraticCurveTo(-50, 22, -52, -44); ctx.quadraticCurveTo(-46, -54, 0, -62); ctx.fill();
    ctx.strokeStyle = P.line; ctx.lineWidth = 10; ctx.lineCap = 'round'; ctx.lineJoin = 'round';
    ctx.beginPath(); ctx.moveTo(-20, -4); ctx.lineTo(-4, 14); ctx.lineTo(24, -20); ctx.stroke();
  }
  ctx.restore();
}

export function drawProbe(ctx, S = {}) {
  const P = PROBE;
  const t = S.t || 0;
  const breathe = Math.sin(t * TAU * 0.5) * 0.02;
  const q = (S.squash || 0) + breathe;               // volume-preserving squash
  const sx = 1 + q * 0.35, sy = 1 / sx;
  const BW = 220, BH = 250;
  ctx.save();
  ctx.rotate(S.lean || 0);
  // shadow
  ctx.fillStyle = 'rgba(0,0,0,0.28)'; ctx.beginPath(); ctx.ellipse(0, 6, 120 * sx, 16, 0, 0, TAU); ctx.fill();
  // feet
  ctx.fillStyle = P.line;
  for (const fx of [-52, 52]) { rr(ctx, fx - 34, -18, 68, 26, 13); ctx.fill(); }
  ctx.fillStyle = P.bodyShade;
  for (const fx of [-52, 52]) { rr(ctx, fx - 29, -15, 58, 19, 10); ctx.fill(); }

  ctx.save();
  ctx.scale(sx, sy);
  const top = -BH - 8;
  // antenna (behind body) + magnifier tip
  const aAng = S.antenna || 0;
  const ax0 = 30, ay0 = top + 6, alen = 74;
  const ax1 = ax0 + Math.sin(aAng) * alen, ay1 = ay0 - Math.cos(aAng) * alen;
  ctx.lineCap = 'round'; ctx.strokeStyle = P.line; ctx.lineWidth = 16; ctx.beginPath(); ctx.moveTo(ax0, ay0); ctx.quadraticCurveTo(ax0, ay0 - alen * 0.5, ax1, ay1); ctx.stroke();
  ctx.strokeStyle = P.metal; ctx.lineWidth = 7; ctx.beginPath(); ctx.moveTo(ax0, ay0); ctx.quadraticCurveTo(ax0, ay0 - alen * 0.5, ax1, ay1); ctx.stroke();
  ctx.fillStyle = P.lens; ctx.beginPath(); ctx.arc(ax1, ay1 - 18, 24, 0, TAU); ctx.fill();
  ctx.lineWidth = 7; ctx.strokeStyle = P.line; ctx.stroke();
  ctx.strokeStyle = '#fff'; ctx.lineWidth = 4; ctx.beginPath(); ctx.arc(ax1, ay1 - 18, 14, Math.PI * 1.1, Math.PI * 1.5); ctx.stroke();

  // body: outline, fill, shade, highlight
  ctx.fillStyle = P.line; rr(ctx, -BW / 2 - 7, top - 7, BW + 14, BH + 14, 64); ctx.fill();
  ctx.fillStyle = P.body; rr(ctx, -BW / 2, top, BW, BH, 58); ctx.fill();
  ctx.save(); rr(ctx, -BW / 2, top, BW, BH, 58); ctx.clip();
  ctx.fillStyle = P.bodyShade; ctx.beginPath(); ctx.ellipse(BW * 0.18, top + BH * 1.02, BW * 0.75, BH * 0.32, 0, 0, TAU); ctx.fill();
  ctx.fillStyle = P.bodyHi; ctx.globalAlpha = 0.75; rr(ctx, -BW / 2 + 22, top + 18, 54, 20, 10); ctx.fill(); ctx.globalAlpha = 1;
  ctx.restore();

  // belly screen with the cursor glyph
  const scW = 96, scH = 58, scY = top + BH - 92;
  ctx.fillStyle = P.line; rr(ctx, -scW / 2 - 5, scY - 5, scW + 10, scH + 10, 16); ctx.fill();
  ctx.fillStyle = P.screen; rr(ctx, -scW / 2, scY, scW, scH, 12); ctx.fill();
  ctx.fillStyle = P.cursor; ctx.font = '700 30px UI, monospace'; ctx.textAlign = 'left';
  ctx.fillText('$', -scW / 2 + 14, scY + 39);
  if ((S.cursorOn ?? 1) > 0.5) { ctx.fillRect(-scW / 2 + 40, scY + 14, 16, 30); }

  // face
  const ey = top + 82;
  eye(ctx, -44, ey, S, -1);
  eye(ctx, 44, ey, S, 1);
  if (S.blush) {
    ctx.fillStyle = P.cheek; ctx.globalAlpha = 0.55 * S.blush;
    ctx.beginPath(); ctx.ellipse(-76, ey + 34, 18, 9, 0, 0, TAU); ctx.ellipse(76, ey + 34, 18, 9, 0, 0, TAU); ctx.fill();
    ctx.globalAlpha = 1;
  }
  mouth(ctx, ey + 44, S);
  ctx.restore();

  // arms (unscaled so they keep their thickness), shoulders follow the squash
  const shY = (top + 150) * sy, shX = (BW / 2 - 6) * sx;
  const cover = S.earsCovered || 0;
  const aL = lerp(S.armL ?? 0.25, Math.PI * 0.92, cover);
  const aR = lerp(S.armR ?? 0.25, Math.PI * 0.92, cover);
  limb(ctx, -shX, shY, -aL, lerp(58, 92, cover), 24, P.body, P.line);
  const handR = limb(ctx, shX, shY, aR, lerp(58, 92, cover), 24, P.body, P.line);
  prop(ctx, S, handR[0], handR[1]);
  ctx.restore();
}

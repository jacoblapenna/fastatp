// "What is FastATP?", the film the landing page opens on.
//
// One frame is a pure function of the time: draw(context, second). To change the
// film, change this file, then run `python website/video/what_is_fastatp.py`,
// which hands it BRAND (the goose and the name, from brand/) and renders it.
const LENGTH = 87, SIZE = 1080;
const C = {bg:'#0a0c0e',surface:'#171a1d',raised:'#262c33',border:'#4a535d',text:'#eceef0',soft:'#c9ced4',
  muted:'#939ba5',orange:'#ff9a3d',green:'#8fd16a',teal:'#5fd4c4',red:'#ff7a85',ink:'#15181b',water:'#4a9fd8'};
const SHOTS = [
  [0, 'FastATP turns anything\ninto an atproto peer.'],
  [8, 'It signs everything\nit writes.'],
  [17, 'Private, when both\nsides say yes.'],
  [30, 'One repo per audience.'],
  [35.2, 'Delete the yes\nto close it.'],
  [40, 'Every hop adds\nits signature.'],
  [49, 'People who\ntalk directly.'],
  [57, 'Machines that\nrun themselves.'],
  [69, 'Agents that take\nsealed bids.'],
  [77, 'Same pieces.\nYour shape.'],
  [84, ''],
];
const GOOSE = new Path2D(BRAND.goose);
const SKEIN = BRAND.skein;
const FAST = new Path2D(BRAND.fast), ATP = new Path2D(BRAND.atp);

let g; // the 2d context
const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
const lerp = (a, b, k) => a + (b - a) * k;
const p = (t, a, b) => clamp((t - a) / (b - a));
const ease = k => k < .5 ? 4 * k ** 3 : 1 - (2 - 2 * k) ** 3 / 2;
const out = k => 1 - (1 - k) ** 3;
const back = k => k <= 0 ? 0 : k >= 1 ? 1 : 1 + 2.2 * (k - 1) ** 3 + 1.2 * (k - 1) ** 2;
const pop = (t, a) => back(p(t, a, a + .5));
const between = (t, a, b, f = .4) => Math.min(p(t, a, a + f), 1 - p(t, b - f, b));
// Values eased between keys: [second, value, value...], held on either side.
function keys(t, ks) {
  if (t <= ks[0][0]) return ks[0].slice(1);
  for (let i = 1; i < ks.length; i++) if (t < ks[i][0]) {
    const a = ks[i - 1], b = ks[i], k = ease(p(t, a[0], b[0]));
    return a.slice(1).map((v, j) => lerp(v, b[j + 1], k));
  }
  return ks.at(-1).slice(1);
}
function group(x, y, s, a, fn, r = 0) {
  if (a <= 0 || s <= 0) return;
  g.save(); g.translate(x, y); g.rotate(r); g.scale(s, s); g.globalAlpha *= clamp(a); fn(); g.restore();
}
function box(x, y, w, h, r, fill, stroke, lw = 4) {
  g.beginPath(); g.roundRect(x, y, w, h, r);
  if (fill) { g.fillStyle = fill; g.fill(); }
  if (stroke) { g.strokeStyle = stroke; g.lineWidth = lw; g.stroke(); }
}
function dot(x, y, r, fill, stroke, lw = 4) {
  g.beginPath(); g.arc(x, y, r, 0, 7);
  if (fill) { g.fillStyle = fill; g.fill(); }
  if (stroke) { g.strokeStyle = stroke; g.lineWidth = lw; g.stroke(); }
}
function line(pts, color, w, dash = []) {
  g.beginPath(); pts.forEach(([x, y], i) => i ? g.lineTo(x, y) : g.moveTo(x, y));
  g.strokeStyle = color; g.lineWidth = w; g.lineCap = 'round'; g.lineJoin = 'round';
  g.setLineDash(dash); g.stroke(); g.setLineDash([]);
}
function words(s, x, y, size, color = C.soft, weight = 500, align = 'center') {
  g.font = `${weight} ${size}px "Space Grotesk", sans-serif`; g.fillStyle = color; g.textAlign = align;
  g.textBaseline = 'alphabetic'; g.fillText(s, x, y);
}
function goose(x, y, size, color) { group(x, y, size / 100, 1, () => { g.translate(-50, -50); g.fillStyle = color; g.fill(GOOSE); }); }
function key(x, y, s, color = C.orange) {
  group(x, y, s, 1, () => {
    dot(-16, 0, 11, null, color, 8); line([[-4, 0], [28, 0]], color, 8); line([[25, 0], [25, 12]], color, 8); line([[13, 0], [13, 10]], color, 8);
  });
}
function tick(x, y, r, k) {
  group(x, y, k * r / 26, 1, () => { dot(0, 0, 26, C.green, C.bg, 5); line([[-11, 1], [-3, 10], [12, -9]], C.ink, 7); });
}
function stamp(x, y, r, k = 1) {
  group(x, y, lerp(2.2, 1, out(k)), p(k, 0, .35), () => { dot(0, 0, r, C.orange); goose(0, 0, r * 1.65, C.ink); });
}
// A signed record, seen as a sheet of paper around its middle.
function note(x, y, w, o = {}) {
  const {h = w * .62, text = '', typed = 1, s = 1, a = 1, st = 1, ok = 0, rot = 0, size = w * .125, by} = o;
  group(x, y, s, a, () => {
    const f = w * .13;
    g.beginPath(); g.moveTo(-w / 2, -h / 2); g.lineTo(w / 2 - f, -h / 2); g.lineTo(w / 2, -h / 2 + f); g.lineTo(w / 2, h / 2); g.lineTo(-w / 2, h / 2); g.closePath();
    g.fillStyle = '#f7f5f0'; g.fill();
    g.beginPath(); g.moveTo(w / 2 - f, -h / 2); g.lineTo(w / 2 - f, -h / 2 + f); g.lineTo(w / 2, -h / 2 + f); g.closePath(); g.fillStyle = '#c9c5bb'; g.fill();
    if (text) words(text.slice(0, Math.round(text.length * typed)), -w / 2 + w * .08, -h / 2 + size * 1.75, size, C.ink, 700, 'left');
    else for (const [i, l] of [.52, .34].entries()) line([[-w * .36, -h * .2 + i * h * .24], [-w * .36 + w * l, -h * .2 + i * h * .24]], '#8d949c', w * .06);
    if (st > 0) stamp(w / 2 - w * .16, h / 2 - w * .16, w * (text ? .105 : .17), st);
    if (ok > 0) tick(w / 2 - 4, -h / 2 + 2, Math.max(16, w * .1), ok);
    if (by) words(by, 0, h / 2 + 42, 28, C.soft);
  }, rot);
}
// The record that lets someone read: a short card, stamped like any record.
function yes(x, y, label, k, o = {}) {
  const {a = 1, rot = 0, s = 1, st = 1} = o; g.font = '700 32px "Space Grotesk"';
  const w = g.measureText(label).width + 92;
  group(x, y, k * s, a, () => { box(-w / 2, -34, w, 68, 12, '#f7f5f0'); words(label, -w / 2 + 20, 11, 32, C.ink, 700, 'left'); if (st > 0) stamp(w / 2 - 34, 0, 21, st); }, rot);
}
// A choice made in someone's own app. It is no record, so it is no paper and has no stamp.
function choice(x, y, label, k, on, a = 1) {
  g.font = '700 32px "Space Grotesk"'; const w = g.measureText(label).width + 136;
  group(x, y, k, a, () => {
    box(-w / 2, -38, w, 76, 38, C.raised, on > .5 ? C.teal : C.border, 4); words(label, -w / 2 + 28, 11, 32, C.text, 700, 'left');
    box(w / 2 - 92, -20, 70, 40, 20, on > .5 ? C.teal : '#59636e'); dot(w / 2 - 72 + 30 * on, 0, 15, '#f7f5f0');
  });
}
// A private tunnel between two points, drawn from share `a` to share `b` of its length.
function tunnel(x1, y1, x2, y2, a, b, o = {}) {
  if (b - a <= .001) return;
  const {w = 46, alpha = 1, flash = 0} = o, n = Math.hypot(x2 - x1, y2 - y1);
  group(x1, y1, 1, alpha, () => {
    const x = a * n, l = (b - a) * n;
    if (flash > 0) { g.save(); g.shadowColor = C.teal; g.shadowBlur = 50 * flash; box(x, -w / 2, l, w, w / 2, null, C.teal, 5); g.restore(); }
    box(x, -w / 2, l, w, w / 2, '#12302f', C.teal, 4);
    line([[x + w * .5, -w * .24], [x + Math.max(w * .5, l - w * .5), -w * .24]], 'rgba(95,212,196,.35)', 4);
  }, Math.atan2(y2 - y1, x2 - x1));
}
const along = (x1, y1, x2, y2, k) => [lerp(x1, x2, k), lerp(y1, y2, k)];
// Small notes that keep going from one end to the other, or both ways.
function traffic(t, a, b, x1, y1, x2, y2, o = {}) {
  const {every = 1.5, trip = 1.1, both = true, w = 46} = o;
  for (let i = 0, s = a; s + trip <= b; i++, s += every) {
    const k = p(t, s, s + trip); if (k <= 0 || k >= 1) continue;
    const e = both && i % 2 ? 1 - ease(k) : ease(k), [x, y] = along(x1, y1, x2, y2, e);
    note(x, y, w, {a: between(t, s, s + trip, .15)});
  }
}
function folder(x, y, label, k = 1, o = {}) {
  const {a = 1, w = 180} = o, h = w * .66;
  group(x, y, k, a, () => {
    box(-w / 2, -h / 2 - 16, w * .42, 40, 10, '#3a434d'); box(-w / 2, -h / 2, w, h, 12, '#3a434d');
    box(-w / 2, -h / 2 + 14, w, h - 14, 12, '#4b5662'); words(label, 0, 20, label.length > 11 ? 23 : 27, C.text, 700);
  });
}

// What a peer is. Each is drawn in a box of about 120 by 120 around 0,0.
const FACE = {alice:['#e9b48e','#5a3422','#4f7cac'], bob:['#a86f4c','#1f1a18','#5a8f7b'], doctor:['#d9a07a','#c9ced4','#a65767'],
  maya:['#8f5a3c','#15110f','#8a6bb1'], sam:['#f0c7a4','#b8642c','#3f8a94']};
function phone(who) {
  box(-37, -62, 74, 124, 15, '#d5d9de'); g.save(); g.beginPath(); g.roundRect(-30, -52, 60, 100, 7); g.clip();
  if (!who) { g.fillStyle = '#31404f'; g.fillRect(-30, -52, 60, 100); [['#ff9a3d',-14,-30],['#8fd16a',14,-30],['#4a9fd8',-14,-2],['#eceef0',14,-2]].forEach(([c,x,y]) => box(x - 10, y - 10, 20, 20, 5, c)); }
  else {
    const [skin, hair, bg] = FACE[who], long = who === 'alice' || who === 'maya';
    g.fillStyle = bg; g.fillRect(-30, -52, 60, 100);
    if (long) box(-20, -24, 40, 46, 18, hair);
    box(-26, 22, 52, 40, 18, who === 'doctor' ? '#f4f5f6' : C.text); box(-6, 8, 12, 20, 5, skin); dot(0, -4, 17, skin);
    g.beginPath(); g.arc(0, -7, 18.5, Math.PI, 0); g.quadraticCurveTo(4, -14, -18.5, -7); g.fillStyle = hair; g.fill();
    dot(-6, -2, 2, C.ink); dot(6, -2, 2, C.ink); g.beginPath(); g.arc(0, 2, 6, .3, 2.84); g.strokeStyle = C.ink; g.lineWidth = 2; g.stroke();
    if (who === 'doctor') { g.fillStyle = '#d64550'; g.fillRect(-3, 30, 6, 16); g.fillRect(-8, 35, 16, 6); }
  }
  g.restore();
}
const ICON = {
  phone: () => phone(),
  robot(t) {
    line([[0, -44], [0, -58]], C.soft, 6); dot(0, -62, 7, C.orange); box(-62, -14, 14, 30, 6, C.muted); box(48, -14, 14, 30, 6, C.muted);
    box(-50, -44, 100, 88, 24, '#d5d9de'); box(-38, -26, 76, 44, 16, '#22303a');
    const b = (t % 3.7) < .13 ? .15 : 1;
    for (const x of [-17, 17]) { g.beginPath(); g.ellipse(x, -5, 8, 10 * b, 0, 0, 7); g.fillStyle = C.teal; g.fill(); }
    g.beginPath(); g.arc(0, 22, 12, .35, 2.8); g.strokeStyle = '#5b6570'; g.lineWidth = 4; g.lineCap = 'round'; g.stroke();
  },
  pump(t, spin = t * 2) { // the casing with its turning wheel, the motor, the pipes, the feet
    box(-66, 44, 132, 11, 4, '#6b7683'); box(14, 28, 14, 18, 2, '#6b7683'); box(-40, 28, 22, 18, 2, '#6b7683');
    box(-41, -62, 24, 40, 3, '#aeb6bf'); box(-47, -66, 36, 10, 3, '#d5d9de'); box(-70, -10, 24, 22, 3, '#aeb6bf'); box(-72, -16, 9, 34, 3, '#d5d9de');
    box(0, -25, 62, 52, 9, '#3f7fb5'); for (const x of [18, 29, 40, 51]) line([[x, -17], [x, 19]], '#2c5f8a', 4);
    dot(-24, 1, 34, '#d5d9de'); dot(-24, 1, 25, '#1d3b52');
    g.save(); g.translate(-24, 1); g.rotate(spin); for (let i = 0; i < 5; i++) { g.rotate(Math.PI * 2 / 5); g.beginPath(); g.moveTo(0, 0); g.quadraticCurveTo(12, -4, 17, -15); g.strokeStyle = C.water; g.lineWidth = 6; g.lineCap = 'round'; g.stroke(); } g.restore(); dot(-24, 1, 6, '#d5d9de');
  },
  car(t, _, color = '#e0b13f') {
    g.beginPath(); g.moveTo(-62, 20); g.lineTo(-62, -2); g.quadraticCurveTo(-60, -12, -46, -13); g.lineTo(-30, -36); g.quadraticCurveTo(-26, -41, -18, -41); g.lineTo(16, -41); g.quadraticCurveTo(24, -41, 28, -36); g.lineTo(44, -13); g.quadraticCurveTo(62, -10, 62, 4); g.lineTo(62, 20); g.closePath(); g.fillStyle = color; g.fill();
    g.beginPath(); g.moveTo(-32, -13); g.lineTo(-20, -31); g.lineTo(-4, -31); g.lineTo(-4, -13); g.closePath(); g.moveTo(5, -13); g.lineTo(5, -31); g.lineTo(17, -31); g.lineTo(30, -13); g.closePath(); g.fillStyle = '#22303a'; g.fill();
    for (const x of [-33, 33]) { dot(x, 22, 15, '#22272d', C.soft, 4); dot(x, 22, 4, C.soft); }
  },
};
for (const who in FACE) ICON[who] = () => phone(who);

// A thing inside its ring. `ring` 0 is a plain thing, 1 is a peer with a key.
function peer(x, y, r, kind, o = {}) {
  const {t = 0, ring = 1, keyed = ring >= 1 ? 1 : 0, a = 1, label, args = [], size = 32} = o;
  group(x, y, 1, a, () => {
    dot(0, 0, r, C.surface, C.border, r * .045);
    if (ring > 0) { g.beginPath(); g.arc(0, 0, r, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * ring); g.strokeStyle = C.orange; g.lineWidth = Math.max(4, r * .065); g.lineCap = 'round'; g.stroke(); }
    group(0, 0, r / 100, 1, () => ICON[kind](t, ...args));
    if (keyed > 0) group(r * .74, r * .7, keyed * r / 100, 1, () => { dot(0, 0, 33, C.bg, C.orange, 5); key(-4, -3, .74); });
    if (label) words(label, 0, r + 46, size, C.soft);
  });
}

// 0-8: things become peers.
function sceneAnything(t) {
  const a = between(t, -.5, 8, .45);
  group(0, 0, 1, a, () => {
    [['phone', 'a phone', 200], ['pump', 'a pump', 540], ['robot', 'an assistant', 880]].forEach(([kind, label, x], i) => {
      const s = 2.3 + i * 1.25, k = ease(p(t, s, s + .9)), land = back(p(t, s + .85, s + 1.35));
      peer(x, 610, 138, kind, {t, ring: k, keyed: land, label, size: 38});
      if (k > 0 && k < 1) dot(x + 138 * Math.sin(k * 6.283), 610 - 138 * Math.cos(k * 6.283), 11, '#ffd2a3');
    });
    const q = p(t, 6.1, 6.5); group(0, 0, 1, q, () => words('each with its own key', 540, 900, 38, C.orange));
  });
}

// 8-49: Alice and the peers around her, on one continuous stage.
function sceneAlice(t) {
  group(0, 0, 1, between(t, 8, 49, .45), () => {
    const [ax, ay, ar] = keys(t, [[17, 250, 610, 130], [18.2, 175, 610, 112], [29.9, 175, 610, 112], [31.4, 165, 640, 108], [40.1, 165, 640, 108], [41.4, 190, 430, 102]]);
    const [bx, by, br] = keys(t, [[17, 830, 610, 130], [18.2, 890, 610, 112], [29.9, 890, 610, 112], [31.4, 880, 380, 88], [40.1, 880, 380, 88], [41.4, 890, 430, 102]]);
    const [rx, ry, rr] = keys(t, [[40.1, 880, 900, 88], [41.4, 540, 430, 102]]);
    const shared = {t, size: 34};

    // Private, when both sides say yes. One way: Alice signs a record that admits
    // Bob, Bob's app chooses to listen, and then what she signs reaches him.
    if (t > 17 && t < 30.4) {
      const go = 1 - p(t, 29.6, 30), near = .5 * ease(p(t, 20.7, 21.5)), far = .5 * ease(p(t, 23.7, 24.4));
      const L = 530, R = bx - br - 10;
      if (t < 29.9) {
        if (near + far > .999) tunnel(L, 610, R, 610, 0, 1, {flash: 1 - p(t, 24.4, 25.6)});
        else { tunnel(L, 610, R, 610, 0, near); tunnel(L, 610, R, 610, 1 - far, 1); }
      }
      const on = ease(p(t, 23.1, 23.4)), tap = p(t, 23, 23.5);
      choice(830, 420, 'Listen to Alice', pop(t, 21.8), on, go);
      if (tap > 0 && tap < 1) dot(954, 420, 20 + 40 * tap, null, `rgba(95,212,196,${1 - tap})`, 6);
      const w = p(t, 26.6, 27.2), out1 = p(t, 27.3, 28.2), text = 'I got the job!';
      if (t > 25 && w < 1) note(lerp(185, 430, ease(w)), lerp(885, 610, ease(w)), 256, {text, typed: p(t, 25.3, 25.9), s: pop(t, 25) * lerp(1, .22, ease(w)), h: 156, size: 34, st: p(t, 26, 26.3)});
      if (out1 > 0 && out1 < 1) note(lerp(L + 34, R - 30, ease(out1)), 610, 54);
      if (t > 28.2) note(885, 885, 256, {text, s: pop(t, 28.2), a: go, h: 156, size: 34, ok: pop(t, 28.8)});
    }
    // One repo per audience: a folder and a tunnel for each reader.
    if (t > 17 && t < 41) {
      const gone = 1 - p(t, 40, 40.5), torn = p(t, 36.4, 37.3);
      const rows = [['for Bob', 380, 18.4], ['for her doctor', 640, 31.7], ['for her assistant', 900, 32.5]];
      rows.forEach(([label, y, s], i) => {
        const [fx, fy] = i ? [440, y] : keys(t, [[29.9, 430, 610], [31.4, 440, 380]]);
        const k = pop(t, s), dead = i === 1 ? ease(p(t, 37.1, 37.9)) : 0;
        if (t > s) line([[ax + ar * .8, lerp(ay, fy, .22)], [fx - 100, fy]], `rgba(147,155,165,${.55 * p(t, s, s + .4) * gone * (1 - dead * .6)})`, 5);
        const open = i ? ease(p(t, s + .7, s + 1.3)) * (1 - dead) : t >= 29.9 ? 1 : 0;
        if (open > 0) tunnel(fx + 100, fy, i ? 782 : bx - br - 10, i ? y : by, 0, open, {alpha: gone, flash: i ? 1 - p(t, s + 1.3, s + 2.2) : 0});
        traffic(t, i ? s + 1.4 + i * .1 : 31.6, i === 1 ? 36.6 : 40.1, fx + 128, fy, 756, y, {every: 1.3, trip: .95, w: 50, both: false});
        folder(fx, fy, label, k, {a: gone * (1 - dead * .45), w: 200});
        if (!i) group(0, 0, 1, between(t, 18.5, 30, .3), () => words('a private repo', fx, fy + 118, 32, C.soft));
        if (!i && t < 30.4) { const j = ease(p(t, 20, 20.6)); yes(lerp(200, fx, j), lerp(420, fy - 92, j), 'Yes, admit Bob', pop(t, 18.9), {st: p(t, 19.5, 19.8), a: 1 - p(t, 29.9, 30.3), s: lerp(1, .9, j)}); }
        if (i !== 1) yes(fx + 62, fy - 74, 'Yes', pop(t, i ? s + .4 : 30.2), {a: gone, s: .84});
        else yes(fx + 62 + 30 * torn, fy - 74 - 26 * Math.sin(torn * 3.1) + 130 * torn ** 2, 'Yes', pop(t, s + .4), {a: gone * (1 - p(t, 36.8, 37.3)), rot: torn * .7, s: .84});
        if (i === 1) { const c = Math.min(pop(t, 35.9), 1 - p(t, 36.8, 37.1)); group(fx + 116, fy - 106, c, 1, () => { dot(0, 0, 24, C.red, C.bg, 5); line([[-8, -8], [8, 8]], C.ink, 6); line([[8, -8], [-8, 8]], C.ink, 6); }); }
      });
    }
    // Every hop adds its signature: a chain grows under the peers.
    if (t > 41.3) {
      tunnel(ax + ar + 8, ay, rx - rr - 8, ry, 0, ease(p(t, 41.4, 41.9))); tunnel(rx + rr + 8, ry, bx - br - 8, by, 0, ease(p(t, 41.5, 42)));
      const chain = [[190, 'Dinner at 7?', 42, 'Alice'], [540, 'Table booked.', 44, 'Assistant'], [890, 'See you there.', 46, 'Bob']];
      chain.forEach(([x, , s], i) => { if (i) line([[x - 350 + 138, 800], [lerp(x - 212, x - 138, ease(p(t, s - .5, s))), 800]], t > s - .5 ? C.orange : 'transparent', 7); });
      chain.forEach(([x, text, s, by]) => { const n = pop(t, s); if (n) note(x, 800, 272, {text, s: n, h: 180, st: p(t, s + .55, s + .85), by, ok: pop(t, 47.2 + (x - 190) / 1400), size: 33}); });
      for (const [s, x1, x2] of [[43.1, ax + ar + 30, rx - rr - 30], [45.1, rx + rr + 30, bx - br - 30]]) { const k = p(t, s, s + .8); if (k > 0 && k < 1) note(lerp(x1, x2, ease(k)), ay, 50, {a: between(t, s, s + .8, .12)}); }
    }
    const doc = Math.min(pop(t, 31.9), 1 - p(t, 40, 40.4)), cut = p(t, 37.4, 38);
    if (t > 31.8 && doc > 0) peer(880, 640, 88 * Math.max(.01, doc), 'doctor', {...shared, a: doc * (1 - cut * .55), label: 'Her doctor'});
    const as = pop(t, 32.7); if (as > 0) peer(rx, ry, rr * as, 'robot', {...shared, label: t > 40.4 ? 'Assistant' : 'Her assistant'});
    peer(ax, ay, ar, 'alice', {...shared, label: 'Alice'}); peer(bx, by, br, 'bob', {...shared, label: 'Bob'});

    // It signs everything it writes.
    if (t < 17.2) {
      const k = ease(p(t, 12.6, 14.1)), sign = p(t, 11.3, 11.65);
      if (t > 10.9 && t < 11.9) { const q = between(t, 10.9, 11.9, .25); line([[ax + ar * .74, ay + ar * .55], [ax + 104, 420]], `rgba(255,154,61,${q * .8})`, 6, [2, 16]); }
      note(lerp(250, 830, k), 372 - 40 * Math.sin(k * Math.PI), 290, {text: 'Dinner at 7?', typed: p(t, 9.6, 10.7), s: pop(t, 9.1), a: 1 - p(t, 16.6, 17.05), st: sign, ok: pop(t, 14.6), h: 176, size: 35, rot: .05 * Math.sin(k * Math.PI)});
    }
  });
}

// 49-57: an app introduces two people, then steps aside.
function scenePeople(t) {
  const u = t - 49;
  group(0, 0, 1, between(t, 49, 57, .45), () => {
    const gone = ease(p(u, 2.7, 3.4)), app = 1 - gone;
    for (const [x, d] of [[230, -1], [850, 1]]) {
      line([[540 + d * 88, 440], [x - d * 40, 610]], `rgba(147,155,165,${app * .8})`, 5, [3, 15]);
      const k = p(u, .6, 1.6); if (k > 0 && k < 1) { const [nx, ny] = along(540 + d * 88, 440, x - d * 40, 590, ease(k)); note(nx, ny, 60, {a: between(u, .6, 1.6, .15)}); }
    }
    const half = .5 * ease(p(u, 1.7, 2.5));
    if (half > .499) tunnel(365, 720, 715, 720, 0, 1, {flash: 1 - p(u, 2.5, 3.7)}); else { tunnel(365, 720, 715, 720, 0, half); tunnel(365, 720, 715, 720, 1 - half, 1); }
    for (const [s, x1, x2] of [[4.1, 395, 685], [6, 685, 395]]) { const k = p(u, s, s + .8); if (k > 0 && k < 1) note(lerp(x1, x2, ease(k)), 720, 56, {a: between(u, s, s + .8, .1)}); }
    peer(230, 720, 126, 'maya', {t, label: 'Maya', size: 36}); peer(850, 720, 126, 'sam', {t, label: 'Sam', size: 36});
    group(540, 400, 1 - .35 * gone, app, () => {
      box(-74, -74, 148, 148, 34, '#c2556f'); g.beginPath(); g.moveTo(0, 38); g.bezierCurveTo(-62, -4, -38, -48, 0, -18); g.bezierCurveTo(38, -48, 62, -4, 0, 38); g.fillStyle = '#fff'; g.fill();
      words('an app', 0, 116, 34);
    });
    // Each side keeps what it wrote and what it heard.
    note(230, 480, 236, {text: 'Coffee?', s: pop(u, 3.2), h: 140, size: 34, st: p(u, 3.6, 3.9)});
    note(850, 480, 236, {text: 'Yes!', s: pop(u, 5.2), h: 140, size: 34, st: p(u, 5.6, 5.9)});
    note(230, 980, 200, {text: 'Yes!', s: pop(u, 6.8), h: 118, size: 30, ok: pop(u, 7.0)});
    note(850, 980, 200, {text: 'Coffee?', s: pop(u, 4.9), h: 118, size: 30, ok: pop(u, 5.1)});
  });
}

// 57-69: an operator introduces two wells, then steps aside. They share one
// aquifer, and keep its level by telling each other what they see.
function sceneWells(t) {
  const u = (t - 57) / 1.2, A = 230, B = 850, Y = 520, GROUND = 700, TARGET = 850;
  group(0, 0, 1, between(t, 57, 69, .45), () => {
    const [level] = keys(u, [[0, 868], [3, 935], [4.8, 935], [6.1, 772], [7.3, 772], [8.2, 864], [8.6, 843], [9, 850]]);
    const [cone] = keys(u, [[0, 62], [3, 84], [4.8, 84], [6.1, 14], [7.3, 14], [8.2, 46], [9, 40]]);
    // Each pump draws the water down around its own well: a cone of depression.
    const table = x => level + cone * (Math.exp(-Math.abs(x - A) / 95) + Math.exp(-Math.abs(x - B) / 95)) + 4 * Math.sin(x * .02 + t * 2.4);
    const soil = '#4a3b30'; g.fillStyle = soil; g.fillRect(0, GROUND, SIZE, SIZE - GROUND); g.fillStyle = '#6f8f4e'; g.fillRect(0, GROUND, SIZE, 10);
    for (let i = 0; i < 46; i++) dot((i * 197) % 1080, 730 + (i * 83) % 330, 4 + i % 3 * 2, '#5d4c3f');
    g.beginPath(); g.moveTo(0, SIZE); for (let x = 0; x <= SIZE; x += 6) g.lineTo(x, table(x)); g.lineTo(SIZE, SIZE); g.closePath(); g.fillStyle = 'rgba(74,159,216,.88)'; g.fill();
    g.beginPath(); for (let x = 0; x <= SIZE; x += 6) x ? g.lineTo(x, table(x)) : g.moveTo(x, table(x)); g.strokeStyle = '#a9daf7'; g.lineWidth = 6; g.stroke();
    line([[330, TARGET], [750, TARGET]], C.text, 5, [4, 16]); words('target level', 540, TARGET - 20, 32, C.text, 700);
    for (const x of [A, B]) { box(x - 17, 610, 34, 440, 6, '#aeb6bf', '#6b7683', 4); for (let y = 960; y < 1040; y += 18) line([[x - 8, y], [x + 8, y]], '#4d5863', 5); }

    const gone = ease(p(u, 2.5, 3.1)), half = .5 * ease(p(u, 1.5, 2.3));
    for (const [x, d] of [[A, -1], [B, 1]]) {
      line([[540 + d * 84, 350], [x - d * 62, 428]], `rgba(147,155,165,${(1 - gone) * .8})`, 5, [3, 15]);
      const k = p(u, .5, 1.5); if (k > 0 && k < 1) note(...along(540 + d * 84, 350, x - d * 62, 428, ease(k)), 58, {a: between(u, .5, 1.5, .15)});
    }
    const L = A + 116, R = B - 116;
    if (half > .499) tunnel(L, Y, R, Y, 0, 1, {flash: 1 - p(u, 2.3, 3.4)}); else { tunnel(L, Y, R, Y, 0, half); tunnel(L, Y, R, Y, 1 - half, 1); }
    group(540, 325, 1 - .35 * gone, 1 - gone, () => {
      box(-66, -66, 132, 132, 30, '#3f6f8f'); g.beginPath(); g.arc(0, 14, 40, Math.PI, 0); g.closePath(); g.fillStyle = '#ffd257'; g.fill(); box(-52, 12, 104, 13, 6, '#ffd257'); box(-8, -34, 16, 46, 5, '#f0b429');
      words('an operator', 0, 106, 32);
    });
    // The pumps turn fast while the water falls, slowly while it rises, then steadily.
    const spin = 11 * Math.min(u, 4.8) + 2 * clamp(u - 4.8, 0, 2.4) + 6 * Math.max(0, u - 7.2);
    for (const [x, label] of [[A, 'Well 1'], [B, 'Well 2']]) { peer(x, Y, 106, 'pump', {t, args: [spin]}); words(label, x - 32, 672, 32, C.soft, 500, 'right'); }
    const says = (x, text, s, e) => note(x, 325, 236, {text, s: pop(u, s), a: 1 - p(u, e, e + .3), h: 138, size: 33, st: p(u, s + .4, s + .7)});
    says(A, 'Too low.', 3.2, 5.6); says(B, 'Too high.', 5.9, 7.9); says(A, 'Just right.', 8.4, 11); says(B, 'Just right.', 8.4, 11);
    for (const [s, x1, x2, to] of [[4, L + 30, R - 30, B], [6.6, R - 30, L + 30, A]]) {
      const k = p(u, s, s + .7); if (k > 0 && k < 1) note(lerp(x1, x2, ease(k)), Y, 56, {a: between(u, s, s + .7, .1)});
      tick(to + (to === A ? 82 : -82), Y - 76, 30, Math.min(pop(u, s + .7), 1 - p(u, s + 1.9, s + 2.1)));
    }
  });
}

// 69-77: one request, three sealed bids, one pick.
function sceneBids(t) {
  const u = t - 69;
  group(0, 0, 1, between(t, 69, 77, .45), () => {
    const won = p(u, 5.2, 5.7), cars = [['#e0b13f', '$14', 370], ['#6fa8dc', '$11', 640], ['#c47fb0', '$16', 910]];
    cars.forEach(([color, price, y], i) => {
      const x1 = 300, y1 = 640 + (i - 1) * 62, x2 = 790, y2 = y, lost = i === 1 ? 0 : won;
      tunnel(x1, y1, x2, y2, 0, ease(p(u, .5 + i * .15, 1.2 + i * .15)) * (1 - ease(lost)), {flash: i === 1 ? won * .8 : 0});
      const k = p(u, 1.9, 2.8); if (k > 0 && k < 1) { const [nx, ny] = along(x1 + 30, y1, x2 - 30, y2, ease(k)); note(nx, ny, 48, {a: between(u, 1.9, 2.8, .12)}); }
      const s = 3.1 + i * .3, b = p(u, s, s + .9);
      if (b > 0) { const [nx, ny] = along(x2 - 30, y2, x1, y1, .47 * ease(b)); note(nx, ny, 138, {text: price, h: 92, size: 40, a: p(b, 0, .2) * (1 - lost), ok: i === 1 ? pop(u, 5.2) : 0, s: i === 1 ? 1 + .14 * back(won) : 1}); }
      peer(880, y, 84, 'car', {t, args: [0, color], a: 1 - lost * .55});
    });
    peer(185, 640, 112, 'robot', {t, label: 'Assistant', size: 34});
    note(185, 405, 262, {text: 'Ride at 6?', s: pop(u, .5), h: 150, size: 37, st: p(u, 1.1, 1.4)});
  });
}

// 77-84: the same peers, first in their own groups, then in one shape, then another.
const NODES = [ // kind, its own group, one mesh, one hub
  ['maya', 170, 360, 180, 400, 540, 320],
  ['sam', 370, 360, 400, 340, 734, 383],
  ['pump', 700, 380, 690, 350, 854, 548],
  ['pump', 910, 380, 910, 470, 854, 752],
  ['doctor', 930, 900, 860, 700, 734, 917],
  ['robot', 330, 700, 540, 600, 540, 650],
  ['car', 150, 920, 870, 930, 346, 917],
  ['car', 330, 940, 400, 900, 226, 752],
  ['car', 510, 920, 180, 830, 226, 548],
  ['alice', 730, 790, 220, 610, 346, 383],
  ['bob', 930, 690, 630, 960, 540, 980]];
const OWN = [[0, 1], [2, 3], [5, 6], [5, 7], [5, 8], [9, 10], [9, 4]];
const MESH = [[0, 1], [1, 2], [2, 3], [3, 4], [4, 5], [5, 1], [5, 9], [9, 8], [8, 7], [7, 5], [6, 4], [9, 0], [2, 5], [10, 6], [10, 7]];
const HUB = [0, 1, 2, 3, 4, 6, 7, 8, 9, 10].map(i => [5, i]);
const LEAD = [0, 9, 1, 8, 2]; // the five that become the geese, in the skein's order
function sceneShapes(t) {
  if (t < 77 || t > 85) return;
  const u = t - 77, mesh = ease(p(u, 1.9, 3.1)), hub = ease(p(u, 3.9, 5)), fly = ease(p(u, 6.3, 7.1)), a = p(t, 77, 77.45);
  const at = NODES.map(([, x0, y0, x1, y1, x2, y2], i) => {
    let x = lerp(lerp(x0, x1, mesh), x2, hub), y = lerp(lerp(y0, y1, mesh), y2, hub);
    const n = LEAD.indexOf(i); if (n >= 0) { x = lerp(x, 540 + (SKEIN[n][0] - 50) * 5.4, fly); y = lerp(y, 380 + (SKEIN[n][1] - 50) * 5.4, fly); }
    return [x, y];
  });
  const web = (es, k) => es.forEach(([i, j], n) => {
    if (k <= 0) return; const [x1, y1] = at[i], [x2, y2] = at[j];
    line([[x1, y1], [x2, y2]], `rgba(95,212,196,${k * .22})`, 22); line([[x1, y1], [x2, y2]], `rgba(95,212,196,${k * .8})`, 4);
    const q = (u * .75 + n * .37) % 1; note(...along(x1, y1, x2, y2, n % 2 ? q : 1 - q), 38, {a: k * between(q, 0, 1, .22)});
  });
  group(0, 0, 1, a, () => {
    web(OWN, 1 - p(u, 1.8, 2.3)); web(MESH, Math.min(p(u, 2.9, 3.4), 1 - p(u, 3.8, 4.1))); web(HUB, Math.min(p(u, 4.9, 5.3), 1 - p(u, 6.1, 6.4)));
    const order = NODES.map((_, i) => i).sort((i, j) => (i === 5) - (j === 5));
    for (const i of order) {
      const lead = LEAD.includes(i), fade = lead ? 1 - p(t, 84.1, 84.5) : 1 - p(u, 6.2, 6.7), colors = ['#e0b13f', '#6fa8dc', '#c47fb0'];
      peer(...at[i], (i === 5 ? 62 + 20 * hub : 62), NODES[i][0], {t, a: fade, args: NODES[i][0] === 'car' ? [0, colors[i - 6]] : []});
    }
  });
}

// 84-87: the peers are the geese.
function sceneName(t) {
  if (t < 84) return;
  SKEIN.forEach(([x, y], i) => group(540 + (x - 50) * 5.4, 380 + (y - 50) * 5.4, lerp(.6, 1, out(p(t, 84.05 + i * .04, 84.55 + i * .04))), p(t, 84.05 + i * .04, 84.45 + i * .04), () => goose(0, 0, 178, i ? C.text : C.orange)));
  const k = ease(p(t, 84.4, 84.8));
  group(540, 712 + 24 * (1 - k), .172, k, () => { g.translate(-1916, 0); g.fillStyle = C.text; g.fill(FAST); g.fillStyle = C.orange; g.fill(ATP); });
  group(0, 0, 1, p(t, 84.7, 85), () => words('Python and Rust', 540, 925, 42, C.soft));
  group(0, 0, 1, p(t, 84.8, 85.1), () => words('fastatp.com', 540, 990, 42, C.text, 700));
}

function caption(t) {
  SHOTS.forEach(([s, text], i) => {
    const e = i + 1 < SHOTS.length ? SHOTS[i + 1][0] : LENGTH + 1; if (!text || t < s - .01 || t >= e) return;
    const a = i ? Math.min(p(t, s + .15, s + .55), 1 - p(t, e - .35, e - .02)) : 1 - p(t, e - .35, e - .02);
    group(0, 0, 1, a, () => text.split('\n').forEach((l, n) => words(l, 70, 128 + n * 78, 70, C.text, 700, 'left')));
  });
}
function draw(ctx, t) {
  g = ctx; t = clamp(t, 0, LENGTH); g.save(); g.globalAlpha = 1; g.fillStyle = C.bg; g.fillRect(0, 0, SIZE, SIZE);
  if (t < 8) sceneAnything(t);
  if (t >= 8 && t < 49) sceneAlice(t);
  if (t >= 49 && t < 57) scenePeople(t);
  if (t >= 57 && t < 69) sceneWells(t);
  if (t >= 69 && t < 77) sceneBids(t);
  sceneShapes(t); sceneName(t); caption(t); g.restore();
}

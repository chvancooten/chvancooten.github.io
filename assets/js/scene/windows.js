// Where the home page shows the scene, and what each frame prints (press.js): the landing, with the portrait, and the
// four full-bleed windows between the chapters, each a line pattern of its own. The canvas lies behind the page and
// scrolls with it (index.js); everything here is in canvas CSS px, y down (page y - env.top), so the frames stay
// locked to the page however fast it scrolls.
//
// - The landing: the two plates slide in from either side and come into register (the intro); after that they breathe a
//   little, and every eight seconds they slip apart and snap back, the first time about a second after the intro. The pointer pulls them apart too: red
//   follows it, blue goes the other way. The portrait stands beside the copy on wide screens and between the name and
//   the lede on narrow ones, and the print thins out around every line of copy.
// - The windows: W1 two crossing line fields, W2 upright ones, W3 level ones, W4 rings. They start out of register as
//   a band enters at the bottom of the screen and close up as it rises, each band down the page a little nearer.
import { clamp, mix, smooth, easeOutExpo, easeInOutCubic } from "./math.js";

// The landing's scene trails the page by this share of the scroll: it rises at 85 % of the page's speed. Whatever the
// scene does relative to the page is drawn a frame or two behind the browser's scroll, so this stays small.
const LANDING_LAG = 0.15;
const FIRST = 4.2, CYCLE = 8, SLIP = 0.42; // the first slip and the time between two (s), and how far one goes (0 in register, 1 fully apart)
const BREATH = 0.0045; // the sway in between, each plate, in landing heights
const BANDS = [
  { ang: [0.42, -0.42], pitch: 26 },
  { ang: [1.5, 1.64], pitch: 30 },
  { ang: [0.09, 0.03], pitch: 20 },
  { ang: [0, 0], pitch: 30, ring: true },
];

export function createWindows({ hero, frames, header, reduced }) {
  const main = hero.closest("main") || document.body;
  const q = (s) => [...hero.querySelectorAll(s)];
  // [elements, how much of the print stays behind them, the falloff around them (px)]
  const COPY = [
    [q(".hero__name .nm"), { dark: 0.19, light: 0.17 }, [90, 60]],
    [q(".hero__role"), { dark: 0.01, light: 0.01 }, [200, 128]],
    [[...q(".hero__lede > *"), ...q(".hero__cta"), ...q(".hero-bar .site-nav"), ...q(".hero-bar .site-tools")], { dark: 0.045, light: 0.04 }, [200, 128]],
    [q(".cue"), { dark: 0.01, light: 0.01 }, [120, 70]],
  ];
  let L = null;

  // An element's layout box in page coordinates (CSS px), without transforms: the intro and the title bar's dock move
  // the copy with transforms, and the clearings belong to where it is laid out.
  const page = (el) => {
    let x = 0, y = 0;
    for (let e = el; e; e = e.offsetParent) { x += e.offsetLeft; y += e.offsetTop; }
    return { x0: x, y0: y, x1: x + el.offsetWidth, y1: y + el.offsetHeight };
  };
  function measure() {
    const W = document.documentElement.clientWidth;
    const name = q(".hero__name")[0], lede = q(".hero__lede")[0];
    L = {
      W,
      desk: W >= 960,
      header: header ? header.offsetHeight : 64,
      hero: page(hero),
      windows: frames.map(page),
      name: name ? page(name) : null,
      lede: lede ? page(lede) : null,
      copy: COPY.flatMap(([els, keep, fall]) => els.filter((el) => el.offsetWidth).map((el) => ({ ...page(el), keep, fall }))),
    };
  }

  // The portrait's place and size in the landing: centre in units of the landing's height from its middle, y up.
  function pose(w, h) {
    const aspect = w / h;
    if (L.desk) return { at: [0.26 * aspect + 0.02, -0.02], zoom: 1.06, pitch: 92 };
    if (aspect > 1.2) return { at: [0.345 * aspect, -0.03], zoom: 0.95, pitch: 80 }; // a phone on its side
    const top = ((L.name?.y1 ?? 0) - L.hero.y0) / h, gap = ((L.lede?.y0 ?? 0) - (L.name?.y1 ?? 0)) / h;
    const zoom = clamp(gap * 1.45, 0.42, 0.72);
    return { at: [0, 0.5 - top - zoom / 2 + 0.008], zoom, pitch: 64 / zoom }; // as many lines to a face, whatever its size
  }

  function landing(e) {
    const { top, sy, it, ft } = e;
    const w = L.hero.x1 - L.hero.x0, h = L.hero.y1 - L.hero.y0, aspect = w / h;
    const { at, zoom, pitch } = pose(w, h);
    const y = L.hero.y0 + LANDING_LAG * sy - top;
    // the pointer in the picture's own units, from the portrait
    const px = (e.ptr.x - L.hero.x0) / h - aspect / 2 - at[0], py = 0.5 - (e.ptr.y + sy - top - y) / h - at[1], d = Math.hypot(px, py);
    const pull = e.ptr.on * smooth(1.2, 0, d) * 0.35;
    // a slip: 1.7 s apart, and back with a snap
    const c = (it - FIRST) % CYCLE;
    const slip = it < FIRST || reduced.matches ? 0 : c < 1.7 ? easeInOutCubic(c / 1.7) * SLIP : SLIP * (1 - easeOutExpo((c - 1.7) / 1.9));
    const breath = reduced.matches ? 0 : BREATH * smooth(3, FIRST, it) * Math.sin(ft * 1.1);
    const apart = Math.max(1 - easeOutExpo((it - 0.5) / 2.6), slip);
    const far = L.desk ? 0.42 : 0.16;
    const swing = 0.1 * apart * Math.sin(ft * 0.5 + 1), k = (far * pull) / (d + 0.12);
    const dx = -far * apart + k * px + breath, dy = swing + k * py;
    const reg = 1 - smooth(0, 0.5, Math.max(apart, pull));
    return {
      id: "hero", frame: { x: L.hero.x0, y, w, h }, clip: { x: L.hero.x0, y: L.hero.y0 - top, w, h },
      face: true, at, zoom, off: [dx, dy, -dx, -dy], ang: [0.16, mix(-0.16, 0.16, reg)], drift: [0.8, 0.3], pitch, gate: it / 1.6, time: ft,
      veil: L.desk ? [0.18, 0.18, 0.55] : null, edge: L.desk ? [0.14, 0] : [0.06, 0.02],
      text: L.copy.map((b) => ({ x: b.x0, y: b.y0 - top, w: b.x1 - b.x0, h: b.y1 - b.y0, keep: b.keep[e.theme], fall: b.fall })),
    };
  }

  function views(e) {
    if (!L) measure();
    const { H, top, vh, sy, ft } = e;
    const out = [];
    if (L.hero.y1 - top > 0) out.push(landing(e));
    L.windows.forEach((r, i) => {
      const y = r.y0 - top, h = r.y1 - r.y0;
      if (h <= 0 || y + h < 0 || y > H) return;
      // where the band is on the screen: 0 entering at the bottom, 1 leaving at the top (the middle with motion off)
      const k = reduced.matches ? 0.6 : clamp((vh - (r.y0 - sy)) / (vh + h));
      const a = (1 - k) * 0.5 * (1 - (i / 3) * 0.7), box = { x: r.x0, y, w: r.x1 - r.x0, h };
      out.push({ id: `w${i + 1}`, frame: box, clip: box, ...BANDS[i % BANDS.length], off: [-0.6 * a, 0.05 * a, 0.6 * a, -0.05 * a], edge: [0.2, 0.2], time: ft });
    });
    return out;
  }

  // a frame on screen or within margin px of it (the canvas's overscan: drawn before it scrolls into view)
  const visible = (margin = 0) => {
    if (!L) measure();
    const s = window.scrollY, H = window.innerHeight;
    return L.hero.y1 - s > -margin || L.windows.some((r) => r.y1 - s > -margin && r.y0 - s < H + margin);
  };

  measure();
  const ro = new ResizeObserver(measure);
  ro.observe(main);
  window.addEventListener("resize", measure);
  document.fonts?.ready.then(measure);
  return {
    views,
    visible,
    layout: () => L,
    update: measure,
    destroy() {
      ro.disconnect();
      window.removeEventListener("resize", measure);
    },
  };
}

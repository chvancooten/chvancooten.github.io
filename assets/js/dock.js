// The home page's name goes through the title bar like a sheet through a press. There is no bar over the landing: just
// the landing's own quiet bar (.hero-bar: the same nav and tools). As the page scrolls, the title bar comes down and
// the big name runs in under it. Nothing about that is animated: the name scrolls with the page. What does move:
// - Every line of the name is two plates, red and blue (purple where they overlap). They slip out of register as the
//   line nears the bar, one line to the left and the next to the right.
// - Every line prints its own word of the bar's wordmark while it runs in: the word rises out of the bar's lower edge,
//   and its plates close as the big ones open. They are in register, and turn to plain text, as the line is gone.
// - The bar's lower edge inks from both sides, red and blue, and dries when the name is through.
// All of it is a function of the scroll position, so it stops where the visitor stops and runs back on the way up.
// - Where CSS scroll-driven animations exist, it is pure CSS: keyframes generated from the measured geometry, on
//   animation-timeline: scroll(root), with no script per frame. Elsewhere a rAF loop applies the same states
//   (#dock=js in the URL forces that path, for testing).
// - Only transform, opacity and visibility change while scrolling; nothing is read from layout then.
// - Exactly one nav is exposed at a time: the landing's bar until the title bar starts to arrive, then the title bar
//   (the other one is visibility: hidden, so it is out of the tab order and the accessibility tree).
// - Reduced motion: none of this; the bar and the wordmark fade in once the name has scrolled away.
import { clamp, mix, smooth, easeOutCubic } from "./scene/math.js";
import { reducedMotion as reduced } from "./util.js";

const TIMELINE = "animation-timeline:scroll(root block)";
const APART = 0.34; // how far each plate of the big name slips, in its font size
const SMALL = 1; // and how far those of the wordmark start out
const CAP = 0.37; // half the height of the letters, in the font size
const STEPS = 28; // keyframes per moving part
// These are hidden, not just clear, while they are out of use; the name and the wordmark's text always stay readable for
// assistive technology.
const HIDES = new Set(["header", "brand", "heroBar"]);

// The two plates of a line, over its text (CSS prints data-t in them, so the text exists once).
function plates(text) {
  const [red, blue] = ["red", "blue"].map((ink) => {
    const el = document.createElement("i");
    el.className = `plate plate--${ink}`;
    el.dataset.t = text.textContent;
    el.setAttribute("aria-hidden", "true");
    text.after(el);
    return el;
  });
  return { text, red, blue };
}

export function initDock() {
  const root = document.documentElement;
  const hero = document.querySelector(".hero");
  const header = document.querySelector(".site-header");
  const lines = [...document.querySelectorAll(".hero__name .nm")];
  const words = [...document.querySelectorAll(".site-header .brand .bw")];
  const brand = header?.querySelector(".brand");
  const heroBar = hero?.querySelector(".hero-bar");
  if (!hero || !header || !brand || !lines.length || lines.length !== words.length) return null;
  const forceJs = new URLSearchParams(location.hash.slice(1)).get("dock") === "js";
  const cssMode = !forceJs && typeof CSS !== "undefined" && CSS.supports("animation-timeline: scroll()");
  const style = document.createElement("style");
  style.dataset.dock = "";
  document.head.append(style);

  const big = lines.map((el) => plates(el.querySelector(".nm__t")));
  const small = words.map((el) => {
    const text = document.createElement("span");
    text.className = "bw__t";
    text.append(...el.childNodes);
    el.append(text);
    return plates(text);
  });
  const edge = document.createElement("span");
  edge.className = "press-edge";
  edge.setAttribute("aria-hidden", "true");
  edge.append(document.createElement("i"), document.createElement("i"));
  header.append(edge);

  // Everything that moves, by the name of its state in at().
  const parts = { header, brand, edge, edgeRed: edge.firstChild, edgeBlue: edge.lastChild };
  if (heroBar) parts.heroBar = heroBar;
  const inks = ["text", "red", "blue"];
  big.forEach((l, i) => inks.forEach((k) => { parts[`big-${k}-${i}`] = l[k]; }));
  small.forEach((l, i) => inks.forEach((k) => { parts[`small-${k}-${i}`] = l[k]; }));
  for (const [name, el] of Object.entries(parts)) el.dataset.dock = name;

  let G = null, raf = 0;

  // All in px of scroll from the landing's top.
  function measure() {
    root.classList.add("dock-measure");
    const top = hero.getBoundingClientRect().top;
    const barH = header.offsetHeight, first = heroBar?.offsetHeight || barH;
    const type = lines.map((el) => {
      const r = el.getBoundingClientRect(), fs = parseFloat(getComputedStyle(el).fontSize);
      return { cy: r.top + r.height / 2 - top, fs };
    });
    root.classList.remove("dock-measure");
    // each line slips the other way than the one above it (on wide, low screens they share a row, and a direction)
    type.forEach((t, i) => { const up = type[i - 1]; t.dir = !up ? 1 : t.cy > up.cy + 2 ? -up.dir : up.dir; });
    // the bar comes down once the landing's own bar has scrolled away, and is there before the name if there is room
    const b0 = first * 0.8;
    const b1 = Math.max(b0 + 40, Math.min(b0 + 130, type[0].cy - type[0].fs * CAP - barH));
    // a line's run: from its letters' top edge to their bottom edge passing the bar's lower edge
    let from = b0 + (b1 - b0) * 0.6;
    const runs = type.map(({ cy, fs }) => {
      const a = Math.max(from, cy - fs * CAP - barH), b = Math.max(a + 56, cy + fs * CAP - barH);
      from = a + 20;
      return { a, b };
    });
    G = { heroTop: top + window.scrollY, H: Math.max(1, hero.offsetHeight), b0, b1, runs, end: runs.at(-1).b, sizes: words.map((el) => parseFloat(getComputedStyle(el).fontSize)), type };
    build();
    paint();
  }

  // The states at y px of scroll: [transform, opacity] of every part.
  function at(y) {
    const s = {};
    const bar = smooth(G.b0, G.b1, y);
    s.header = [`translateY(${((bar - 1) * 101).toFixed(2)}%)`, bar > 0 ? 1 : 0];
    s.brand = ["none", y > G.runs[0].a ? 1 : 0];
    s.heroBar = ["none", bar > 0 ? 0 : 1];
    G.runs.forEach(({ a, b }, i) => {
      const dir = G.type[i].dir;
      const u = clamp(y / b, 0, 1), q = clamp((y - a) / (b - a), 0, 1);
      // the big line: a hair apart from the first pixels of scroll, wide apart as it goes in
      const d = dir * G.type[i].fs * APART * (0.12 * u + 0.88 * u ** 2.6);
      const inked = smooth(0, 0.1, u);
      s[`big-text-${i}`] = ["none", 1 - smooth(0.06, 0.4, u)];
      s[`big-red-${i}`] = [`translate3d(${(-d).toFixed(2)}px,0,0)`, inked];
      s[`big-blue-${i}`] = [`translate3d(${d.toFixed(2)}px,0,0)`, inked];
      // its word: up out of the edge, the plates closing
      const e = easeOutCubic(q), x = dir * G.sizes[i] * SMALL * (1 - e), up = G.sizes[i] * 1.9 * (1 - easeOutCubic(q / 0.7));
      const wet = smooth(0, 0.12, q) * (1 - smooth(0.94, 1, q)), dry = smooth(0.72, 0.94, q);
      s[`small-text-${i}`] = ["none", dry];
      s[`small-red-${i}`] = [`translate3d(${(-x).toFixed(2)}px,${up.toFixed(2)}px,0)`, wet];
      s[`small-blue-${i}`] = [`translate3d(${x.toFixed(2)}px,${up.toFixed(2)}px,0)`, wet];
    });
    const ink = clamp((y - G.runs[0].a) / (G.end - G.runs[0].a), 0, 1);
    const reach = mix(0.04, 1, smooth(0, 0.9, ink));
    s.edge = ["none", smooth(0, 0.08, ink) * (1 - smooth(G.end, G.end + 90, y))];
    s.edgeRed = s.edgeBlue = [`scaleX(${reach.toFixed(4)})`, 1];
    return s;
  }

  function build() {
    if (!cssMode || reduced.matches) { style.textContent = ""; return; }
    const { H, runs, b0, b1, end } = G;
    const span = (a, b) => Array.from({ length: STEPS + 1 }, (_, i) => mix(a, b, i / STEPS));
    // where each part moves
    const stops = (name) => {
      const r = runs[+name.slice(-1)];
      if (name.startsWith("big")) return span(0, r.b);
      if (name.startsWith("small")) return span(r.a, r.b);
      if (name.startsWith("edge")) return [...span(runs[0].a, end), end + 45, end + 90];
      return [b0, b0 + 1, ...span(b0, b1), runs[0].a, runs[0].a + 1];
    };
    const tl = `${TIMELINE};animation-range:${Math.round(G.heroTop)}px ${Math.round(G.heroTop + H)}px`;
    let css = "";
    for (const name of Object.keys(parts)) {
      const ys = [...new Set([0, ...stops(name), H])].filter((y) => y >= 0 && y <= H).sort((a, b) => a - b);
      const states = ys.map((y) => at(y)[name]);
      const still = (i) => i && i < ys.length - 1 && [i - 1, i + 1].every((n) => states[n].join() === states[i].join());
      const frames = (rule) => ys.map((y, i) => (still(i) ? "" : `${+((y / H) * 100).toFixed(3)}%{${rule(states[i])}}`)).join("");
      const run = [];
      if (name !== "heroBar") { // its transform is the intro's (scene/hero.js)
        css += `@keyframes dock-${name}{${frames(([t, o]) => `transform:${t};opacity:${+o.toFixed(3)}`)}}`;
        run.push(`dock-${name} linear both`);
      }
      // in keyframes of its own: transform and opacity alone can run on the compositor
      if (HIDES.has(name)) {
        css += `@keyframes dock-${name}-v{${frames(([, o]) => `visibility:${o > 0 ? "visible" : "hidden"}`)}}`;
        run.push(`dock-${name}-v linear both`);
      }
      css += `.js .kind-home [data-dock="${name}"]{animation:${run.join()};${tl}}`;
    }
    style.textContent = css;
  }

  // The fallback (and reduced motion): the same states from script, on scroll.
  function paint() {
    raf = 0;
    if (!G) return;
    const y = clamp(window.scrollY - G.heroTop, 0, G.H);
    if (reduced.matches) {
      const docked = y >= G.end;
      root.classList.toggle("is-docked", docked);
      for (const [name, el] of Object.entries(parts)) {
        if (name !== "heroBar") el.style.transform = el.style.opacity = "";
        el.style.visibility = "";
      }
      if (heroBar) heroBar.style.visibility = docked ? "hidden" : "";
      return;
    }
    root.classList.remove("is-docked");
    if (cssMode) { if (heroBar) heroBar.style.visibility = ""; return; }
    const s = at(y);
    for (const [name, el] of Object.entries(parts)) {
      const [t, o] = s[name];
      if (name !== "heroBar") { el.style.transform = t; el.style.opacity = o.toFixed(3); }
      if (HIDES.has(name)) el.style.visibility = o > 0 ? "visible" : "hidden";
    }
  }
  const onScroll = () => { if (!raf) raf = requestAnimationFrame(paint); };
  window.addEventListener("scroll", onScroll, { passive: true });
  const ro = new ResizeObserver(() => measure());
  ro.observe(hero);
  window.addEventListener("resize", measure);
  reduced.addEventListener("change", () => { build(); paint(); });
  document.fonts?.ready.then(measure);
  measure();
  root.classList.add(cssMode ? "dock-css" : "dock-js");
  return { mode: cssMode ? "css" : "js", update: measure, geometry: () => G };
}

// The business card as a physical object (layouts/_partials/card.html). What it prints is scene/card.js; this moves it:
// - Turn it: grab it and spin it (it keeps its momentum, and settles on the nearest face), tap or click it anywhere, or
//   use the button below it, which is what the keyboard and assistive technology use. The face turned away is inert.
// - It tilts toward a mouse or pen, and the light runs over the foil.
// - It arrives showing its back and turns to its front as it scrolls into view, once, so its two sides need no
//   explaining. At rest it sways a little. Both follow the site-wide motion preference (motion.js).
// - prefers-reduced-motion: none of the above; the button (or a tap) cross-fades the faces (CSS).
// The print's runtime (data-src, integrity in the import map) is only fetched as the card comes near. Without WebGL2
// the faces show stills of the same print (.is-flat).
import { reducedMotion, spring } from "./util.js";
import { motionOn } from "./motion.js";

const TILT_Y = 11, TILT_X = 8; // degrees at the card's edges
const TAP = 6; // px a press may move and still be a tap
const clamp = (x, a, b) => Math.min(b, Math.max(a, x));

export function initCard() {
  for (const card of document.querySelectorAll("[data-card3d]")) setup(card);
}

function setup(card) {
  const stage = card.closest(".card-stage") || card.parentElement;
  const tilt = card.querySelector(".card3d__tilt");
  const front = card.querySelector(".card3d__front");
  const back = card.querySelector(".card3d__back");
  const btn = stage?.querySelector(".card3d__flip");
  if (!tilt || !front || !back) return;
  const label = btn?.querySelector("[data-label]");
  // ry: the turn (0 the front, 180 the back, and on round); rx: the tip; gl: where the light falls, 0..1
  const ry = { x: 0, v: 0 }, rx = { x: 0, v: 0 }, gl = { x: 0.62, v: 0 };
  const aim = { ry: 0, rx: 0, gl: 0.62 };
  let base = 0; // the face it settles on, as a multiple of 180 degrees
  let hover = false, peek = 0, grab = null, dragged = false;
  let seen = false, waiting = false, time = 20, raf = 0, last = 0, print = null;

  const flipped = () => Math.abs(Math.round(base / 180)) % 2 === 1;
  const idle = () => seen && motionOn() && !reducedMotion.matches && !document.hidden;

  function apply() {
    const s = Math.abs(Math.sin((ry.x * Math.PI) / 180));
    stage.style.setProperty("--ry", `${ry.x.toFixed(2)}deg`);
    tilt.style.setProperty("--rx", `${rx.x.toFixed(2)}deg`);
    tilt.style.setProperty("--lift", `${(s * 46).toFixed(1)}px`);
    card.style.setProperty("--away", s.toFixed(3));
    if (!print) return;
    if (reducedMotion.matches) {
      for (const side of ["front", "back"]) print.draw({ side, turn: 0, tip: 0, time, light: 0.62 });
      return;
    }
    // the face toward the visitor, and how far it is from facing them
    const near = Math.round(ry.x / 180), side = Math.abs(near) % 2 ? "back" : "front";
    print.draw({ side, turn: ry.x - near * 180, tip: rx.x, time, light: gl.x });
  }

  // The turn is a spring with a little overshoot, stepped finely so that a hard flick stays stable.
  function turn(target, dt) {
    const w = 8.5, z = 0.68, n = Math.max(1, Math.ceil(dt / 0.004)), h = dt / n;
    for (let i = 0; i < n; i++) {
      ry.v += (-2 * z * w * ry.v - w * w * (ry.x - target)) * h;
      ry.x += ry.v * h;
    }
    return Math.abs(ry.x - target) + Math.abs(ry.v) * 0.05;
  }
  function frame(now) {
    const dt = Math.min(0.05, last ? (now - last) / 1000 : 1 / 60), sway = idle() && !hover && !grab && !waiting;
    last = now;
    if (idle()) time += dt;
    let moving = spring(rx, aim.rx + (sway ? 2.2 * Math.sin(time * 0.61) : 0), 7, dt);
    if (grab) {
      // under the finger: exactly where it is held, with the speed it would keep if let go
      const x = grab.ry + (grab.x - grab.x0) * grab.k;
      ry.v += ((x - ry.x) / Math.max(dt, 1e-3) - ry.v) * (1 - Math.exp(-dt * 22));
      ry.x = x;
      moving = 1;
    } else if (!waiting) {
      moving += turn(reducedMotion.matches ? 0 : base + aim.ry + peek + (sway ? 6 * Math.sin(time * 0.47) : 0), dt);
    }
    // the light sweeps over the card as it turns
    moving += spring(gl, clamp(aim.gl + ry.v / 900, -0.4, 1.4), 8, dt);
    apply();
    raf = moving > 0.004 || idle() ? requestAnimationFrame(frame) : 0;
    if (!raf) last = 0;
  }
  const kick = () => { if (!raf) raf = requestAnimationFrame(frame); };

  function settle(to) {
    base = to;
    const f = flipped();
    if (label) label.textContent = f ? "Turn to the front" : "Turn it over";
    front.inert = f;
    back.inert = !f;
    card.classList.toggle("is-flipped", f);
    kick();
  }
  // Turn on in the direction it is already leaning, so a flip never doubles back.
  function flip() {
    waiting = false;
    peek = 0;
    const dir = aim.ry < -1 ? -1 : 1;
    if (reducedMotion.matches) return settle(base ? 0 : 180);
    ry.v += dir * 420;
    settle(base + dir * 180);
  }

  // Tilt: a mouse or pen over the card. The light sits where a lamp above the visitor would catch it.
  function lean(e) {
    if (e.pointerType === "touch" || reducedMotion.matches) return;
    const r = card.getBoundingClientRect();
    const px = clamp((e.clientX - r.left) / r.width, 0, 1), py = clamp((e.clientY - r.top) / r.height, 0, 1);
    hover = true;
    aim.ry = (px - 0.5) * 2 * TILT_Y;
    aim.rx = -(py - 0.5) * 2 * TILT_X;
    aim.gl = 1 - px;
    kick();
  }
  const rest = () => { hover = false; aim.ry = aim.rx = 0; aim.gl = 0.62; kick(); };

  card.addEventListener("pointerdown", (e) => {
    if (e.button || !e.isPrimary) return;
    waiting = false;
    dragged = false;
    grab = { id: e.pointerId, x0: e.clientX, x: e.clientX, y0: e.clientY, ry: ry.x, k: 200 / Math.max(200, card.offsetWidth), link: !!e.target.closest("a"), held: false };
    if (reducedMotion.matches) return;
    kick();
  });
  window.addEventListener("pointermove", (e) => {
    if (!grab || e.pointerId !== grab.id || reducedMotion.matches) return;
    if (!grab.held) {
      if (Math.abs(e.clientX - grab.x0) < TAP) return;
      grab.held = dragged = true; // it has left the tap: from here the card is in hand
      grab.x0 = e.clientX;
      grab.ry = ry.x;
      card.classList.add("is-held");
    }
    grab.x = e.clientX;
  }, { passive: true });
  const release = (e) => {
    if (!grab || e.pointerId !== grab.id) return;
    const g = grab;
    grab = null;
    card.classList.remove("is-held");
    if (g.held) {
      setTimeout(() => { dragged = false; }, 60); // let go outside the card, no click follows to clear it
      // on to the face its momentum would carry it to, a full turn at most
      const to = Math.round((ry.x + clamp(ry.v, -1400, 1400) * 0.2) / 180) * 180;
      ry.v = clamp(ry.v, -1400, 1400);
      settle(clamp(to, base - 360, base + 360));
    } else if (e.type === "pointerup" && !g.link && Math.hypot(e.clientX - g.x0, e.clientY - g.y0) < TAP) {
      flip();
    }
    kick();
  };
  window.addEventListener("pointerup", release);
  window.addEventListener("pointercancel", release);
  // a drag that starts on a link is a drag, not a click
  card.addEventListener("click", (e) => { if (dragged) { e.preventDefault(); dragged = false; } }, true);
  card.addEventListener("dragstart", (e) => e.preventDefault());
  card.addEventListener("pointermove", lean);
  card.addEventListener("pointerleave", rest);

  // The button: pointing at it (or focusing it) lifts the card's edge, so what it does shows before it is pressed.
  const hint = (on) => () => { peek = on && !reducedMotion.matches ? 26 : 0; kick(); };
  btn?.addEventListener("pointerenter", (e) => { if (e.pointerType !== "touch") hint(true)(); });
  btn?.addEventListener("pointerleave", hint(false));
  btn?.addEventListener("focus", () => { if (btn.matches(":focus-visible")) hint(true)(); });
  btn?.addEventListener("blur", hint(false));
  btn?.addEventListener("click", flip);

  reducedMotion.addEventListener("change", () => {
    waiting = false;
    peek = 0;
    grab = null;
    base = flipped() ? 180 : 0;
    Object.assign(ry, { x: reducedMotion.matches ? 0 : base, v: 0 });
    Object.assign(rx, { x: 0, v: 0 });
    rest();
  });
  document.addEventListener("themechange", () => { apply(); kick(); });
  document.addEventListener("motionchange", () => { if (!motionOn()) waiting = false; kick(); });
  document.addEventListener("visibilitychange", kick);
  new ResizeObserver(() => { print?.measure(); apply(); }).observe(card);

  settle(0);
  apply();

  const flat = () => { print = null; card.classList.add("is-flat"); };
  async function load() {
    try {
      const { printCard } = await import(card.dataset.src);
      print = printCard(card, {
        plate: card.dataset.plate,
        onFail: flat,
        onReady() {
          // Not on screen yet: wait with the back up, and turn round on arrival.
          if (!seen && idleSoon()) { waiting = true; ry.x = base - 180; ry.v = 0; }
          document.fonts?.ready.then(() => { print?.measure(); apply(); });
          apply();
          card.classList.add("is-printed");
        },
      });
      if (!print) flat();
    } catch (err) {
      console.warn(err);
      flat();
    }
  }
  const idleSoon = () => motionOn() && !reducedMotion.matches;
  // Near: fetch the print. On screen: turn round, then sway for as long as it stays there.
  new IntersectionObserver(([e], io) => { if (e.isIntersecting) { io.disconnect(); load(); } }, { rootMargin: "100% 0px" }).observe(card);
  new IntersectionObserver((list) => {
    const e = list.at(-1);
    if (e.intersectionRatio >= 0.4 && waiting) { waiting = false; ry.v = 260; }
    seen = e.isIntersecting;
    if (seen) kick();
  }, { threshold: [0, 0.4] }).observe(card);
}

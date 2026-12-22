// The scene: one WebGL2 canvas behind the home page, printing views (windows.js) with the press (press.js): the landing
// and the windows between the chapters, each in its own frame.
//
// The canvas scrolls with the page. The container is a viewport-sized box with an overscan band above and below (its
// negative margin-top, from CSS); every frame moves it to the current scroll position and draws the frames for that
// position. Between two frames the browser scrolls it with the rest of the page (on its compositor, often a frame
// or two ahead of script), so the frames stay locked to the page instead of trailing it, and the overscan keeps a
// fast flick from uncovering an edge. It never reaches past the end of the page, which would make the page longer.
//
//   const scene = mount(container, { plate, intro, reduced, views, visible, onFrame, onIntroEnd, onReady, onFail,
//                                    onQuality });
//   scene.setScroll(progress)  the page has scrolled (in viewport heights): the frames follow the live scroll
//                              position (read, never changed), and past a few pixels the intro skips to its end
//   scene.pause() / resume()   stop on a composed still frame (an intro jumps to its end) / run again
//   scene.restyle()            re-read the theme from CSS, after a theme change
//   scene.destroy()            release the context, listeners and canvas
// mount() returns null where WebGL2 is missing or only rendered in software (SwiftShader, llvmpipe: there every frame
// stalls the main thread while the compositor reads the canvas back); onFail() reports a later failure (shaders, the
// portrait's plate, a lost context). In all these cases the page keeps its CSS stills.
//
// opts.views(env) runs every frame; env: { it, ft, H, top, vh, sy, theme, ptr }: the two clocks, the canvas height and
// its top (page px), the viewport height and scroll position the frame is drawn for, and the pointer ({ x, y } in
// viewport px, on: 0..1). It returns what to print, in canvas CSS px, y down: { frame, clip: { x, y, w, h }, text,
// ...the press's own settings }. opts.visible(margin) says whether any view is on screen or within margin CSS px of it.
//
// Time: two clocks. The intro clock (it) brings the plates into register; it runs on real time (a slow device still
// plays the intro in about T seconds; a stall of more than 0.25 s holds it). The flow clock (ft) drives the lines; it
// only ever moves forward, by at most 50 ms a frame.
// - Intro (opts.intro): T seconds from the first rendered frame. A deliberate input skips it (fast-forward in 0.42 s
//   to the end): a key other than a lone modifier, a press, a wheel, a touch, or a scroll. Pointer moves do not.
//   opts.onIntroEnd(reason) reports its end: "played", "skipped" or "stopped" (motion was turned off).
// - Motion off (opts.reduced: .matches and "change" events, e.g. the site-wide motion preference, or the browser's
//   prefers-reduced-motion by default): no intro, no loop and no pointer: one composed still frame, redrawn as the
//   page scrolls (a picture moving with the page, not an animation) or the theme changes.
// - It renders only while a frame is on screen and the tab is visible.
// - Adaptive quality, judged on frame intervals and kept for the session (sessionStorage "press-quality"): level 0 is
//   full (pixel ratio up to 2, at most MAX_PIXELS over the viewport's share of the canvas; the overscan comes on top
//   at the same density), the next ones draw fewer pixels (SCALE), and STILL is a still frame. A level already stored
//   for the session is kept, and also lets a software renderer run (for screenshots and measurements).
import { createPress, isSoftware, loadPlate } from "./press.js";
import { clamp, mix, easeOutCubic } from "./math.js";
import { spring } from "../util.js";

export const T = 3; // the intro, seconds
const REST = T + 0.6; // where a scene without an intro starts, and every still: in register, before the first slip
const QUALITY_KEY = "press-quality"; // not the old scene's "scene-quality": its levels meant something else
const MAX_PIXELS = 2560 * 1600;
const RATIO = [2, 1.5, 1, 1, 1, 1]; // the highest pixel ratio of a level,
const SCALE = [1, 1, 1, 0.75, 0.6, 0.45]; // and its render scale on top
export const STILL = RATIO.length;
// Frames are judged after WARMUP (they carry compiles and uploads): in windows of 4 for the first 8, then of 20.
// A window whose median interval is over SLOW_MS steps down. A 30 fps power-saving cap (33 ms) never does; stalls over
// 1 s are ignored.
const WARMUP = 2, SLOW_MS = 45;
const SKIP_MS = 420;
const FLOW_START = 30;
const MODIFIERS = new Set(["Shift", "Control", "Alt", "Meta", "CapsLock", "Fn", "OS"]);

const store = (fn) => { try { return fn(sessionStorage); } catch { return null; } };
// User Timing marks ("scene:ready", "scene:first-frame", "scene:intro-end:played", ...), for measurements.
const mark = (name) => { try { performance.mark("scene:" + name); } catch { /* no User Timing */ } };

export function mount(container, opts = {}) {
  const canvas = document.createElement("canvas");
  canvas.setAttribute("aria-hidden", "true");
  const gl = canvas.getContext("webgl2", {
    alpha: false, antialias: false, depth: false, stencil: false, preserveDrawingBuffer: false, powerPreference: "high-performance",
  });
  if (!gl) return null;
  const stored = store((s) => s.getItem(QUALITY_KEY));
  if (stored === null && isSoftware(gl)) {
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    return null;
  }

  const reduced = opts.reduced || window.matchMedia("(prefers-reduced-motion: reduce)");
  let press = createPress(gl), plate = null;
  let ready = false, failed = false, destroyed = false, appended = false;
  let level = clamp(Math.round(+stored || 0), 0, STILL);
  let paused = false;
  // W x H: the canvas (device px); dpr: device px per CSS px
  let W = 1, H = 1, dpr = 1, cssH = 1;
  // the overscan above and below the viewport (CSS px), the viewport height it surrounds, the page's height, and the
  // container's current offset (it sits at -over; shift moves it down to the canvas's top)
  let over = 0, vh = 1, pageH = 0, shift = null;
  let raf = 0, last = 0, seeking = false, emptyShown = false;
  let flowT = FLOW_START;
  let introT = opts.intro && !reduced.matches ? 0 : REST;
  let skip = null, skipped = false; // { from, at } while the intro fast-forwards; whether it was skipped
  let introOpen = introT < T; // the intro has not yet been reported as ended
  const ptr = { x: { x: 0, v: 0 }, y: { x: 0, v: 0 }, on: { x: 0, v: 0 }, tx: 0, ty: 0, ton: 0 };
  let theme = "dark", lastViews = [];
  const stats = { frames: 0, js: [], level };
  const listeners = [];
  const on = (t, ev, fn, o) => { t.addEventListener(ev, fn, o); listeners.push([t, ev, fn, o]); };
  const introRunning = () => introT < T;

  function restyle() {
    theme = getComputedStyle(container).getPropertyValue("--scene-ink").trim() === "ink" ? "light" : "dark";
  }

  function resize() {
    const r = container.getBoundingClientRect();
    over = Math.max(0, -parseFloat(getComputedStyle(container).marginTop) || 0);
    vh = Math.max(1, r.height - 2 * over);
    pageH = document.body.offsetHeight;
    const l = Math.min(level, STILL - 1);
    // the pixel budget is for the viewport's share: the overscan comes on top, at the same density
    const d = Math.min(RATIO[l], window.devicePixelRatio || 1, Math.sqrt(MAX_PIXELS / Math.max(1, r.width * vh))) * SCALE[l];
    const w = Math.max(1, Math.round(r.width * d)), h = Math.max(1, Math.round(r.height * d));
    cssH = Math.max(1, r.height);
    if (w === W && h === H) return false;
    W = w; H = h; dpr = W / Math.max(1, r.width);
    canvas.width = W;
    canvas.height = H;
    return true;
  }

  // The canvas's top (page px) for scroll position sy: the viewport in the middle of it, without passing the end of
  // the page. The container follows, in the same frame as the draw.
  function anchor(sy) {
    const top = Math.max(-over, Math.min(sy - over, pageH - cssH));
    const y = Math.round((top + over) * 100) / 100;
    if (y !== shift) {
      shift = y;
      container.style.transform = `translate3d(0,${y}px,0)`;
    }
    return y - over;
  }

  // One frame at the current clocks.
  function frame() {
    const sy = window.scrollY, top = anchor(sy);
    const list = opts.views({ it: introT, ft: flowT, H: cssH, top, vh, sy, theme, ptr: { x: ptr.x.x, y: ptr.y.x, on: ptr.on.x } });
    // CSS px, y down, to device px, y up
    const box = (b) => [b.x * dpr, H - (b.y + b.h) * dpr, b.w * dpr, b.h * dpr];
    press.begin(theme, W, H);
    for (const v of list) {
      const text = v.text?.map((t) => ({
        box: [(t.x + t.w / 2) * dpr, H - (t.y + t.h / 2) * dpr, Math.max(1, t.w / 2 - 6) * dpr, Math.max(1, t.h / 2 - 6) * dpr],
        keep: t.keep, fall: [t.fall[0] * dpr, t.fall[1] * dpr],
      }));
      press.print({ ...v, box: box(v.frame), clip: box(v.clip), text }, W, H);
    }
    lastViews = list.map((v) => ({ id: v.id, off: v.off }));
    return { it: introT, T };
  }

  function draw() {
    if (!ready || destroyed) return 0;
    const t0 = performance.now();
    const info = frame();
    if (!appended) {
      appended = true;
      container.append(canvas);
      mark(introRunning() ? "first-frame:intro" : "first-frame");
      // one frame later the canvas is on screen with its first frame: CSS crossfades it in from there
      requestAnimationFrame(() => { if (!destroyed && !failed) container.classList.add("is-shown"); });
    }
    opts.onFrame?.(info);
    const js = performance.now() - t0;
    stats.frames++;
    stats.js.push(js);
    if (stats.js.length > 600) stats.js.shift();
    return js;
  }

  function endIntro(reason) {
    if (!introOpen) return;
    introOpen = false;
    mark("intro-end:" + reason);
    opts.onIntroEnd?.(reason);
  }
  // The settled state: no intro, springs at their targets.
  function settle() {
    if (introRunning()) endIntro("stopped");
    introT = REST;
    if (reduced.matches) ptr.ton = 0;
    skip = null;
    for (const [s, t] of [[ptr.x, ptr.tx], [ptr.y, ptr.ty], [ptr.on, ptr.ton]]) { s.x = t; s.v = 0; }
  }
  // A still frame (motion off, paused, the still level, or a repaint while not running).
  function still() {
    if (!ready || destroyed) return;
    settle();
    draw();
  }

  const running = () => ready && !destroyed && !seeking && !paused && !reduced.matches && level < STILL;
  const visible = () => (opts.visible ? opts.visible(over) : true);
  const canRun = () => running() && !document.hidden && visible();

  // Adaptive quality, on frame intervals.
  const intervals = [];
  let judged = 0;
  function judge(interval) {
    if (level >= STILL - 1 || judged++ < WARMUP || interval > 1000) return;
    intervals.push(interval);
    if (intervals.length < (judged <= WARMUP + 8 ? 4 : 20)) return;
    const med = intervals.slice().sort((a, b) => a - b)[intervals.length >> 1];
    intervals.length = 0;
    if (med <= SLOW_MS) return;
    // a pixel ratio the screen does not have is no step down
    let l = level + 1;
    while (l < STILL - 1 && SCALE[l] === 1 && RATIO[l] >= (window.devicePixelRatio || 1)) l++;
    if (med > 120) l++;
    level = Math.min(STILL - 1, l);
    stats.level = level;
    store((s) => s.setItem(QUALITY_KEY, String(level)));
    mark(`quality:${level}:${Math.round(med)}ms`);
    resize();
    opts.onQuality?.(level);
  }

  function introClock(dt) {
    if (skip) {
      const k = easeOutCubic((performance.now() - skip.at) / SKIP_MS);
      introT = mix(skip.from, T, k);
      if (k >= 1) skip = null;
    } else {
      introT += dt;
    }
    if (introOpen && introT >= T) endIntro(skipped ? "skipped" : "played");
  }

  function tick(now) {
    raf = 0;
    if (!canRun()) {
      last = 0;
      // nothing on screen: one empty frame, so no stale frame is left where the page has moved on
      if (running() && !document.hidden && !emptyShown) { emptyShown = true; draw(); }
      return;
    }
    emptyShown = false;
    const interval = last ? now - last : 0;
    const rdt = last ? Math.min(0.25, interval / 1000) : 1 / 60;
    last = now;
    introClock(rdt);
    flowT += Math.min(0.05, rdt);
    spring(ptr.x, ptr.tx, 9, rdt);
    spring(ptr.y, ptr.ty, 9, rdt);
    spring(ptr.on, ptr.ton, 3.5, rdt);
    draw();
    if (interval) judge(interval);
    if (canRun()) raf = requestAnimationFrame(tick);
  }
  const kick = () => {
    if (!raf && ready && running() && !document.hidden) raf = requestAnimationFrame(tick);
  };
  const stop = () => {
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
    last = 0;
  };
  // Not running: show the right still; running: make sure the loop is on.
  const refresh = () => (running() ? kick() : still());
  // Static frames follow the page while it scrolls, one per animation frame.
  let stillRaf = 0;
  const stillSoon = () => { if (!stillRaf) stillRaf = requestAnimationFrame(() => { stillRaf = 0; still(); }); };

  const skipIntro = () => {
    if (introRunning() && !skip) { skip = { from: introT, at: performance.now() }; skipped = true; mark("intro-skip"); }
  };

  // Boot: poll the shader once a frame until it is ready, then wait for the portrait's plate.
  let pollRaf = 0;
  function boot() {
    pollRaf = 0;
    if (destroyed) return;
    const st = press.poll();
    if (st === "pending") { pollRaf = requestAnimationFrame(boot); return; }
    if (st === "failed") { fail("shaders"); return; }
    if (!plate) {
      loadPlate(opts.plate).then((img) => { plate = img; boot(); }, () => { if (!destroyed) fail("plate"); });
      return;
    }
    press.ink(plate);
    ready = true;
    mark("ready");
    restyle();
    resize();
    container.classList.add("is-live");
    if (appended) container.classList.add("is-shown"); // a lost context is back
    opts.onQuality?.(level);
    // The first frame now, even while the tab is hidden: the intro clock only runs while frames render, so the
    // intro waits rather than being marked as played.
    if (running()) { draw(); kick(); } else still();
    opts.onReady?.();
  }
  function fail(why) {
    failed = true;
    ready = false;
    stop();
    container.classList.remove("is-live", "is-shown");
    opts.onFail?.(why);
  }
  restyle();
  boot();

  // Input: skip on a deliberate input, from the next frame on (so the click that started the page does not).
  const skipOn = (e) => { if (e.type !== "keydown" || !MODIFIERS.has(e.key)) skipIntro(); };
  const arm = requestAnimationFrame(() => {
    if (destroyed) return;
    for (const ev of ["keydown", "pointerdown", "wheel", "touchstart"]) on(window, ev, skipOn, { passive: true });
  });
  // The pointer (mouse, pen) or a touch pulls the plates apart. It starts where it enters, not where it last left.
  const aim = (x, y) => {
    if (reduced.matches) return;
    if (ptr.on.x < 0.02) { ptr.x.x = x; ptr.y.x = y; ptr.x.v = ptr.y.v = 0; }
    ptr.tx = x;
    ptr.ty = y;
    ptr.ton = 1;
    kick();
  };
  const rest = () => { ptr.ton = 0; kick(); };
  on(window, "pointermove", (e) => { if (e.pointerType !== "touch") aim(e.clientX, e.clientY); }, { passive: true });
  on(window, "touchmove", (e) => { const t = e.touches[0]; if (t) aim(t.clientX, t.clientY); }, { passive: true });
  for (const ev of ["touchend", "touchcancel"]) on(window, ev, rest, { passive: true });
  on(document.documentElement, "pointerleave", rest);
  on(document, "visibilitychange", () => (document.hidden ? stop() : kick()));
  const onReduce = () => (reduced.matches ? (stop(), still()) : kick());
  reduced.addEventListener("change", onReduce);
  let rt = 0;
  // the container's size (the canvas) and the page's (where the canvas must stop)
  const ro = new ResizeObserver(() => {
    clearTimeout(rt);
    rt = setTimeout(() => {
      if (!ready) return;
      const was = pageH;
      if (!resize() && pageH === was) return;
      if (!running()) still();
      else if (!raf) { draw(); kick(); }
    }, 60);
  });
  ro.observe(container);
  ro.observe(document.body);
  on(canvas, "webglcontextlost", (e) => { e.preventDefault(); fail("context lost"); });
  on(canvas, "webglcontextrestored", () => {
    if (destroyed) return;
    press = createPress(gl);
    failed = false;
    boot();
  });

  return {
    setScroll(progress) {
      if ((+progress || 0) * window.innerHeight > 8) skipIntro();
      if (running()) kick(); else if (ready) stillSoon();
    },
    pause() { paused = true; stop(); still(); },
    resume() { paused = false; refresh(); },
    restyle() {
      restyle();
      if (!raf) still();
    },
    destroy() {
      destroyed = true;
      stop();
      cancelAnimationFrame(pollRaf);
      cancelAnimationFrame(arm);
      cancelAnimationFrame(stillRaf);
      clearTimeout(rt);
      for (const [t, ev, fn, o] of listeners) t.removeEventListener(ev, fn, o);
      reduced.removeEventListener("change", onReduce);
      ro.disconnect();
      press.dispose();
      gl.getExtension("WEBGL_lose_context")?.loseContext();
      canvas.remove();
      container.classList.remove("is-live", "is-shown");
    },
    get failed() { return failed; },
    get level() { return level; },
    // Deterministic captures (stills, design reviews): the frame at intro time t (s), with the pointer (viewport px)
    // given, and the loop stopped until live(). Real-time measurements never use it.
    seek(t, o = {}) {
      if (!ready) return false;
      stop();
      seeking = true;
      introT = Math.max(0, t);
      flowT = FLOW_START + t;
      skip = null;
      const p = o.ptr || [0, 0];
      ptr.x.x = ptr.tx = p[0]; ptr.y.x = ptr.ty = p[1]; ptr.on.x = ptr.ton = o.ptr ? 1 : 0;
      ptr.x.v = ptr.y.v = ptr.on.v = 0;
      resize();
      draw();
      return true;
    },
    live() { seeking = false; kick(); },
    // Read-only state for measurements: the clocks, the quality level, the frame count and what each view shows.
    clock: () => ({ introT, flowT, introRunning: introRunning(), level, frames: stats.frames, views: lastViews }),
    stats: () => ({ ...stats, level, js: stats.js.slice(), size: [W, H] }),
  };
}

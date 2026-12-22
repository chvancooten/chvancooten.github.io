// The business card's print (../card.js moves the card): the press (press.js) inks the face that is turned to the
// visitor. How far the card is turned is how far the plates are out of register, so the card prints itself as it comes
// round to face you: edge-on red and blue are apart, facing they are one purple picture. The front is the
// portrait, the back a rosette of rings.
//
//   const print = printCard(card, { plate, onReady, onFail });
//   print?.draw({ side, turn, tip, time, light })
// side: "front" or "back"; turn and tip: how far that face is turned away from the visitor (degrees, about the upright
// and the level axis); time: seconds, for the slow flow of the lines; light: where the light falls, 0..1 across.
// printCard() returns null without WebGL2 or with a software renderer (see index.js); onFail() reports a later
// failure. Then the card keeps its stills (CSS, .is-flat). One WebGL canvas is shared by both faces and copied into a 2D
// canvas on each: only one of them ever shows.
import { createPress, isSoftware, loadPlate } from "./press.js";
import { smooth, mix } from "./math.js";

const STOCK = { dark: [0.028, 0.027, 0.03], light: [0, 0.006, 0.03] }; // the card's stock, a shade off the page
const rad = Math.PI / 180;

export function printCard(card, { plate, onReady, onFail }) {
  const sheet = document.createElement("canvas");
  const gl = sheet.getContext("webgl2", { alpha: false, antialias: false, depth: false, stencil: false });
  if (!gl) return null;
  let forced = null;
  try { forced = sessionStorage.getItem("press-quality"); } catch { /* no storage */ }
  if (forced === null && isSoftware(gl)) {
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    return null;
  }
  const faces = Object.fromEntries(["front", "back"].map((side) => {
    const face = card.querySelector(`.card3d__${side}`), canvas = document.createElement("canvas");
    face.querySelector(".card3d__surface").append(canvas);
    return [side, { face, canvas, ctx: canvas.getContext("2d", { alpha: false }), text: [] }];
  }));
  const press = createPress(gl);
  let ready = false, dead = false, w = 1, h = 1;

  function fail() {
    if (dead) return;
    dead = true;
    for (const f of Object.values(faces)) f.canvas.remove();
    onFail?.();
  }
  // The lines stay clear of the text: the boxes of the elements marked data-clear, in the face's own layout px.
  function measure() {
    w = card.offsetWidth;
    h = Math.round(w / 1.75);
    for (const f of Object.values(faces)) {
      f.text = [...f.face.querySelectorAll("[data-clear]")].filter((el) => el.offsetWidth).map((el) => {
        let x = 0, y = 0;
        for (let e = el; e && e !== f.face; e = e.offsetParent) { x += e.offsetLeft; y += e.offsetTop; }
        return { x, y, w: el.offsetWidth, h: el.offsetHeight };
      });
    }
  }
  function boot() {
    if (dead) return;
    const st = press.poll();
    if (st === "pending") return void requestAnimationFrame(boot);
    if (st === "failed") return fail();
    loadPlate(plate).then((img) => {
      if (dead) return;
      press.ink(img);
      measure();
      ready = true;
      onReady?.();
    }, fail);
  }
  sheet.addEventListener("webglcontextlost", fail);
  boot();

  return {
    measure,
    draw({ side, turn, tip, time, light }) {
      if (!ready || dead || !w) return;
      const f = faces[side], front = side === "front";
      const theme = document.documentElement.dataset.theme === "light" ? "light" : "dark";
      const d = Math.min(2.5, Math.max(1.5, window.devicePixelRatio || 1)), W = Math.round(w * d), H = Math.round(h * d);
      if (sheet.width !== W || sheet.height !== H) { sheet.width = W; sheet.height = H; }
      if (f.canvas.width !== W || f.canvas.height !== H) { f.canvas.width = W; f.canvas.height = H; }
      const s = Math.sin(turn * rad), away = Math.abs(s);
      const dx = Math.sign(s) * away ** 1.7 * 0.34, dy = Math.sin(tip * rad) * 0.05;
      const reg = 1 - smooth(0.05, 0.7, away);
      const box = [0, 0, W, H];
      press.begin(theme, W, H, STOCK[theme]);
      press.print({
        box, clip: box, time, off: [dx, dy, -dx, -dy],
        ...(front
          ? { face: true, drift: [0.35, 0.12], at: [0.44, -0.1], zoom: 1.24, pitch: 64, ang: [0.16, mix(-0.1, 0.16, reg)] }
          : { ring: true, drift: [0.12, 0], centre: [0.18, 0.03], pitch: 36 }),
        exposure: theme === "light" ? 1.2 : 1.05,
        foil: [(light - 0.5) * 2.6, 0, 1],
        text: f.text.map((t) => ({ box: [(t.x + t.w / 2) * d, H - (t.y + t.h / 2) * d, Math.max(1, t.w / 2 - 4) * d, Math.max(1, t.h / 2 - 4) * d], keep: 0.02, fall: [130 * d, 84 * d] })),
      }, W, H);
      f.ctx.drawImage(sheet, 0, 0);
    },
  };
}

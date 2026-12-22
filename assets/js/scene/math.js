// Small maths shared by the scene, the card and the title bar's dock.
export const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
export const mix = (a, b, t) => a + (b - a) * t;
export const smooth = (a, b, x) => {
  const t = clamp((x - a) / (b - a));
  return t * t * (3 - 2 * t);
};
export const easeOutCubic = (t) => 1 - (1 - clamp(t)) ** 3;
export const easeOutExpo = (t) => (t >= 1 ? 1 : 1 - 2 ** (-10 * clamp(t)));
export const easeInOutCubic = (t) => { const x = clamp(t); return x < 0.5 ? 4 * x ** 3 : 1 - (2 - 2 * x) ** 3 / 2; };

// The scene's runtime, as one chunk: the landing script (hero.js) imports it after the page has painted, and the
// business card (../card.js) when it comes near, so neither delays the first paint.
export { mount, STILL } from "./index.js";
export { createWindows } from "./windows.js";
export { printCard } from "./card.js";

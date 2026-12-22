// The press: one fragment shader that prints a picture from two plates, one red and one blue, for the scene (index.js)
// and the business card (card.js).
//
// Each plate engraves the picture in lines, the way banknotes are: the lines follow a relief (the portrait's tone, or
// a slow sea where there is no portrait) and swell with the light. Each carries mostly the light from its own side and
// can be out of place (uOff) and wander a little on its own (uDrift: the ground, the portrait). Where both print, the ink is purple, so in register the two add up to one purple
// picture. The plates give amounts of red and blue ink; their ratio picks the hue and their sum the level on Flexoki's
// ramps (RAMP), so nothing here can be any other colour. On dark, ink is light on black; on light, ink on paper.
//
// The portrait is static/scene/plate.webp (scripts/make_plate.py): its tone on the left, its outline top right.
const hex = (h) => [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255);

// Flexoki's 950 to 100 ramps, with a few steps between, from the page colour up. The palest reds lean to pink instead
// of Flexoki's peach, so light red never drifts to orange.
const RAMP = {
  dark: {
    at: [0, 0.09, 0.2, 0.36, 0.56, 0.76, 0.9, 1],
    red: "100f0f 251213 431719 74201f b23030 d94a44 e96a68 f39693",
    purple: "100f0f 1a1625 281c3f 42297a 6a46b8 8b74d6 a99ae2 cfc5f0",
    blue: "100f0f 101a26 122740 16406f 205ea6 4385be 66a0c8 a4cbe4",
  },
  light: {
    at: [0, 0.1, 0.22, 0.38, 0.56, 0.76, 0.9, 1],
    red: "fffcf0 ffdcd6 f8aca6 e87470 d14d41 af3029 8a2420 5a1a18",
    purple: "fffcf0 e8deee c9bce4 a391d4 7f69c2 5e409d 4a317e 31234e",
    blue: "fffcf0 d2e4ec a0c8df 6aa3cb 3f80ba 205ea6 194a84 133051",
  },
};
export const PAPER = { dark: hex("100f0f"), light: hex("fffcf0") }; // --bg

const lin = (c) => c.map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
const enc = (c) => c.map((v) => { const x = Math.min(1, Math.max(0, v)); return x <= 0.0031308 ? x * 12.92 : 1.055 * x ** (1 / 2.4) - 0.055; });
const mul = (m, [a, b, c]) => m.map((r) => r[0] * a + r[1] * b + r[2] * c);
const toLab = (c) => mul([[0.2104542553, 0.793617785, -0.0040720468], [1.9779984951, -2.428592205, 0.4505937099], [0.0259040371, 0.7827717662, -0.808675766]],
  mul([[0.4122214708, 0.5363325363, 0.0514459929], [0.2119034982, 0.6806995451, 0.1073969566], [0.0883024619, 0.2817188376, 0.6299787005]], c).map(Math.cbrt));
const fromLab = (c) => mul([[4.0767416621, -3.3077115913, 0.2309699292], [-1.2684380046, 2.6097574011, -0.3413193965], [-0.0041960863, -0.7034186147, 1.707614701]],
  mul([[1, 0.3963377774, 0.2158037573], [1, -0.1055613458, -0.0638541728], [1, -0.0894841775, -1.291485548]], c).map((v) => v ** 3));

// A theme's ramps as pixels: across, the hue (red, purple, blue); up, the level. Mixed in OKLab.
const RW = 32, RH = 128;
function rampPixels(theme) {
  const { at, ...inks } = RAMP[theme];
  const lab = ["red", "purple", "blue"].map((k) => inks[k].split(" ").map((h) => toLab(lin(hex(h)))));
  const out = new Uint8Array(RW * RH * 4);
  const lerp = (a, b, k) => a.map((v, i) => v + (b[i] - v) * k);
  for (let y = 0; y < RH; y++) {
    const l = y / (RH - 1);
    let i = 0;
    while (i < at.length - 2 && l > at[i + 1]) i++;
    const c = lab.map((stops) => lerp(stops[i], stops[i + 1], Math.min(1, (l - at[i]) / (at[i + 1] - at[i]))));
    for (let x = 0; x < RW; x++) {
      const m = (x / (RW - 1)) * 2, j = m < 1 ? 0 : 1, k = m - j;
      out.set([...enc(fromLab(lerp(c[j], c[j + 1], k * k * (3 - 2 * k)))).map((v) => Math.round(v * 255)), 255], (y * RW + x) * 4);
    }
  }
  return out;
}

export const BOXES = 10; // text boxes the picture keeps clear of
const VS = `#version 300 es
void main(){vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);gl_Position=vec4(p*2.-1.,0,1);}`;
const FS = `#version 300 es
precision highp float;precision highp sampler2D;
out vec4 o;
uniform sampler2D uPlate,uRamp;
uniform vec4 uBox,uClip,uOff,uEdge,uText[${BOXES}];
uniform vec3 uFall[${BOXES}],uVeil,uStock,uFoil;
uniform vec2 uAt,uAng,uCentre;
uniform vec2 uDrift;uniform float uZoom,uTime,uLight,uPitch,uGate,uFace,uRing,uExp,uSeed;
float S(float a,float b,float x){return smoothstep(a,b,x);}
float S5(float a,float b,float x){x=clamp((x-a)/(b-a),0.,1.);return x*x*x*(x*(x*6.-15.)+10.);}
float hash(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
// The portrait at q: its tone, the same tone smoothed (for the relief), and how much of this point is him.
vec3 portrait(vec2 q){
  vec2 t=(q-uAt)/uZoom;t.x/=.92593;t+=.5;
  if(uFace<.5||t.x<0.||t.x>1.||t.y<0.||t.y>1.)return vec3(0);
  vec2 u=vec2(min(t.x,.985)*.8,1.-t.y);
  float m=texture(uPlate,vec2(.8025+clamp(t.x,.02,.98)*.195,clamp((1.-t.y)*.25,.003,.247))).r;
  return vec3(texture(uPlate,u).r,textureLod(uPlate,u,2.).r,S(.35,.8,m)*S(0.,.14,t.y));
}
// The relief where there is no portrait: long swells that lean the lines.
float sea(vec2 q,float s){return .5+.5*sin(q.x*3.1+1.3*sin(q.y*2.3+uTime*.21+s)+uTime*.27)*cos(q.y*2.7-uTime*.19+1.1*sin(q.x*1.7-uTime*.13+s));}
// How much one plate prints at q. side: -1 red, lit from the left; 1 blue, lit from the right.
float plate(vec2 q,float side,float ang){
  vec3 p=portrait(q);float fig=p.z,way=side*mix(uDrift.x,uDrift.y,fig),h=mix(sea(q,way*1.7),p.y,fig);
  float c=cos(ang),s=sin(ang);vec2 r=vec2(c*q.x+s*q.y,-s*q.x+c*q.y);
  float across=mix(r.y,length((q-uCentre)*vec2(.55,1.)),uRing);
  float ph=across*uPitch+h*2.3*(.55+.45*fig)+.35*sin(r.x*2.2+uTime*.3+way)-uTime*.4; // the lines run on through the picture
  float own=mix(1.,S(-.62,.52,side*(q.x-uAt.x-.02)/(uZoom*.3)+.25),.62);
  float back=mix(.10,.42,h*h)*mix(1.,.2,uFace*S(uZoom*.85,uZoom*.2,length((q-uAt)*vec2(1.,.8))));
  float t=uLight>.5?mix(back*.8,pow(1.-p.x,1.25)*.98,fig):mix(back,pow(p.x,1.05)*.9,fig);
  t*=mix(1.,own,fig);
  float w=clamp(t,0.,uLight>.5?.94:.8),aa=min(.9,uPitch/uBox.w*3.4),d=abs(fract(ph)-.5)*2.;
  return S(w+aa,w-aa,d)*S(.015,.07,t)*(.42+.75*t);
}
void main(){
  vec2 uv=(gl_FragCoord.xy-uBox.xy)/uBox.zw,q=(uv-.5)*vec2(uBox.z/uBox.w,1.);
  vec2 ink=vec2(plate(q-uOff.xy,-1.,uAng.x),plate(q-uOff.zw,1.,uAng.y))*1.25*uExp;
  ink*=S(0.,.5,uGate*2.4-abs(q.x-uAt.x)*.9);
  // The picture thins out toward the frame's edges, to one side, and around the text: less ink, never a scrim.
  float cy=(gl_FragCoord.y-uClip.y)/uClip.w,keep=mix(uVeil.x,1.,S5(uVeil.y,uVeil.z,uv.x));
  keep*=S5(0.,max(uEdge.x,1e-4),cy)*S5(0.,max(uEdge.y,1e-4),1.-cy);
  for(int i=0;i<${BOXES};i++){
    if(uText[i].z<=0.)continue;
    vec2 d=max(abs(gl_FragCoord.xy-uText[i].xy)-uText[i].zw,0.)/uFall[i].yz;
    keep*=mix(uFall[i].x,1.,S5(0.,1.,length(d)));
  }
  // Foil: a soft bar of light across the print (the card), brightest where it crosses a line.
  float f=uFoil.z>0.?uFoil.z*exp(-pow(dot(q-uFoil.xy,vec2(.86,.5))/.24,2.)):0.;
  ink*=keep*(uLight>.5?1.-.45*f:1.+1.1*f);
  float sum=ink.x+ink.y,m=ink.y/max(sum,1e-5)*2.-1.;
  m=.5+.5*sign(m)*pow(abs(m),1.5); // a wider purple
  float l=pow(1.-exp(-sum),.62);
  vec3 c=texture(uRamp,vec2(m,l)*vec2(${(RW - 1) / RW},${(RH - 1) / RH})+vec2(${0.5 / RW},${0.5 / RH})).rgb;
  c+=uStock*(1.-S(0.,.4,l));
  if(uLight<.5)c=mix(c,vec3(1.,.985,.96),min(.5,f*l*l*.38));
  c+=(hash(gl_FragCoord.xy+uSeed)+hash(gl_FragCoord.xy+uSeed+71.7)-1.)/255.*1.15*S(0.,.03,l);
  o=vec4(c,1);
}`;

// Software rasterisers, by the unmasked renderer name where the browser gives it.
export function isSoftware(gl) {
  const ext = gl.getExtension("WEBGL_debug_renderer_info");
  return /swiftshader|llvmpipe|softpipe|software|basic render/i.test(String(ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : ""));
}

// The portrait's plate, fetched and decoded once per page however many presses use it.
let image = null;
export function loadPlate(url) {
  return (image ||= (async () => {
    const img = new Image();
    img.src = url;
    await img.decode();
    return img;
  })());
}

// createPress(gl) -> { poll(), ink(image), begin(theme, W, H), print(view), dispose() }. poll() says "pending",
// "ready" or "failed" while the shader compiles (without blocking, where the browser can tell).
const FLOATS = ["uZoom", "uTime", "uLight", "uPitch", "uGate", "uFace", "uRing", "uExp", "uSeed"];
export function createPress(gl) {
  const par = gl.getExtension("KHR_parallel_shader_compile");
  const prog = gl.createProgram();
  const shaders = [[gl.VERTEX_SHADER, VS], [gl.FRAGMENT_SHADER, FS]].map(([type, src]) => {
    const s = gl.createShader(type);
    gl.shaderSource(s, src);
    gl.compileShader(s);
    gl.attachShader(prog, s);
    return s;
  });
  gl.linkProgram(prog);
  const texture = (ifmt, w, h, fmt, data) => {
    const t = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, t);
    gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
    if (data instanceof Uint8Array) gl.texImage2D(gl.TEXTURE_2D, 0, ifmt, w, h, 0, fmt, gl.UNSIGNED_BYTE, data);
    else gl.texImage2D(gl.TEXTURE_2D, 0, ifmt, fmt, gl.UNSIGNED_BYTE, data);
    for (const p of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D, p, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    return t;
  };
  const vao = gl.createVertexArray();
  const ramps = {};
  let U = null, plateTex = null, light = 0;
  const flat = new Float32Array(BOXES * 4), fall = new Float32Array(BOXES * 3);

  return {
    poll() {
      if (gl.isContextLost()) return "failed";
      if (par && !gl.getProgramParameter(prog, par.COMPLETION_STATUS_KHR)) return "pending";
      if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
        console.warn("press:", shaders.map((s) => gl.getShaderInfoLog(s)).join("\n"), gl.getProgramInfoLog(prog));
        return "failed";
      }
      U = new Proxy({}, { get: (o, k) => (k in o ? o[k] : (o[k] = gl.getUniformLocation(prog, k))) });
      return "ready";
    },
    ink(img) {
      plateTex = texture(gl.R8, 0, 0, gl.RED, img);
      gl.generateMipmap(gl.TEXTURE_2D);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
    },
    // A sheet of W x H device px in the page colour (plus stock, for a card a shade off it).
    begin(theme, W, H, stock = [0, 0, 0]) {
      light = theme === "light" ? 1 : 0;
      ramps[theme] ||= texture(gl.RGBA8, RW, RH, gl.RGBA, rampPixels(theme));
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      gl.viewport(0, 0, W, H);
      gl.disable(gl.SCISSOR_TEST);
      gl.clearColor(...PAPER[theme].map((v, i) => v + stock[i]), 1);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.useProgram(prog);
      gl.bindVertexArray(vao);
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, plateTex);
      gl.activeTexture(gl.TEXTURE1);
      gl.bindTexture(gl.TEXTURE_2D, ramps[theme]);
      gl.uniform1i(U.uPlate, 0);
      gl.uniform1i(U.uRamp, 1);
      gl.uniform3fv(U.uStock, stock);
    },
    // One picture. Boxes are [x, y, w, h] in device px from the bottom left: box is the picture's own frame, clip the
    // part of the sheet it may print on. text: [{ box: [cx, cy, half w, half h], keep, fall: [x, y] }].
    print(v, W, H) {
      const [cx, cy, cw, ch] = v.clip;
      const x0 = Math.max(0, Math.floor(cx)), y0 = Math.max(0, Math.floor(cy));
      const x1 = Math.min(W, Math.ceil(cx + cw)), y1 = Math.min(H, Math.ceil(cy + ch));
      if (x1 <= x0 || y1 <= y0) return;
      gl.enable(gl.SCISSOR_TEST);
      gl.scissor(x0, y0, x1 - x0, y1 - y0);
      flat.fill(0);
      fall.fill(1);
      (v.text || []).slice(0, BOXES).forEach((t, i) => { flat.set(t.box, i * 4); fall.set([t.keep, t.fall[0], t.fall[1]], i * 3); });
      gl.uniform4fv(U.uText, flat);
      gl.uniform3fv(U.uFall, fall);
      gl.uniform4fv(U.uBox, v.box);
      gl.uniform4fv(U.uClip, v.clip);
      gl.uniform4fv(U.uOff, v.off || [0, 0, 0, 0]);
      gl.uniform4fv(U.uEdge, [...(v.edge || [0, 0]), 0, 0]);
      gl.uniform3fv(U.uVeil, v.veil || [1, 0, 0.001]);
      gl.uniform3fv(U.uFoil, v.foil || [0, 0, 0]);
      gl.uniform2fv(U.uAt, v.at || [0, 0]);
      gl.uniform2fv(U.uAng, v.ang || [0, 0]);
      gl.uniform2fv(U.uDrift, v.drift || [1, 1]);
      gl.uniform2fv(U.uCentre, v.centre || [0, 0]);
      const F = { uZoom: v.zoom || 1, uTime: v.time, uLight: light, uPitch: v.pitch, uGate: v.gate ?? 9, uFace: v.face ? 1 : 0, uRing: v.ring ? 1 : 0, uExp: v.exposure ?? (light ? 1.25 : 1.05), uSeed: (v.time * 61) % 97 };
      for (const k of FLOATS) gl.uniform1f(U[k], F[k]);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    },
    dispose() {
      for (const t of [plateTex, ...Object.values(ramps)]) gl.deleteTexture(t);
      for (const s of shaders) gl.deleteShader(s);
      gl.deleteProgram(prog);
    },
  };
}

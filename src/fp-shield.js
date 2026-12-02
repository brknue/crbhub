'use strict';
// Fingerprint shield. Runs before any page script, in every frame of the Private Browser.
// Makes the common fingerprinting signals generic (CPU, RAM, GPU, plugins) and adds tiny random
// noise to canvas/audio reads, so trackers get a different fingerprint every session.
const { contextBridge, ipcRenderer } = require('electron');

let enabled = true;
try { enabled = ipcRenderer.sendSync('fp:enabled') !== false; } catch { /* default on */ }

function shield(seed) {
  const def = (obj, prop, value) => {
    try { Object.defineProperty(obj, prop, { get: () => value, configurable: true }); } catch (e) { /* ignore */ }
  };
  const nav = Navigator.prototype;
  def(nav, 'hardwareConcurrency', 4);
  def(nav, 'deviceMemory', 8);
  def(nav, 'platform', 'Win32');
  def(nav, 'languages', Object.freeze(['en-US', 'en']));
  def(nav, 'maxTouchPoints', 0);
  if ('getBattery' in nav) { try { delete nav.getBattery; } catch (e) { /* ignore */ } }

  // per-session deterministic noise
  let s = seed >>> 0;
  const rnd = () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296);

  const noisify = (canvas) => {
    try {
      const ctx = canvas.getContext('2d');
      if (!ctx || !canvas.width || !canvas.height) return;
      const w = Math.min(canvas.width, 16), hgt = Math.min(canvas.height, 16);
      const img = origGetImageData.call(ctx, 0, 0, w, hgt);
      for (let i = 0; i < img.data.length; i += 4) img.data[i] = img.data[i] ^ (rnd() < 0.5 ? 1 : 0);
      ctx.putImageData(img, 0, 0);
    } catch (e) { /* webgl canvas etc */ }
  };
  const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
  const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
  const origToBlob = HTMLCanvasElement.prototype.toBlob;
  HTMLCanvasElement.prototype.toDataURL = function (...a) { noisify(this); return origToDataURL.apply(this, a); };
  HTMLCanvasElement.prototype.toBlob = function (...a) { noisify(this); return origToBlob.apply(this, a); };
  CanvasRenderingContext2D.prototype.getImageData = function (...a) {
    const img = origGetImageData.apply(this, a);
    for (let i = 0; i < img.data.length; i += 97) img.data[i] = img.data[i] ^ 1;
    return img;
  };

  const patchGL = (proto) => {
    if (!proto) return;
    const orig = proto.getParameter;
    proto.getParameter = function (p) {
      if (p === 37445) return 'Google Inc.'; // UNMASKED_VENDOR_WEBGL
      if (p === 37446) return 'ANGLE (Generic GPU)'; // UNMASKED_RENDERER_WEBGL
      return orig.call(this, p);
    };
  };
  patchGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype);
  patchGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype);

  if (window.AudioBuffer) {
    const origGCD = AudioBuffer.prototype.getChannelData;
    AudioBuffer.prototype.getChannelData = function (...a) {
      const d = origGCD.apply(this, a);
      for (let i = 0; i < d.length; i += 500) d[i] = d[i] + (rnd() - 0.5) * 1e-7;
      return d;
    };
  }
}

if (enabled) {
  const seed = Math.floor(Math.random() * 2 ** 31);
  try {
    if (typeof contextBridge.executeInMainWorld === 'function') {
      contextBridge.executeInMainWorld({ func: shield, args: [seed] });
    } else {
      require('electron').webFrame.executeJavaScript(`(${shield.toString()})(${seed})`);
    }
  } catch { /* never break the page */ }
}

// The scan modal — the EXAMPLE'S OWN camera QR scanner, mirroring
// adopt-modal.mjs's pattern (the library ships no UI: every string,
// style and layout is the hosting page's, per the design brief). The
// modal owns exactly the scan affordance:
//
//   - the camera: getUserMedia, environment-facing (the phone scans the
//     laptop's screen), decoded frame-by-frame with the BarcodeDetector
//     API when the browser has it — Chrome on Android — and a small jsQR
//     fallback otherwise (iOS Safari), loaded lazily from a CDN only on
//     that path;
//   - a paste-URI field: the camera-less, permission-denied and iOS
//     edge cases land here — paste the demo's QR URI as text;
//   - the no-second-screen link: the page's own mint flow, for a demo
//     run with no laptop in reach.
//
// A decoded or pasted text hands to `onUri` AS TEXT (the PAGE routes it
// by scheme — the modal knows nothing of wallets); the mint link hands
// to `onSelfMint`. The modal closes itself on every handoff and stops
// the camera on every close.

/** One element with the class and the inline styles (the DOM-thin
 *  rule: everything inline, the classes only for the app's skin). */
function styled(element, className, cssText) {
  element.className = className;
  element.style.cssText = cssText;
  return element;
}

const OVERLAY_STYLE =
  "position:fixed;inset:0;z-index:2147483000;display:flex;align-items:center;" +
  "justify-content:center;background:rgba(9,14,20,0.55);padding:16px;box-sizing:border-box;";
const CARD_STYLE =
  "background:#fff;border-radius:14px;padding:26px 26px 20px;width:min(420px,calc(100vw - 32px));" +
  "max-height:calc(100vh - 32px);overflow:auto;box-shadow:0 24px 64px rgba(9,14,20,0.35);box-sizing:border-box;" +
  'font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#16202b;';
const TITLE_STYLE = "margin:0 0 8px;font-size:1.15rem;font-weight:600;";
const TEXT_STYLE = "margin:0 0 14px;color:#4a5563;font-size:0.95rem;";
const VIDEO_STYLE =
  "width:100%;max-height:46vh;background:#0b0f14;border-radius:10px;display:block;";
const STATUS_STYLE = "margin:10px 0 12px;color:#4a5563;font-size:0.9rem;min-height:1.5em;";
const PASTE_STYLE =
  "font:inherit;font-size:0.95rem;padding:10px 12px;border-radius:8px;border:1px solid #cfd6e0;" +
  "flex:1;min-width:0;box-sizing:border-box;";
const ROW_STYLE = "display:flex;gap:10px;margin-top:10px;";
const LINK_ROW_STYLE = "display:flex;gap:16px;justify-content:space-between;margin-top:16px;";
const BUTTON_STYLE =
  "font:inherit;border-radius:8px;padding:12px 18px;cursor:pointer;" +
  "border:1px solid #cfd6e0;background:#fff;color:#4a5563;";
const GO_STYLE =
  "font:inherit;border-radius:8px;padding:12px 18px;cursor:pointer;" +
  "border:1px solid #1a4fd0;background:#1a4fd0;color:#fff;font-weight:600;";
const LINK_STYLE = "color:#1a4fd0;cursor:pointer;background:none;border:none;padding:0;font:inherit;font-size:0.9rem;";

/** The paste field's placeholder — the two QR shapes the demo renders. */
const PASTE_PLACEHOLDER = "openid-credential-offer://… or openid4vp://…";

/**
 * Render the scan modal. `onUri(text)` receives a decoded or pasted URI
 * as text (the page routes it); `onSelfMint()` receives the
 * no-second-screen link. Both hand off with the modal already closed.
 * Returns `{ close }` for the page's own shutdown paths.
 */
export function renderScanModal({ onUri, onSelfMint, root } = {}) {
  if (typeof onUri !== "function") throw new Error("the scan modal needs an onUri callback");
  const host = root ?? document.body;
  if (!host) throw new Error("the scan modal needs a DOM");

  const overlay = styled(document.createElement("div"), "mw-scan", OVERLAY_STYLE);
  overlay.setAttribute("role", "dialog");
  overlay.setAttribute("aria-modal", "true");
  overlay.setAttribute("aria-label", "Scan a demo QR");
  const card = styled(document.createElement("div"), "mw-card", CARD_STYLE);
  overlay.append(card);
  host.append(overlay);

  const title = styled(document.createElement("h2"), "mw-title", TITLE_STYLE);
  title.textContent = "Scan a demo QR";
  const text = styled(document.createElement("p"), "mw-text", TEXT_STYLE);
  text.textContent = "Point the camera at the demo page's QR code — or paste one below.";
  const video = styled(document.createElement("video"), "mw-video", VIDEO_STYLE);
  video.playsInline = true;
  video.muted = true;
  video.setAttribute("aria-label", "the camera preview");
  const status = styled(document.createElement("p"), "mw-status", STATUS_STYLE);
  status.textContent = "starting the camera…";
  card.append(title, text, video, status);

  const pasteRow = styled(document.createElement("div"), "mw-paste-row", ROW_STYLE);
  const paste = styled(document.createElement("input"), "mw-paste", PASTE_STYLE);
  paste.type = "text";
  paste.inputMode = "url";
  paste.placeholder = PASTE_PLACEHOLDER;
  paste.setAttribute("aria-label", "a demo QR URI");
  const open = styled(document.createElement("button"), "mw-button mw-go", GO_STYLE);
  open.type = "button";
  open.textContent = "Open";
  pasteRow.append(paste, open);
  card.append(pasteRow);

  const links = styled(document.createElement("div"), "mw-links", LINK_ROW_STYLE);
  const mint = styled(document.createElement("button"), "mw-mint-link", LINK_STYLE);
  mint.type = "button";
  mint.textContent = "no QR at hand? mint a demo credential here";
  const dismiss = styled(document.createElement("button"), "mw-close-link", LINK_STYLE);
  dismiss.type = "button";
  dismiss.textContent = "Close";
  links.append(mint, dismiss);
  card.append(links);

  // ── the camera + the decode loop ────────────────────────────────────────
  let stream = null;
  let timer = null;
  let detector = null;
  let jsqr = null;
  let busy = false;

  const stopCamera = () => {
    if (timer) clearInterval(timer);
    timer = null;
    if (stream) for (const track of stream.getTracks()) track.stop();
    stream = null;
    video.srcObject = null;
  };

  const close = () => {
    stopCamera();
    overlay.remove();
  };

  const say = (line) => {
    status.textContent = line;
    console.log("[scan]", line);
  };

  const handoff = (value) => {
    const text = String(value ?? "").trim();
    if (!text) return;
    close();
    onUri(text);
  };

  const detect = async () => {
    if (busy || !video.videoWidth) return;
    busy = true;
    try {
      let decoded = null;
      if (detector) {
        const codes = await detector.detect(video);
        if (codes.length) decoded = codes[0].rawValue;
      } else if (jsqr) {
        // jsQR reads an ImageData: draw the frame to a canvas first.
        const canvas = document.createElement("canvas");
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const found = jsqr(image.data, canvas.width, canvas.height);
        if (found && found.data) decoded = found.data;
      }
      if (decoded) handoff(decoded);
    } catch {
      // A frame that cannot be read is skipped, never fatal: the loop
      // retries on the next tick.
    }
    busy = false;
  };

  const startCamera = async () => {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      say("this page has no camera access (HTTPS?) — paste a demo URI below, or use the mint link.");
      paste.focus();
      return;
    }
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: "environment" },
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
        audio: false,
      });
      video.srcObject = stream;
      await video.play().catch(() => {});
      if ("BarcodeDetector" in window) {
        say("point the camera at the demo's QR code…");
        detector = new window.BarcodeDetector({ formats: ["qr_code"] });
        timer = setInterval(detect, 250);
      } else {
        // iOS Safari and the rest without BarcodeDetector: the small
        // jsQR fallback, loaded lazily ON THIS PATH ONLY (the CDN import
        // costs nothing when the native detector serves).
        say("this browser has no BarcodeDetector — loading the jsQR fallback…");
        const mod = await import("https://cdn.jsdelivr.net/npm/jsqr@1.4.0/+esm");
        jsqr = typeof mod.default === "function" ? mod.default : (mod.jsQR ?? window.jsQR);
        if (typeof jsqr !== "function") throw new Error("the jsQR fallback did not load");
        say("point the camera at the demo's QR code…");
        timer = setInterval(detect, 300);
      }
    } catch (e) {
      // The permission-denied / no-camera / insecure-context edges: the
      // paste field below is exactly for these.
      say(`the camera did not start (${e && e.message ? e.message : e}) — paste a demo URI below, or use the mint link.`);
      paste.focus();
    }
  };

  // ── the wiring ──────────────────────────────────────────────────────────
  overlay.addEventListener("click", (event) => {
    if (event.target === overlay) close();
  });
  dismiss.addEventListener("click", close);
  open.addEventListener("click", () => handoff(paste.value));
  paste.addEventListener("keydown", (event) => {
    if (event.key === "Enter") handoff(paste.value);
  });
  mint.addEventListener("click", () => {
    close();
    if (typeof onSelfMint === "function") onSelfMint();
  });

  startCamera();

  return { close };
}
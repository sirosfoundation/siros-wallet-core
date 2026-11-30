// The credential display metadata model — the mini-wallet's port of the
// Kotlin SDK's CredentialMetadata/CredentialCard logic: how a credential
// type's published metadata (the VCTM/MDDL document the TS11 registry and
// the issuers serve) becomes a card's name, its issuer line, its colors and
// its type badge. The rendering itself stays the page's (the library ships
// no UI, per the design brief); this module decides WHAT a card says and
// WHAT colors it may safely use, so every host renders the same truth.

export interface IssuerInfo {
  name?: string;
  url?: string;
}

export interface LogoInfo {
  /** A URI (http(s) or a `data:` URI) or null when the metadata carries none. */
  uri?: string;
  altText?: string;
}

export interface SvgTemplateInfo {
  uri?: string;
  colorScheme?: string;
  /** The template's declared orientation, e.g. "landscape". */
  orientation?: string;
}

/** The display metadata for one credential type, parsed from its VCTM/MDDL
 *  document — the same fields the SDK's CredentialMetadata carries. */
export interface CredentialMetadata {
  name?: string;
  description?: string;
  issuer?: IssuerInfo;
  /** The type identifier: `vct` (SD-JWT VC) or `doctype` (mdoc). */
  typeIdentifier?: string;
  /** The credential's wire format, e.g. "mso_mdoc". */
  format?: string;
  backgroundColor?: string;
  textColor?: string;
  logo?: LogoInfo;
  svgTemplates?: SvgTemplateInfo[];
}

/** A parsed #hex color, components in 0..1. */
export interface Rgb {
  r: number;
  g: number;
  b: number;
}

// ── Colors ─────────────────────────────────────────────────────────────────

/** Parse a CSS hex color (#RGB, #RRGGBB or #AARRGGBB) to components in 0..1.
 *  The #AARRGGBB form (Android's) puts ALPHA first; its alpha is accepted
 *  and dropped — card colors are opaque. Null on anything else, exactly as
 *  the SDK's toComposeColor answers. */
export function parseColor(value: string | undefined | null): Rgb | null {
  if (!value || !value.startsWith("#")) return null;
  const hex = value.slice(1);
  if (!/^[0-9A-Fa-f]+$/.test(hex)) return null;
  try {
    if (hex.length === 3) {
      return {
        r: parseInt(hex[0]! + hex[0]!, 16) / 255,
        g: parseInt(hex[1]! + hex[1]!, 16) / 255,
        b: parseInt(hex[2]! + hex[2]!, 16) / 255,
      };
    }
    if (hex.length === 6) {
      return {
        r: parseInt(hex.slice(0, 2), 16) / 255,
        g: parseInt(hex.slice(2, 4), 16) / 255,
        b: parseInt(hex.slice(4, 6), 16) / 255,
      };
    }
    if (hex.length === 8) {
      // #AARRGGBB: the alpha leads and is dropped.
      return {
        r: parseInt(hex.slice(2, 4), 16) / 255,
        g: parseInt(hex.slice(4, 6), 16) / 255,
        b: parseInt(hex.slice(6, 8), 16) / 255,
      };
    }
  } catch {
    return null;
  }
  return null;
}

/** The WCAG relative luminance of a parsed color. */
export function luminance(color: Rgb): number {
  const channel = (c: number) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
  return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
}

/** WCAG-style contrast ratio between two colors, 1 (identical) to 21. */
export function contrastRatio(a: Rgb, b: Rgb): number {
  const lighter = Math.max(luminance(a), luminance(b));
  const darker = Math.min(luminance(a), luminance(b));
  return (lighter + 0.05) / (darker + 0.05);
}

/** Below WCAG's 3:1 minimum for large text — the floor a declared
 *  text/background pairing must clear to be honored at all (the SDK's
 *  MIN_READABLE_CONTRAST_RATIO; a bad VCTM display block must not break
 *  legibility with no way for the wallet to recover). */
export const MIN_READABLE_CONTRAST_RATIO = 3.0;

/** Black or white, whichever actually reads better against the background —
 *  chosen by ratio, not by which side of mid-grey the background falls
 *  (a saturated blue sits at luminance 0.39: the naive threshold chose white
 *  at 2.4:1 where black gives 8.8:1). */
export function contrastingTextColor(background: Rgb): Rgb {
  const black: Rgb = { r: 0, g: 0, b: 0 };
  const white: Rgb = { r: 1, g: 1, b: 1 };
  return contrastRatio(black, background) >= contrastRatio(white, background) ? black : white;
}

// ── The type-derived tint ─────────────────────────────────────────────────

const TINT_HUES = 24;
const TINT_TONES = 3;

/** A background tint for a credential type that declares no colour of its
 *  own, derived from the type identifier so the same type is always the
 *  same colour and two types are all but never the same (the SDK's
 *  typeTintColor: FNV-1a, hue quantised, lightness fixed per theme so
 *  contrastingTextColor's guarantee holds against every generated tint).
 *  Null when there is no identifier to derive from. */
export function typeTintColor(typeId: string | undefined | null, dark: boolean): Rgb | null {
  if (!typeId || typeId.trim() === "") return null;
  // FNV-1a, 32-bit — written out (not the runtime's hash) because this
  // colour is part of what a credential looks like: it must not change
  // because a runtime changed its mind about string hashing.
  let hash = 0x811c9dc5;
  for (let i = 0; i < typeId.length; i++) {
    hash ^= typeId.charCodeAt(i);
    // Multiply with 32-bit wrapping (Math.imul keeps this exact).
    hash = Math.imul(hash, 0x01000193);
  }
  const slot = (hash >>> 0) % (TINT_HUES * TINT_TONES);
  const tone = Math.floor(slot / TINT_HUES);
  const hue = (slot % TINT_HUES) * (360 / TINT_HUES);
  const saturation = (dark ? 0.3 : 0.4) + tone * 0.16;
  const lightness = dark ? 0.26 : 0.8;
  // HSL to RGB (the SDK's hslColor)
  const c = (1 - Math.abs(2 * lightness - 1)) * saturation;
  const hPrime = (((hue % 360) + 360) % 360) / 60;
  const x = c * (1 - Math.abs((hPrime % 2) - 1));
  let r1 = 0, g1 = 0, b1 = 0;
  const h = Math.floor(hPrime);
  if (h === 0) { r1 = c; g1 = x; }
  else if (h === 1) { r1 = x; g1 = c; }
  else if (h === 2) { g1 = c; b1 = x; }
  else if (h === 3) { g1 = x; b1 = c; }
  else if (h === 4) { r1 = x; b1 = c; }
  else { r1 = c; b1 = x; }
  const m = lightness - c / 2;
  return {
    r: Math.min(Math.max(r1 + m, 0), 1),
    g: Math.min(Math.max(g1 + m, 0), 1),
    b: Math.min(Math.max(b1 + m, 0), 1),
  };
}

// ── The card's text ────────────────────────────────────────────────────────

/** What a card says on its two text slots, decided together so that neither
 *  repeats the other (the SDK's cardLabels: deciding them separately once
 *  produced a card reading "dc+sd-jwt" as its name and "DC+SD-JWT" again
 *  underneath — each slot fell back on its own and both landed on the wire
 *  format, which was not worth saying even once). */
export interface CardLabels {
  /** The large line: the credential's name, else its type badge, else its
   *  wire format. */
  title: string;
  /** The small label beneath, null when the title is already saying it. */
  typeBadge: string | null;
}

export function cardLabels(options: {
  name?: string;
  format?: string;
  typeIdentifier?: string;
}): CardLabels {
  const { name, format, typeIdentifier } = options;
  const badge = typeIdentifier && typeIdentifier.trim() !== "" ? credentialTypeBadge(typeIdentifier) : null;
  // A "name" that is only the format or the type repeated is not a name.
  const realName = name && name.trim() !== "" &&
      !(format && name.toLowerCase() === format.toLowerCase()) &&
      name !== typeIdentifier && name !== badge
    ? name
    : null;
  if (realName != null) return { title: realName, typeBadge: badge };
  if (badge != null) return { title: badge, typeBadge: null };
  return { title: format ?? "", typeBadge: null };
}

/** The short label for a credential type, for the badge beneath the title
 *  (the SDK's credentialTypeBadge). Only a URL-shaped identifier gets
 *  shortened, to its last path segment minus any document extension —
 *  `https://example.com/credentials/student-id` reads as `student-id`.
 *  Everything else is left whole: cutting at the last dot is right for a
 *  hostname and wrong for every reverse-DNS or URN identifier in use. */
export function credentialTypeBadge(typeId: string): string {
  const afterScheme = typeId.includes("://") ? typeId.slice(typeId.indexOf("://") + 3) : typeId;
  const slash = afterScheme.indexOf("/");
  if (slash < 0) return typeId;
  const path = afterScheme.slice(slash + 1);
  if (path.trim() === "") return typeId;
  const lastSegment = path.replace(/\/+$/, "").split("/").pop() ?? "";
  if (lastSegment === "") return typeId;
  const beforeDot = lastSegment.split(".")[0] ?? "";
  return beforeDot !== "" ? beforeDot : lastSegment;
}

/** How to name the issuer on the card's top row, or null when the
 *  credential does not say (the SDK's issuerLabel: a credential built from
 *  an offer carries the issuer's display name; one reconstructed carries
 *  only the identifier it was issued from, whose host is a better answer
 *  than nothing). */
export function issuerLabel(options: { name?: string; url?: string }): string | null {
  const { name, url } = options;
  if (name && name.trim() !== "") return name;
  if (!url || url.trim() === "") return null;
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

// ── The metadata document parse ───────────────────────────────────────────

type Json = Record<string, unknown>;

const asRecord = (value: unknown): Json | null =>
  value && typeof value === "object" && !Array.isArray(value) ? (value as Json) : null;

const asString = (value: unknown): string | undefined =>
  typeof value === "string" && value !== "" ? value : undefined;

const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

/** Parse a credential type's published metadata document — a VCTM (SD-JWT
 *  VC Type Metadata) or an MDDL (mso_mdoc) schema — into the card's
 *  CredentialMetadata (the SDK's VctmFetcher.parseVctm / MddlSchemaFetcher
 *  .parseMddlSchema pair, unified: both documents put the display identity
 *  in the same display[] array and differ only in which field names the
 *  type identifier — `vct` vs `doctype` — both accepted here). */
export function parseCredentialMetadata(
  document: unknown,
  options: { format?: string } = {},
): CredentialMetadata | null {
  const doc = asRecord(document);
  if (!doc) return null;
  const displays = asArray(doc.display).map(asRecord).filter(Boolean) as Json[];
  const display = displays[0] ?? {};
  const rendering = asRecord(asRecord(display.rendering)?.simple) ?? null;
  const logo = asRecord(display.logo) ?? asRecord(rendering?.logo);
  // The documents' spelling is svg_templates (snake) — the reference shape
  // (vc's pkg/mdoc/schema.go, the SDKs' MddlSchemaFetcher/VctmFetcher, the
  // registry's live documents), with the template's own color_scheme and
  // orientation nested under `properties`. The camelCase spellings stay
  // accepted (the VCTM shape, older documents).
  const displayRendering = asRecord(display.rendering);
  const docRendering = asRecord(doc.rendering);
  const templates = asArray(
    displayRendering?.svg_templates ?? displayRendering?.svgTemplates
      ?? docRendering?.svg_templates ?? docRendering?.svgTemplates,
  );
  const typeIdentifier = asString(doc.vct) ?? asString(doc.doctype);
  if (!typeIdentifier && !display.name && !doc.credential_configurations_supported) {
    // Not a recognizable credential metadata document.
    return null;
  }
  const issuer = asRecord(doc.issuer);
  return {
    name: asString(display.name),
    description: asString(display.description),
    issuer: issuer ? { name: asString(issuer.name), url: asString(issuer.url) } : undefined,
    typeIdentifier,
    format: asString(doc.format) ?? options.format,
    backgroundColor: asString(display.background_color) ?? asString(rendering?.backgroundColor),
    textColor: asString(display.text_color) ?? asString(rendering?.textColor),
    logo: logo ? { uri: asString(logo.uri), altText: asString(logo.alt_text) } : undefined,
    svgTemplates: templates
      .map(asRecord)
      .filter(Boolean)
      .map((t) => {
        const properties = asRecord(t!.properties);
        return {
          uri: asString(t!.uri),
          colorScheme: asString(properties?.color_scheme) ?? asString(properties?.colorScheme) ?? asString(t!.color_scheme),
          orientation: asString(properties?.orientation),
        };
      }),
  };
}

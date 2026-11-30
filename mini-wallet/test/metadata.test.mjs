// ── The credential display metadata: the SDK's card logic ────────────────
// Every rule here mirrors org.siros.sdk.sample.CredentialCard.kt / the SDK's
// CredentialMetadata: the two-slot labels never repeat, a declared
// text/background pair must clear 3:1 or the computed contrast stands, the
// type tint is stable per type and differs between types, URL-shaped type
// identifiers shorten to their last path segment and everything else stays
// whole, and the VCTM/MDDL parse reads the same fields the SDK reads.

import {
  parseCredentialMetadata,
  cardLabels,
  issuerLabel,
  credentialTypeBadge,
  typeTintColor,
  contrastingTextColor,
  contrastRatio,
  parseColor,
  MIN_READABLE_CONTRAST_RATIO,
} from "../dist/index.js";
import assert from "node:assert";
import { test } from "node:test";

test("cardLabels: the name wins, the badge beside it, never repeated", () => {
  const a = cardLabels({ name: "Nym authentication", format: "mso_mdoc", typeIdentifier: "eu.europa.ec.eudi.nym_auth.1" });
  assert.equal(a.title, "Nym authentication");
  assert.equal(a.typeBadge, "eu.europa.ec.eudi.nym_auth.1");
  // A name that is only the format repeated is not a name (the SDK's
  // "dc+sd-jwt as its name and DC+SD-JWT again underneath" bug).
  const b = cardLabels({ name: "dc+sd-jwt", format: "dc+sd-jwt" });
  assert.equal(b.title, "dc+sd-jwt");
  assert.equal(b.typeBadge, null);
  // No name: the badge is the title.
  const c = cardLabels({ format: "mso_mdoc", typeIdentifier: "https://example.com/credentials/student-id" });
  assert.equal(c.title, "student-id");
  assert.equal(c.typeBadge, null);
});

test("credentialTypeBadge: URL-shaped shortens, everything else stays whole", () => {
  assert.equal(credentialTypeBadge("https://example.com/credentials/student-id"), "student-id");
  assert.equal(credentialTypeBadge("https://registry.siros.org/sunet/mdl.vctm.json"), "mdl");
  assert.equal(credentialTypeBadge("https://example.com/"), "https://example.com/");
  // Reverse-DNS and URN identifiers: cutting at the last dot once read
  // "uri:eu.ebw.oid.1" as "1" — the whole identifier is the badge.
  assert.equal(credentialTypeBadge("uri:eu.ebw.oid.1"), "uri:eu.ebw.oid.1");
  assert.equal(credentialTypeBadge("eu.europa.ec.eudi.nym_auth.1"), "eu.europa.ec.eudi.nym_auth.1");
});

test("issuerLabel: the display name, else the host, else nothing", () => {
  assert.equal(issuerLabel({ name: "SIROS Issuer", url: "https://issuer.example/x" }), "SIROS Issuer");
  assert.equal(issuerLabel({ url: "https://issuer.example/x" }), "issuer.example");
  assert.equal(issuerLabel({}), null);
});

test("colors: the declared pair must clear 3:1 or the computed contrast stands", () => {
  const bg = parseColor("#006400");
  assert.ok(bg);
  const white = parseColor("#ffffff");
  assert.ok(white && contrastRatio(white, bg) >= MIN_READABLE_CONTRAST_RATIO); // white reads on dark green
  // The SDK's saturated-blue case: naive thresholds choose white at 2.4:1.
  const blue = parseColor("#2222cc");
  assert.ok(blue);
  const chosen = contrastingTextColor(blue);
  const black = parseColor("#000000");
  assert.ok(black && contrastRatio(chosen, blue) >= contrastRatio(black, blue));
  // parseColor: the shapes and the rejects
  assert.deepEqual(parseColor("#abc"), { r: 0xaa / 255, g: 0xbb / 255, b: 0xcc / 255 });
  const argb = parseColor("#ff000080");
  assert.ok(argb && argb.r === 0); // #AARRGGBB: alpha leads, dropped
  assert.equal(parseColor("red"), null);
  assert.equal(parseColor("#12"), null);
});

test("typeTintColor: stable per type, different between types, never unreadable", () => {
  const a = typeTintColor("eu.europa.ec.eudi.nym_auth.1", false);
  const a2 = typeTintColor("eu.europa.ec.eudi.nym_auth.1", false);
  assert.deepEqual(a, a2); // stable across calls
  const b = typeTintColor("https://example.com/credentials/student-id", false);
  assert.notDeepEqual(a, b); // differs between types
  const black = { r: 0, g: 0, b: 0 }, white = { r: 1, g: 1, b: 1 };
  for (const tint of [a, b, typeTintColor("third.type.here", true)]) {
    assert.ok(tint);
    const best = Math.max(contrastRatio(black, tint), contrastRatio(white, tint));
    assert.ok(best >= MIN_READABLE_CONTRAST_RATIO); // both themes' lightness bands stay readable
  }
  assert.equal(typeTintColor("", false), null);
});

test("parseCredentialMetadata: the VCTM/MDDL display fields the SDK reads", () => {
  const doc = {
    format: "mso_mdoc",
    doctype: "eu.europa.ec.eudi.nym_auth.1",
    display: [{
      locale: "en-US",
      name: "Nym authentication",
      description: "Anonymous/pseudonymous authentication attestation",
      background_color: "#006400",
      text_color: "#ffffff",
    }],
    claims: { "eu.europa.ec.eudi.nym_auth.1": {} },
  };
  const md = parseCredentialMetadata(doc);
  assert.equal(md.name, "Nym authentication");
  assert.equal(md.typeIdentifier, "eu.europa.ec.eudi.nym_auth.1");
  assert.equal(md.backgroundColor, "#006400");
  assert.equal(md.textColor, "#ffffff");
  // The VCTM (SD-JWT VC) spelling names the type `vct` — both accepted.
  const vctm = parseCredentialMetadata({ vct: "https://example.com/student-id", display: [{ name: "Student ID" }] });
  assert.equal(vctm.typeIdentifier, "https://example.com/student-id");
  assert.equal(vctm.name, "Student ID");
  // The rendering.simple logo + the svg_templates survive.
  const withLogo = parseCredentialMetadata({
    doctype: "x", display: [{ name: "X", rendering: { simple: { logo: { uri: "data:image/svg+xml;base64,AAA" } }, svgTemplates: [{ uri: "https://t/1", color_scheme: "dark" }] } }],
  });
  assert.ok(withLogo);
  assert.equal(withLogo.logo?.uri, "data:image/svg+xml;base64,AAA");
  assert.equal(withLogo.svgTemplates?.[0]?.colorScheme, "dark");
  // The documents' real spelling: rendering.svg_templates (snake) with the
  // template's color_scheme and orientation nested under `properties` —
  // the registry's live nym_auth shape, mirroring the Kotlin
  // MddlSchemaFetcherTest's raw-JSON decode (svg_templates, color_scheme).
  // The camel guess alone missed the array entirely: a document carrying a
  // template parsed as svgTemplates: [] and the page fell to the flat
  // card while the SDK sample apps rendered the artwork.
  const withRealShape = parseCredentialMetadata({
    format: "mso_mdoc",
    doctype: "eu.europa.ec.eudi.nym_auth.1",
    display: [
      {
        locale: "en",
        name: "Nym authentication",
        background_color: "#006400",
        text_color: "#ffffff",
        rendering: { svg_templates: [{ uri: "data:image/svg+xml;base64,AAA", properties: { orientation: "landscape" } }] },
      },
    ],
  });
  assert.ok(withRealShape);
  assert.equal(withRealShape.backgroundColor, "#006400");
  assert.equal(withRealShape.svgTemplates?.length, 1);
  assert.equal(withRealShape.svgTemplates?.[0]?.uri, "data:image/svg+xml;base64,AAA");
  assert.equal(withRealShape.svgTemplates?.[0]?.orientation, "landscape");
  assert.equal(withRealShape.svgTemplates?.[0]?.colorScheme, undefined);
  const withScheme = parseCredentialMetadata({
    doctype: "x",
    display: [{ name: "X", rendering: { svg_templates: [{ uri: "https://t/2", properties: { color_scheme: "light" } }] } }],
  });
  assert.equal(withScheme.svgTemplates?.[0]?.colorScheme, "light");
  // Not a metadata document: null, never a half-parsed answer.
  assert.equal(parseCredentialMetadata({ hello: "world" }), null);
  assert.equal(parseCredentialMetadata("nope"), null);
});

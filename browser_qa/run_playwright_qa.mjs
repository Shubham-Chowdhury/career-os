/**
 * Hosted Playwright Chromium QA harness (`T-701` Part 2: TEST-015, TEST-016, TEST-017).
 * Executed strictly on GitHub-hosted Linux runners with a loopback fixture server.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";
import axe from "axe-core";

const baseUrl = process.env.CAREEROS_FIXTURE_URL || "http://127.0.0.1:4173";
const baseOrigin = new URL(baseUrl).origin;
const outDir = process.env.CAREEROS_BROWSER_QA_OUT || "browser_qa_artifacts";
const expectedCvSha256 = process.env.CAREEROS_EXPECTED_CV_SHA256 || "";
const fixtureId = process.env.CAREEROS_FIXTURE_ID || "synth_portfolio_v1";
const candidateId = process.env.CAREEROS_CANDIDATE_ID || "";
const cvUrlPath = process.env.CAREEROS_CV_URL_PATH || "/cv/resume.pdf";
const contentUrlPath = process.env.CAREEROS_CONTENT_URL_PATH || "";
const expectedHtmlSha256 = process.env.CAREEROS_EXPECTED_HTML_SHA256 || "";
const expectedContentSha256 = process.env.CAREEROS_EXPECTED_CONTENT_SHA256 || "";
fs.mkdirSync(outDir, { recursive: true });

const viewports = [
  { name: "desktop", width: 1440, height: 900 },
  { name: "tablet", width: 768, height: 1024 },
  { name: "mobile", width: 375, height: 812 },
];

const sha256Hex = (buf) =>
  "sha256:" + crypto.createHash("sha256").update(buf).digest("hex");

const isAllowedFixtureUrl = (raw) => {
  if (raw.startsWith("data:image/")) {
    return true;
  }
  try {
    const parsed = new URL(raw);
    return parsed.origin === baseOrigin && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
};

const isAllowedMockExternal = (raw) => {
  try {
    const parsed = new URL(raw);
    return (
      parsed.protocol === "https:" &&
      parsed.origin === "https://github.com" &&
      !parsed.username &&
      !parsed.password &&
      parsed.pathname.startsWith("/example-synth/")
    );
  } catch {
    return false;
  }
};

const isValidPdfResponse = (status, contentType, bodyBuf, expectedDigest) => {
  const mime = (contentType || "").split(";")[0].trim().toLowerCase();
  const sha = sha256Hex(bodyBuf);
  const ok =
    status === 200 &&
    mime === "application/pdf" &&
    bodyBuf.subarray(0, 5).toString("ascii") === "%PDF-" &&
    (!expectedDigest || sha === expectedDigest);
  return { ok, mime, sha };
};

async function inspectPageMetrics(page, checkTapTargets) {
  return await page.evaluate((doTapTargets) => {
    const vw = window.innerWidth;
    const overflow = document.documentElement.scrollWidth > vw + 1;
    const imgs = Array.from(document.querySelectorAll("img"));
    const brokenImages = imgs.filter(
      (i) => !i.complete || i.naturalWidth === 0
    ).length;
    const missingAltImages = imgs.filter(
      (i) => !i.hasAttribute("alt") || i.getAttribute("alt").trim().length === 0
    ).length;

    const mainEl = document.querySelector("main");
    const hasMain = Boolean(mainEl);
    const hasHeader = Boolean(document.querySelector("header, [role='banner']"));
    const hasNav = Boolean(document.querySelector("nav, [role='navigation']"));
    const hasProjects = Boolean(document.querySelector("#projects"));
    const hasCerts = Boolean(document.querySelector("#certifications"));
    const missingSections = !(hasMain && hasProjects && hasCerts);
    const missingLandmarks = !(hasMain && hasHeader && hasNav);

    let clippedPrimary = false;
    const h1El = document.querySelector("h1");
    for (const el of [mainEl, h1El]) {
      if (el) {
        const rect = el.getBoundingClientRect();
        if (rect.right > vw + 2 || rect.left < -2) {
          clippedPrimary = true;
        }
      }
    }

    const unsafePrefixes = [
      "javascript:",
      "data:",
      "file:",
      "vbscript:",
      "blob:",
    ];
    const links = Array.from(document.querySelectorAll("a[href]"));
    let brokenInternalLinks = 0;
    let unsafeUrlSchemes = 0;
    for (const a of links) {
      const href = (a.getAttribute("href") || "").trim();
      const lower = href.toLowerCase();
      if (unsafePrefixes.some((p) => lower.startsWith(p))) {
        unsafeUrlSchemes += 1;
      } else if (href.startsWith("#")) {
        if (href.length > 1 && !document.getElementById(href.slice(1))) {
          brokenInternalLinks += 1;
        }
      }
    }

    const inputs = Array.from(
      document.querySelectorAll("input, select, textarea")
    );
    let missingFormLabels = 0;
    for (const input of inputs) {
      const id = input.getAttribute("id");
      const hasFor = id ? Boolean(document.querySelector(`label[for="${id}"]`)) : false;
      const wrapped = Boolean(input.closest("label"));
      const hasAria =
        Boolean((input.getAttribute("aria-label") || "").trim()) ||
        Boolean((input.getAttribute("aria-labelledby") || "").trim());
      if (!hasFor && !wrapped && !hasAria) {
        missingFormLabels += 1;
      }
    }

    const headings = Array.from(
      document.querySelectorAll("h1, h2, h3, h4, h5, h6")
    ).map((h) => Number(h.tagName.slice(1)));
    let headingSkipDetected = false;
    if (headings.length > 0 && headings[0] !== 1) {
      headingSkipDetected = true;
    }
    for (let i = 1; i < headings.length; i += 1) {
      if (headings[i] - headings[i - 1] > 1) {
        headingSkipDetected = true;
      }
    }

    let tapTargetViolations = 0;
    if (doTapTargets) {
      const interactives = Array.from(document.querySelectorAll("a, button"));
      for (const el of interactives) {
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.height > 0 && (r.width < 44 || r.height < 44)) {
          tapTargetViolations += 1;
        }
      }
    }

    return {
      overflow,
      brokenImages,
      clippedPrimary,
      missingSections,
      brokenInternalLinks,
      unsafeUrlSchemes,
      missingAltImages,
      missingFormLabels,
      missingLandmarks,
      headingSkipDetected,
      tapTargetViolations,
    };
  }, checkTapTargets);
}

async function main() {
  const browser = await chromium.launch({ headless: true });
  const browserVersion = `chromium-${browser.version()}`;
  const viewportResults = [];
  let unexpectedExternal = 0;
  let unsafeSchemes = 0;
  let brokenInternal = 0;
  let a11yViolations = [];
  let missingAltTotal = 0;
  let missingLabelsTotal = 0;
  let missingLandmarksAny = false;
  let headingSkipAny = false;
  let keyboardFocusVisible = false;
  let tapTargetTotal = 0;
  let cvOk = false;
  let cvMime = null;
  let cvSha = null;
  let observedHtmlDigest = null;
  let observedContentDigest = null;
  let cvLinkPresent = false;
  let privateDocumentExposed = false;
  const negativeChecks = {};

  try {
    // 1. Positive controls across Desktop / Tablet / Mobile
    for (const vp of viewports) {
      const context = await browser.newContext({
        viewport: { width: vp.width, height: vp.height },
        reducedMotion: "reduce",
      });
      const page = await context.newPage();
      page.setDefaultTimeout(10000);
      await page.route("**/*", (route) => {
        const url = route.request().url();
        if (isAllowedFixtureUrl(url)) {
          return route.continue();
        }
        if (isAllowedMockExternal(url)) {
          return route.fulfill({ status: 200, body: "mocked-ok" });
        }
        unexpectedExternal += 1;
        return route.abort();
      });

      const resp = await page.goto(baseUrl + "/", { waitUntil: "networkidle" });
      if (!resp || new URL(resp.url()).origin !== baseOrigin) {
        unexpectedExternal += 1;
        throw new Error("Unexpected redirect or missing response on fixture root");
      }
      await page.evaluate(() => document.fonts && document.fonts.ready);

      const shot = await page.screenshot({
        path: path.join(outDir, `${vp.name}.png`),
        fullPage: true,
        animations: "disabled",
      });

      const metrics = await inspectPageMetrics(page, vp.name === "mobile");
      brokenInternal += metrics.brokenInternalLinks;
      unsafeSchemes += metrics.unsafeUrlSchemes;
      missingAltTotal = Math.max(missingAltTotal, metrics.missingAltImages);
      missingLabelsTotal = Math.max(missingLabelsTotal, metrics.missingFormLabels);
      missingLandmarksAny = missingLandmarksAny || metrics.missingLandmarks;
      headingSkipAny = headingSkipAny || metrics.headingSkipDetected;
      tapTargetTotal += metrics.tapTargetViolations;

      viewportResults.push({
        name: vp.name,
        width: vp.width,
        height: vp.height,
        horizontal_overflow: metrics.overflow,
        broken_images: metrics.brokenImages,
        clipped_primary: metrics.clippedPrimary,
        missing_required_sections: metrics.missingSections,
        screenshot_sha256: sha256Hex(shot),
      });

      if (vp.name === "desktop") {
        keyboardFocusVisible = await page.evaluate(() => {
          const link = document.querySelector("a[href]");
          if (!link) return false;
          link.focus();
          const style = window.getComputedStyle(link);
          const outlineW = parseFloat(style.outlineWidth || "0");
          const hasOutline = style.outlineStyle !== "none" && outlineW > 0;
          const hasShadow = Boolean(style.boxShadow && style.boxShadow !== "none");
          return document.activeElement === link && (hasOutline || hasShadow);
        });

        await page.addScriptTag({ content: axe.source });
        const axeRes = await page.evaluate(async () => await window.axe.run());
        a11yViolations = axeRes.violations.map((v) => v.id);

        const htmlBuf = await resp.body();
        observedHtmlDigest = sha256Hex(htmlBuf);
        if (expectedHtmlSha256 && observedHtmlDigest !== expectedHtmlSha256) {
          throw new Error("Observed HTML digest mismatch");
        }
        cvLinkPresent = await page.evaluate(
          (targetPath) =>
            Array.from(document.querySelectorAll("a[href]")).some(
              (a) => a.getAttribute("href") === targetPath
            ),
          cvUrlPath
        );
        if (contentUrlPath) {
          const cntResp = await page.request.get(baseUrl + contentUrlPath, {
            maxRedirects: 0,
          });
          if (cntResp.status() !== 200) {
            throw new Error(`Content endpoint returned HTTP ${cntResp.status()}`);
          }
          const cntBuf = await cntResp.body();
          observedContentDigest = sha256Hex(cntBuf);
          if (expectedContentSha256 && observedContentDigest !== expectedContentSha256) {
            throw new Error("Observed content JSON digest mismatch");
          }
        }
        for (const privPath of [
          "/cv/private.pdf",
          "/cv/resume.docx",
          "/vault/state.json",
          "/../secrets.json",
        ]) {
          const privResp = await page.request.get(baseUrl + privPath, {
            maxRedirects: 0,
          });
          if (privResp.status() !== 404) {
            privateDocumentExposed = true;
          }
        }

        const cvResp = await page.request.get(baseUrl + cvUrlPath, {
          maxRedirects: 0,
        });
        const cvBody = await cvResp.body();
        const checked = isValidPdfResponse(
          cvResp.status(),
          cvResp.headers()["content-type"],
          cvBody,
          expectedCvSha256
        );
        cvOk = checked.ok;
        cvMime = checked.mime;
        cvSha = checked.sha;
      }

      await context.close();
    }

    // 2. Six negative controls using shared detection logic
    const negCtx = await browser.newContext({
      viewport: { width: 375, height: 812 },
      reducedMotion: "reduce",
    });
    const negPage = await negCtx.newPage();
    negPage.setDefaultTimeout(10000);
    await negPage.route("**/*", (route) =>
      isAllowedFixtureUrl(route.request().url()) ? route.continue() : route.abort()
    );

    await negPage.goto(baseUrl + "/negative/overflow");
    negativeChecks.overflow_detected = (await inspectPageMetrics(negPage, false)).overflow;

    await negPage.goto(baseUrl + "/negative/broken-link");
    negativeChecks.broken_link_detected =
      (await inspectPageMetrics(negPage, false)).brokenInternalLinks > 0;

    await negPage.goto(baseUrl + "/negative/missing-image");
    negativeChecks.missing_image_detected =
      (await inspectPageMetrics(negPage, false)).brokenImages > 0;

    await negPage.goto(baseUrl + "/negative/a11y");
    const negA11yMetrics = await inspectPageMetrics(negPage, false);
    await negPage.addScriptTag({ content: axe.source });
    const negAxe = await negPage.evaluate(async () => await window.axe.run());
    negativeChecks.a11y_defect_detected =
      negAxe.violations.length > 0 ||
      negA11yMetrics.missingAltImages > 0 ||
      negA11yMetrics.missingFormLabels > 0 ||
      negA11yMetrics.headingSkipDetected;

    await negPage.goto(baseUrl + "/negative/unsafe-link");
    negativeChecks.unsafe_link_detected =
      (await inspectPageMetrics(negPage, false)).unsafeUrlSchemes > 0;

    const badCvResp = await negPage.request.get(baseUrl + "/negative/bad-cv", {
      maxRedirects: 0,
    });
    const badCvBody = await badCvResp.body();
    const badCvCheck = isValidPdfResponse(
      badCvResp.status(),
      badCvResp.headers()["content-type"],
      badCvBody,
      expectedCvSha256
    );
    negativeChecks.bad_cv_detected = !badCvCheck.ok;

    await negCtx.close();
  } finally {
    await browser.close();
  }

  const report = {
    browser_version: browserVersion,
    fixture_id: fixtureId,
    candidate_id: candidateId || undefined,
    observed_html_digest: observedHtmlDigest,
    observed_content_digest: observedContentDigest,
    observed_cv_digest: cvSha,
    cv_link_present: cvLinkPresent,
    viewports: viewportResults,
    a11y: {
      violations_count: a11yViolations.length,
      violation_ids: a11yViolations,
      missing_alt_images: missingAltTotal,
      missing_form_labels: missingLabelsTotal,
      missing_landmarks: missingLandmarksAny,
      heading_skip_detected: headingSkipAny,
      keyboard_focus_visible: keyboardFocusVisible,
      tap_target_violations: tapTargetTotal,
      manual_review_required: true,
    },
    links: {
      broken_internal_links: brokenInternal,
      unsafe_url_schemes: unsafeSchemes,
      unexpected_external_requests: unexpectedExternal,
      private_document_exposed: privateDocumentExposed,
      cv_download_ok: cvOk,
      cv_mime_type: cvMime,
      cv_sha256: cvSha,
    },
    negative_checks: negativeChecks,
  };
  fs.writeFileSync(
    path.join(outDir, "browser_qa_report.json"),
    JSON.stringify(report, null, 2)
  );

  const failedPositive =
    viewportResults.some(
      (v) =>
        v.horizontal_overflow ||
        v.broken_images > 0 ||
        v.clipped_primary ||
        v.missing_required_sections
    ) ||
    a11yViolations.length > 0 ||
    missingAltTotal > 0 ||
    missingLabelsTotal > 0 ||
    missingLandmarksAny ||
    headingSkipAny ||
    !keyboardFocusVisible ||
    tapTargetTotal > 0 ||
    brokenInternal > 0 ||
    unsafeSchemes > 0 ||
    unexpectedExternal > 0 ||
    privateDocumentExposed ||
    !cvOk ||
    (Boolean(candidateId) && !cvLinkPresent);
  const failedNegative = Object.values(negativeChecks).some((ok) => !ok);
  if (failedPositive || failedNegative) {
    console.error(
      "Browser QA checks failed",
      JSON.stringify({ failedPositive, failedNegative, negativeChecks })
    );
    process.exit(1);
  }
  console.log("Browser QA positive and negative controls passed.");
}

main().catch((err) => {
  console.error("Browser QA harness crashed:", err?.message || "unknown");
  process.exit(1);
});

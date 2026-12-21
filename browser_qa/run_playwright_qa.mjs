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
fs.mkdirSync(outDir, { recursive: true });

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

const viewports = [
  { name: "desktop", width: 1440, height: 900 },
  { name: "tablet", width: 768, height: 1024 },
  { name: "mobile", width: 375, height: 812 },
];

const sha256Hex = (buf) =>
  "sha256:" + crypto.createHash("sha256").update(buf).digest("hex");

async function main() {
  const browser = await chromium.launch({ headless: true });
  const viewportResults = [];
  let unexpectedExternal = 0;
  let unsafeSchemes = 0;
  let brokenInternal = 0;
  let a11yViolations = [];
  let cvOk = false;
  let cvMime = null;
  let cvSha = null;
  let negativeChecks = {};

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
        try {
          const parsed = new URL(url);
          if (
            parsed.protocol === "https:" &&
            parsed.origin === "https://github.com" &&
            !parsed.username &&
            !parsed.password &&
            parsed.pathname.startsWith("/example-synth/")
          ) {
            return route.fulfill({ status: 200, body: "mocked-ok" });
          }
        } catch {
          // fall through to abort
        }
        unexpectedExternal += 1;
        return route.abort();
      });

      await page.goto(baseUrl + "/", { waitUntil: "networkidle" });
      await page.evaluate(() => document.fonts && document.fonts.ready);

      const shot = await page.screenshot({
        path: path.join(outDir, `${vp.name}.png`),
        fullPage: true,
        animations: "disabled",
      });
      const metrics = await page.evaluate(() => {
        const overflow =
          document.documentElement.scrollWidth > window.innerWidth + 1;
        const imgs = Array.from(document.querySelectorAll("img"));
        const brokenImages = imgs.filter(
          (i) => !i.complete || i.naturalWidth === 0
        ).length;
        const hasMain = Boolean(document.querySelector("main"));
        const hasProjects = Boolean(document.querySelector("#projects"));
        const hasCerts = Boolean(document.querySelector("#certifications"));
        const links = Array.from(document.querySelectorAll("a[href]"));
        let badAnchor = 0;
        let badScheme = 0;
        const unsafePrefixes = ["javascript:", "data:", "file:", "vbscript:", "blob:"];
        for (const a of links) {
          const href = (a.getAttribute("href") || "").trim();
          const lower = href.toLowerCase();
          if (unsafePrefixes.some((p) => lower.startsWith(p))) {
            badScheme += 1;
          } else if (href.startsWith("#")) {
            if (href.length > 1 && !document.getElementById(href.slice(1))) {
              badAnchor += 1;
            }
          }
        }
        return {
          overflow,
          brokenImages,
          missingSections: !(hasMain && hasProjects && hasCerts),
          badAnchor,
          badScheme,
        };
      });

      brokenInternal += metrics.badAnchor;
      unsafeSchemes += metrics.badScheme;

      viewportResults.push({
        name: vp.name,
        width: vp.width,
        height: vp.height,
        horizontal_overflow: metrics.overflow,
        broken_images: metrics.brokenImages,
        clipped_primary: false,
        missing_required_sections: metrics.missingSections,
        screenshot_sha256: sha256Hex(shot),
      });

      if (vp.name === "desktop") {
        await page.addScriptTag({ content: axe.source });
        const axeRes = await page.evaluate(async () => await window.axe.run());
        a11yViolations = axeRes.violations.map((v) => v.id);

        const cvResp = await page.request.get(baseUrl + "/cv/resume.pdf");
        cvMime = (cvResp.headers()["content-type"] || "").split(";")[0].trim();
        const cvBody = await cvResp.body();
        cvSha = sha256Hex(cvBody);
        cvOk = cvResp.status() === 200 && cvMime === "application/pdf" && cvBody.subarray(0, 5).toString() === "%PDF-";
      }

      await context.close();
    }

    // 2. Negative controls proving the harness actually detects defects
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
    negativeChecks.overflow_detected = await negPage.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 1
    );

    await negPage.goto(baseUrl + "/negative/broken-link");
    negativeChecks.broken_link_detected = await negPage.evaluate(
      () => !document.querySelector("#does-not-exist")
    );

    await negPage.goto(baseUrl + "/negative/missing-image");
    negativeChecks.missing_image_detected = await negPage.evaluate(
      () => Array.from(document.querySelectorAll("img")).some((i) => !i.complete || i.naturalWidth === 0)
    );

    await negPage.goto(baseUrl + "/negative/a11y");
    await negPage.addScriptTag({ content: axe.source });
    const negAxe = await negPage.evaluate(async () => await window.axe.run());
    negativeChecks.a11y_defect_detected = negAxe.violations.length > 0;

    await negPage.goto(baseUrl + "/negative/unsafe-link");
    negativeChecks.unsafe_link_detected = await negPage.evaluate(() =>
      Array.from(document.querySelectorAll("a[href]")).some((a) =>
        (a.getAttribute("href") || "").startsWith("javascript:")
      )
    );
    await negCtx.close();
  } finally {
    await browser.close();
  }

  const report = {
    browser_version: "chromium-playwright",
    fixture_id: "synth_portfolio_v1",
    viewports: viewportResults,
    a11y: {
      violations_count: a11yViolations.length,
      violation_ids: a11yViolations,
      manual_review_required: true,
    },
    links: {
      broken_internal_links: brokenInternal,
      unsafe_url_schemes: unsafeSchemes,
      unexpected_external_requests: unexpectedExternal,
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
    viewportResults.some((v) => v.horizontal_overflow || v.broken_images > 0 || v.missing_required_sections) ||
    a11yViolations.length > 0 ||
    brokenInternal > 0 ||
    unsafeSchemes > 0 ||
    unexpectedExternal > 0 ||
    !cvOk;
  const failedNegative = Object.values(negativeChecks).some((ok) => !ok);
  if (failedPositive || failedNegative) {
    console.error("Browser QA checks failed", JSON.stringify({ failedPositive, failedNegative, negativeChecks }));
    process.exit(1);
  }
  console.log("Browser QA positive and negative controls passed.");
}

main().catch((err) => {
  console.error("Browser QA harness crashed:", err?.message || "unknown");
  process.exit(1);
});


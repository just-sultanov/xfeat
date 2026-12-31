'use strict';

// XF-10 web system test for GPUI 0.3.0 Web WASM (mise run test:system:web).
// Requires Playwright (pinned in mise.toml) and the browsers installed with:
//   mise exec -- playwright install chromium firefox

const fs = require('fs');
const os = require('os');
const path = require('path');
const { chromium, firefox } = require('playwright');

const baseUrl = process.env.XFEAT_WEB_URL;
if (!baseUrl) {
  console.error('XFEAT_WEB_URL is required; set it to the served index.html URL');
  process.exit(1);
}
const browsers = (process.env.XFEAT_WEB_BROWSERS || 'chromium,firefox')
  .split(',')
  .map((value) => value.trim())
  .filter(Boolean);
const evidenceDir = process.env.XFEAT_WEB_EVIDENCE_DIR || '';

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

async function waitForSnapshot(page, predicate, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    last = await page.evaluate(() => (window.xfeat_snapshot ? window.xfeat_snapshot() : null));
    if (last) {
      const parsed = JSON.parse(last);
      if (predicate(parsed)) {
        return parsed;
      }
      last = parsed;
    } else {
      last = 'snapshot unavailable';
    }
    await page.waitForTimeout(25);
  }
  throw new Error(`snapshot predicate timed out; last=${JSON.stringify(last)}`);
}

async function snapshot(page) {
  return JSON.parse(await page.evaluate(() => window.xfeat_snapshot()));
}

async function waitForSettledFrame(page) {
  await page.waitForTimeout(60);
}

async function readClipboard(page) {
  return page.evaluate(async () => {
    try {
      return await navigator.clipboard.readText();
    } catch (error) {
      return `ERROR:${error.name}:${error.message}`;
    }
  });
}

async function writeClipboard(page, text) {
  const result = await page.evaluate(async (value) => {
    try {
      await navigator.clipboard.writeText(value);
      return 'ok';
    } catch (error) {
      return `ERROR:${error.name}:${error.message}`;
    }
  }, text);
  assert(result === 'ok', `clipboard write failed: ${result}`);
}

async function headersFor(page, url) {
  const response = await page.request.get(url);
  const headers = response.headers();
  return {
    coop: headers['cross-origin-opener-policy'] || null,
    coep: headers['cross-origin-embedder-policy'] || null,
    cor: headers['cross-origin-resource-policy'] || null,
  };
}

async function runBrowser(name, launchOptions, contextOptions, configureContext) {
  const browser = name === 'chromium' ? await chromium.launch(launchOptions) : await firefox.launch(launchOptions);
  const pageErrors = [];
  const consoleMessages = [];
  try {
    const context = await browser.newContext(contextOptions);
    try {
      await configureContext(context);
    } catch (error) {
      consoleMessages.push(`configureContext warning: ${error.message}`);
    }
    const page = await context.newPage();
    page.on('pageerror', (error) => pageErrors.push(error.message));
    page.on('console', (message) => consoleMessages.push(`${message.type()}: ${message.text()}`));

    const response = await page.goto(baseUrl, { waitUntil: 'load' });
    const documentHeaders = {
      coop: response.headers()['cross-origin-opener-policy'] || null,
      coep: response.headers()['cross-origin-embedder-policy'] || null,
    };
    const wasmUrl = new URL('xfeat_web_bg.wasm', baseUrl).toString();
    const wasmHeaders = await headersFor(page, wasmUrl);

    await page.waitForFunction(
      () =>
        window.xfeat_ready === true &&
        window.xfeat_snapshot &&
        JSON.parse(window.xfeat_snapshot()).render_count > 0 &&
        document.querySelectorAll('canvas').length === 1,
      null,
      { timeout: 20000 },
    );
    const initial = await snapshot(page);
    assert(initial.row_count === 500, `expected 500 rows, got ${initial.row_count}`);
    assert(initial.focus === 'list', `expected initial focus list, got ${initial.focus}`);

    const isolation = await page.evaluate(() => ({
      cross_origin_isolated: window.crossOriginIsolated,
      shared_array_buffer: typeof SharedArrayBuffer === 'function',
      dom_controls: document.querySelectorAll('[role],button,input,select,a[href],[aria-label]').length,
      canvas_count: document.querySelectorAll('canvas').length,
      textarea_count: document.querySelectorAll('textarea').length,
      canvas_aria_label: document.querySelector('canvas')?.getAttribute('aria-label') ?? null,
      body_text: document.body.innerText.trim(),
    }));
    assert(isolation.cross_origin_isolated === true, `${name}: page is not cross-origin isolated`);
    assert(isolation.shared_array_buffer === true, `${name}: SharedArrayBuffer is unavailable`);
    assert(documentHeaders.coop === 'same-origin', `${name}: document COOP=${documentHeaders.coop}`);
    assert(documentHeaders.coep === 'require-corp', `${name}: document COEP=${documentHeaders.coep}`);
    assert(wasmHeaders.coop === 'same-origin', `${name}: wasm COOP=${wasmHeaders.coop}`);
    assert(wasmHeaders.coep === 'require-corp', `${name}: wasm COEP=${wasmHeaders.coep}`);

    // Keyboard focus (Tab/Shift-Tab), Cyrillic input, IME composition and clipboard.
    await page.keyboard.press('Tab');
    await waitForSnapshot(page, (value) => value.focus === 'input');
    await page.keyboard.press('Tab');
    await waitForSnapshot(page, (value) => value.focus === 'reset_button');
    await page.keyboard.press('Shift+Tab');
    await waitForSnapshot(page, (value) => value.focus === 'input');
    await page.keyboard.press('Tab');
    await waitForSnapshot(page, (value) => value.focus === 'reset_button');
    await page.keyboard.press('Enter');
    const resetOnce = await waitForSnapshot(page, (value) => value.reset_count === 1);
    assert(resetOnce.input_text === '', `${name}: reset did not clear the input`);
    await page.keyboard.press('Shift+Tab');
    await waitForSnapshot(page, (value) => value.focus === 'input');

    const cyrillic = 'Привет, мир';
    await page.keyboard.insertText(cyrillic);
    const typed = await waitForSnapshot(page, (value) => value.input_text === cyrillic);

    await page.evaluate(() => {
      const mirror = document.querySelector('textarea');
      mirror.focus();
      mirror.dispatchEvent(new CompositionEvent('compositionstart', { data: '' }));
      mirror.dispatchEvent(new CompositionEvent('compositionupdate', { data: 'にほ' }));
      mirror.dispatchEvent(new CompositionEvent('compositionend', { data: '日本' }));
    });
    const composed = await waitForSnapshot(page, (value) => value.input_text === `${cyrillic}日本`);
    const composedText = composed.input_text;

    await page.keyboard.press('Meta+A');
    await page.keyboard.press('Meta+C');
    await waitForSettledFrame(page);
    const copied = await readClipboard(page);
    assert(copied === composedText, `${name}: clipboard copy mismatch (${copied})`);

    const pastedText = 'Вставка XFeat';
    await writeClipboard(page, pastedText);
    await page.keyboard.press('Meta+A');
    await page.keyboard.press('Meta+V');
    const pasted = await waitForSnapshot(page, (value) => value.input_text === pastedText);

    if (evidenceDir) {
      fs.mkdirSync(evidenceDir, { recursive: true });
      await page.screenshot({ path: path.join(evidenceDir, `web-${name}.png`) });
    }

    await page.keyboard.press('Shift+Tab');
    await waitForSnapshot(page, (value) => value.focus === 'list');
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('Enter');
    const activated = await waitForSnapshot(page, (value) => value.activated_row === 2);
    await page.keyboard.press('Escape');
    const escaped = await waitForSnapshot(
      page,
      (value) => value.activated_row === null && value.selected_row === 0,
    );

    const fallbackWarning = consoleMessages.some((line) =>
      line.includes('falling back to single-threaded dispatcher'),
    );
    assert(!fallbackWarning, `${name}: WebAssembly threads fell back to single-threaded mode`);
    const localErrors = pageErrors.filter((line) => !line.includes('favicon'));
    assert(localErrors.length === 0, `${name}: page errors: ${localErrors.join(' | ')}`);

    // Scripted 500-row list benchmark in a fresh page.
    const benchmarkUrl = new URL(baseUrl);
    benchmarkUrl.searchParams.set('benchmark', '1');
    const benchmarkPage = await context.newPage();
    benchmarkPage.on('pageerror', (error) => pageErrors.push(error.message));
    benchmarkPage.on('console', (message) => consoleMessages.push(`${message.type()}: ${message.text()}`));
    await benchmarkPage.goto(benchmarkUrl.toString(), { waitUntil: 'load' });
    await waitForSnapshot(benchmarkPage, (value) => value.render_count > 0, 20000);

    let rafProbe = null;
    try {
      await waitForSnapshot(benchmarkPage, (value) => value.benchmark.active, 3000);
      rafProbe = await benchmarkPage.evaluate(
        () =>
          new Promise((resolve) => {
            const started = performance.now();
            let frames = 0;
            function tick(now) {
              frames += 1;
              const elapsed = now - started;
              if (elapsed >= 1500) {
                resolve({
                  frames,
                  elapsed_ms: Math.round(elapsed),
                  fps: frames / (elapsed / 1000),
                });
              } else {
                requestAnimationFrame(tick);
              }
            }
            requestAnimationFrame(tick);
          }),
      );
    } catch (error) {
      rafProbe = { error: error.message };
    }

    const benchmark = await waitForSnapshot(
      benchmarkPage,
      (value) => value.benchmark.done,
      20000,
    );
    assert(benchmark.benchmark.passed === true, `${name}: benchmark did not pass`);
    assert(
      benchmark.benchmark.fps >= benchmark.benchmark.min_fps,
      `${name}: benchmark FPS ${benchmark.benchmark.fps} below ${benchmark.benchmark.min_fps}`,
    );
    assert(
      benchmark.benchmark.row_count === 500,
      `${name}: benchmark row count ${benchmark.benchmark.row_count}`,
    );
    const benchmarkErrors = pageErrors.filter((line) => !line.includes('favicon'));
    assert(
      benchmarkErrors.length === 0,
      `${name}: benchmark page errors: ${benchmarkErrors.join(' | ')}`,
    );

    return {
      browser: name,
      headers: { document: documentHeaders, wasm: wasmHeaders },
      isolation,
      keyboard: {
        focus_cycle: 'list -> input -> reset_button -> input -> reset_button -> input',
        reset_count: resetOnce.reset_count,
        activated_row: activated.activated_row,
        escape: { selected_row: escaped.selected_row, activated_row: escaped.activated_row },
      },
      cyrillic: typed.input_text,
      ime_composition: composedText,
      clipboard: { copy: copied, paste: pasted.input_text },
      page_errors: localErrors,
      console_fallback_warning: fallbackWarning,
      graphics_logs: consoleMessages.filter(
        (line) =>
          line.includes('Browser graphics initialized') ||
          line.includes('WebGPU initialization failed'),
      ),
      benchmark: benchmark.benchmark,
      raf_probe: rafProbe,
      screenshot: evidenceDir ? path.join(evidenceDir, `web-${name}.png`) : null,
    };
  } finally {
    await browser.close();
  }
}

(async () => {
  const results = [];
  const failures = [];

  if (browsers.includes('chromium')) {
    try {
      results.push(
        await runBrowser(
          'chromium',
          {
            headless: true,
            args: [
              '--use-gl=angle',
              '--use-angle=swiftshader',
              '--enable-unsafe-swiftshader',
              '--ignore-gpu-blocklist',
            ],
          },
          { viewport: { width: 1280, height: 800 } },
          async (context) => {
            await context.grantPermissions(['clipboard-read', 'clipboard-write']);
          },
        ),
      );
    } catch (error) {
      failures.push({ browser: 'chromium', error: error.stack || error.message });
    }
  }

  if (browsers.includes('firefox')) {
    const firefoxHome = process.env.XFEAT_WEB_FIREFOX_HOME;
    if (!firefoxHome) {
      failures.push({
        browser: 'firefox',
        error: 'XFEAT_WEB_FIREFOX_HOME is required; set it to a writable directory under the test work directory',
      });
    } else {
      const resolvedFirefoxHome = path.resolve(firefoxHome);
      fs.mkdirSync(resolvedFirefoxHome, { recursive: true });
      const firefoxEnv =
        process.platform === 'darwin'
          ? { ...process.env, CFFIXED_USER_HOME: resolvedFirefoxHome, HOME: resolvedFirefoxHome }
          : process.env;
      try {
        results.push(
          await runBrowser(
            'firefox',
            {
              headless: true,
              env: firefoxEnv,
              firefoxUserPrefs: { 'dom.events.testing.asyncClipboard': true },
            },
            { viewport: { width: 1280, height: 800 } },
            async () => {},
          ),
        );
      } catch (error) {
        failures.push({ browser: 'firefox', error: error.stack || error.message });
      }
    }
  }

  console.log('XF10_WEB_RESULT');
  console.log(JSON.stringify({ url: baseUrl, results, failures }, null, 2));
  if (failures.length > 0) {
    process.exit(1);
  }
})();

#!/usr/bin/env node
/**
 * Install Playwright Chromium unless CI unit jobs opt out.
 * PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 skips the download (unit tests do not need browsers).
 */
if (process.env.PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD === '1') {
  console.log('Skipping Playwright browser download (PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1).');
  process.exit(0);
}

const { execSync } = require('child_process');
execSync('npx playwright install chromium', { stdio: 'inherit' });

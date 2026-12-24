import { defineConfig, devices } from '@playwright/test'

// E2E against the real stack (FastAPI + local sandbox + Vite). Reuses already-running
// servers; otherwise starts them. Missions are stateful, so tests run serially.
const py = process.env.PLAYWRIGHT_BACKEND_PYTHON ?? (process.platform === 'win32' ? '.venv/Scripts/python' : '.venv/bin/python')

export default defineConfig({
  testDir: './e2e',
  timeout: 300_000,
  expect: { timeout: 15_000 },
  workers: 1,
  fullyParallel: false,
  retries: 0,
  reporter: [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]],
  use: {
    baseURL: 'http://127.0.0.1:5173',
    viewport: { width: 1600, height: 1000 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'], viewport: { width: 1600, height: 1000 } } }],
  webServer: [
    {
      command: `"${py}" -m uvicorn app.main:app --host 127.0.0.1 --port 8000`,
      cwd: '../backend',
      url: 'http://127.0.0.1:8000/api/health',
      env: { DATA_SOURCE: 'synthetic', GCP_DISCOVERY: '0', LLM_MODE: 'offline' },
      reuseExistingServer: true,
      timeout: 120_000,
    },
    {
      command: 'npx vite --host 127.0.0.1 --port 5173',
      url: 'http://127.0.0.1:5173',
      reuseExistingServer: true,
      timeout: 120_000,
    },
  ],
})

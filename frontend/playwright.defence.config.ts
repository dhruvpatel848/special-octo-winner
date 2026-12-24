import { defineConfig, devices } from '@playwright/test'

const python = process.env.DEFENCE_E2E_PYTHON ?? (process.platform === 'win32' ? 'python.exe' : 'python3')
const uiPort = 5178
const apiPort = 8098

export default defineConfig({
  testDir: './e2e',
  testMatch: 'defence.spec.ts',
  workers: 1,
  use: { ...devices['Desktop Chrome'], baseURL: `http://127.0.0.1:${uiPort}`, trace: 'off' },
  webServer: [
    {
      command: `"${python}" -m uvicorn app.defence.api:app --host 127.0.0.1 --port ${apiPort}`,
      cwd: '../backend',
      port: apiPort,
      env: { DEFENCE_SANDBOX: '1', DEFENCE_AUTO_SANDBOX: '0' },
    },
    {
      command: `node node_modules/vite/bin/vite.js --port ${uiPort} --strictPort`,
      port: uiPort,
      env: { VITE_API_TARGET: `http://127.0.0.1:${apiPort}` },
    },
  ],
})

import {defineConfig} from 'vite'
import react from '@vitejs/plugin-react'
import {existsSync} from 'node:fs'
const motion = existsSync('fleet/node_modules/gsap')
if (!motion) console.warn('GSAP unavailable. Building native scroll fallback.')
export default defineConfig({
  root:'fleet', publicDir:'../public', plugins:[react()],
  define:{ HAS_GSAP: JSON.stringify(motion) },
  build:{outDir:'../dist-fleet',emptyOutDir:true},
  server:{host:'127.0.0.1',proxy:{'/coverage':'http://127.0.0.1:8091','/projects':'http://127.0.0.1:8091'}}
})

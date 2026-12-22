import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';
export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'vector-gate-python-kit.zip', prefix: 'vector-gate-python-kit' }),
  ],
 base: '/crypto-lab-vector-gate/',
 build: { target: 'es2022' },
 test: { include: ['src/**/*.test.ts', 'tools/**/*.test.mjs'], coverage: { provider: 'v8', include: ['src/crypto/*.ts'], reporter: ['text', 'json-summary'] } }
});

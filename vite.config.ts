import { defineConfig, configDefaults } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  // The shared Challenge panel and its Python runner need modules and newer syntax.
  build: { target: 'es2022' },
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'poly1305-mac-python-kit.zip', prefix: 'poly1305-mac-python-kit' }),
  ],
  base: '/crypto-lab-poly1305-mac/',
  test: {
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
  },
});

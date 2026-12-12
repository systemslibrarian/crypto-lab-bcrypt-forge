import { defineConfig, configDefaults } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-bcrypt-forge/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'bcrypt-forge-python-kit.zip', prefix: 'bcrypt-forge-python-kit' }),
  ],
  build: {
    outDir: 'dist',
    target: 'es2020',
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  },
  test: {
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
  },
});

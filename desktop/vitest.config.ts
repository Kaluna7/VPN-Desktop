import { defineConfig } from 'vitest/config';
import path from 'node:path';

// Tests run without the Tailwind/React Vite plugins: they cover the Electron
// main-process modules and pure helpers, which need no browser environment.
export default defineConfig({
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
      '@shared': path.resolve(__dirname, 'shared'),
    },
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
  },
});

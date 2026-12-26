import { defineConfig } from 'tsdown';

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm'],
  platform: 'node',
  dts: true,
  failOnWarn: true,
  // Notice printed whenever types are emitted with TypeScript 7.
  suppressWarnings: 'TypeScript Go is experimental',
  checks: {
    legacyCjs: false,
  },
  publint: true,
  attw: { profile: 'esm-only' },
});

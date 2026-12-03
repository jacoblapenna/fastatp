import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// The brand (tokens, base styles, the goose) and the theme switch are the
// conductor's own files, used in place and never copied, so a rebrand in
// one place reaches the tutorials' screen and these pages alike.
const conductor = fileURLToPath(new URL('../../tutorials/conductor/src', import.meta.url));

export default defineConfig({
  plugins: [svelte()],
  // The build is the live parts only: one script and one stylesheet with fixed
  // names, which website/build.py carries to /live/ and links from every page
  // with a <!-- @live --> marker. The page itself is the site's, from markdown.
  build: {
    rollupOptions: {
      input: 'src/islands.js',
      output: { entryFileNames: 'islands.js', assetFileNames: 'islands[extname]' },
    },
  },
  resolve: { alias: { $brand: `${conductor}/brand`, $theme: `${conductor}/lib/theme.svelte.js` } },
  // the dev server may read this folder and the conductor's brand files, nothing else in the repo
  server: { fs: { allow: ['.', conductor] } },
});

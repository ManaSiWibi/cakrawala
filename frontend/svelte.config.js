// Svelte compiles components ahead of time at build (vite-plugin-svelte); no compiler ships to the browser.
// `runes: true` makes the compiler reject legacy reactive syntax so output stays on the smaller runes runtime.
export default {
  compilerOptions: {
    runes: true,
  },
};

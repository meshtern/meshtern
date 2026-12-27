import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

export default defineConfig({
  root: import.meta.dirname,
  resolve: { tsconfigPaths: true },
  plugins: [
    tailwindcss(),
    {
      name: "meshtern-select-csp",
      // The viewport and scroll lock otherwise inject <style> elements under default-src 'self'.
      transform(code, id) {
        if (!id.endsWith("/@radix-ui/react-select/dist/index.mjs")) return;
        return code
          .replace(/jsx\(\s*"style",\s*\{\s*dangerouslySetInnerHTML:[\s\S]*?\bnonce\s*\}\s*\),/, "")
          .replace("jsx(RemoveScroll, {", "jsx(RemoveScroll, { removeScrollBar: false,");
      },
    },
  ],
  build: {
    rolldownOptions: {
      output: {
        entryFileNames: "console.js",
        assetFileNames: "console[extname]",
      },
    },
  },
});

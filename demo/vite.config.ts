import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@core": path.resolve(__dirname, "../src/core"),
      "@snippets": path.resolve(__dirname, "../src/http/snippets.ts"),
    },
  },
  server: {
    fs: {
      allow: [".."],
    },
  },
});

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The user guide (../docs) is bundled into the Help page (#126).
const docs = decodeURIComponent(new URL("../docs", import.meta.url).pathname).replace(/^\/(\w:)/, "$1");

// In development the API runs on :8000 (uvicorn); Vite proxies /api to it.
export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@docs": docs } },
  server: {
    port: 5173,
    proxy: { "/api": "http://localhost:8000" },
    fs: { allow: [".", docs] },
  },
  build: { outDir: "dist", sourcemap: false },
});

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The backend (./run.sh starts it on 127.0.0.1:8000) is reached through this proxy, so the page and
// the API share one origin: the login cookie stays SameSite=Strict and no CORS is needed.
const API = `http://127.0.0.1:${process.env.API_PORT ?? "8000"}`;

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "127.0.0.1",
    proxy: { "/api": { target: API, ws: true } },
  },
  build: { outDir: "dist", sourcemap: false },
});

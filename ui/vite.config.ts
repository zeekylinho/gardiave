import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// FastAPI sert ui/dist sur / ; en dev, Vite relaie l'API vers le backend.
export default defineConfig({
  // base absolue : une URL profonde comme /cve/CVE-xxxx doit charger /assets/…
  base: "/",
  plugins: [react()],
  build: { outDir: "dist", emptyOutDir: true },
  server: {
    port: 5173,
    // Toutes les routes de l'API. `/cve/...` n'y est pas : c'est une page.
    proxy: Object.fromEntries(
      ["/advisories", "/alerts", "/api", "/categories", "/channels", "/cycle", "/export", "/families",
        "/health", "/inventory", "/login", "/logout", "/me", "/notify", "/overview", "/runs",
        "/settings", "/technos", "/tracking", "/users"].map((path) => [path, "http://127.0.0.1:8080"])
    ),
  },
});

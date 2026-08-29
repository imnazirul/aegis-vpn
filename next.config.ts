import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Tauri serves the built files from disk, so there is no Node server at runtime.
  output: "export",
  images: { unoptimized: true },
};

export default nextConfig;

import { build } from "esbuild";
import { mkdir, writeFile } from "node:fs/promises";
const config = await build({
  entryPoints: ["src/review/Demo.jsx"],
  format: "iife",
  jsx: "automatic",
  bundle: true,
  write: false,
  outfile: "demo.js",
  target: "es2022",
  define: { "process.env.NODE_ENV": '"production"' },
  minify: true,
});
const read = (ext) => config.outputFiles.find((x) => x.path.endsWith(ext)).text;
await mkdir("public", { recursive: true });
await writeFile(
  "public/TraceSutra-Demo.html",
  `<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>TraceSutra | Offline case review</title>
<style>body{margin:0;background:#0b0e17}${read(".css")}</style></head>
<body><div id="root"></div><script>${read(".js").replace(/<\/script/gi, "<\\/script")}</script></body></html>`,
);

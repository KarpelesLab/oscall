#!/usr/bin/env node
// Runs a wasm32-wasip1 binary with Node's WASI, for local testing where
// wasmtime is not installed (CI uses wasmtime):
//
//   CARGO_TARGET_WASM32_WASIP1_RUNNER="node scripts/wasi-run.mjs" \
//       cargo test --target wasm32-wasip1
//
// The current directory is preopened as `.`, like `wasmtime --dir=.`.
import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";

process.removeAllListeners("warning");
const [file, ...args] = process.argv.slice(2);
const wasi = new WASI({
  version: "preview1",
  args: [file, ...args],
  env: process.env,
  preopens: { ".": process.cwd() },
  returnOnExit: true,
});
const module = await WebAssembly.compile(await readFile(file));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
process.exit(wasi.start(instance));

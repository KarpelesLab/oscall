#!/usr/bin/env node
// Runs a wasm32-unknown-unknown test binary built with the `wasm-random-fill`
// feature, providing `oscall.random_fill` from the Web Crypto API:
//
//   CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER="node scripts/wasm-run.mjs" \
//       cargo test --features wasm-random-fill --target wasm32-unknown-unknown --test rand
//
// The target has no standard output: the harness prints nothing, and a
// failed test shows as a trap. The exit status is 0 when every test passed.
//
// `randomFill` below is what any host (a browser, Deno, a worker) gives the
// module as `oscall.random_fill`; `memory` is the instance's exported memory.
import { readFile } from "node:fs/promises";

function randomFill(memory) {
  return (ptr, len) => {
    try {
      // oscall never asks for more than the 65536 bytes getRandomValues
      // fills at once. Views of shared memory are refused: fill a copy.
      const target = new Uint8Array(memory().buffer, ptr >>> 0, len >>> 0);
      if (target.buffer instanceof ArrayBuffer) {
        crypto.getRandomValues(target);
      } else {
        target.set(crypto.getRandomValues(new Uint8Array(target.length)));
      }
      return 0;
    } catch {
      return 29; // EIO
    }
  };
}

const [file] = process.argv.slice(2);
const module = await WebAssembly.compile(await readFile(file));
let instance;
instance = await WebAssembly.instantiate(module, {
  oscall: { random_fill: randomFill(() => instance.exports.memory) },
});
try {
  instance.exports.main(0, 0);
} catch (e) {
  console.error(`${file}: ${e}`);
  process.exit(101);
}

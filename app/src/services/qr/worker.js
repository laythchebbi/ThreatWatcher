// Decoder worker: one per message, started by index.js with an empty environment and heap
// limits. Network globals go before any decoder loads, so nothing in here can call out.
const { parentPort, workerData } = require("node:worker_threads");

/** @type {any} */
const g = globalThis;
for (const name of ["fetch", "WebSocket", "EventSource", "XMLHttpRequest"]) {
  try {
    delete g[name];
  } catch {
    // not configurable: shadow it below
  }
  if (typeof g[name] !== "undefined") g[name] = undefined;
}

async function main() {
  if (workerData && workerData.probe) {
    parentPort.postMessage({
      type: "probe",
      envKeys: Object.keys(process.env).length,
      fetch: typeof g.fetch,
      WebSocket: typeof g.WebSocket,
    });
    return;
  }
  const { decodeMessage } = require("./decode");
  await decodeMessage(
    workerData.message,
    workerData.limits,
    (event) => parentPort.postMessage(event),
    workerData.exclude
  );
  parentPort.postMessage({ type: "done" });
}

main().catch((err) => {
  parentPort.postMessage({
    type: "failed",
    message: err instanceof Error ? err.message : String(err),
  });
});

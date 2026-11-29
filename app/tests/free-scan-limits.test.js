require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createWindow, createQueue } = require("../src/services/free-scan/limits");

test("a window counts per key and resets after windowMs", () => {
  let t = 1000;
  const w = createWindow({ windowMs: 100, max: 2, now: () => t });
  assert.equal(w.hit("a"), true);
  assert.equal(w.hit("a"), true);
  assert.equal(w.hit("a"), false);
  assert.equal(w.hit("b"), true);
  assert.equal(w.peek("a"), false);
  assert.equal(w.peek("c"), true);
  t += 100;
  assert.equal(w.hit("a"), true);
  w.reset();
  assert.equal(w.hit("a"), true);
});

test("peek does not consume", () => {
  const w = createWindow({ windowMs: 1000, max: 1 });
  assert.equal(w.peek("k"), true);
  assert.equal(w.peek("k"), true);
  assert.equal(w.hit("k"), true);
  assert.equal(w.peek("k"), false);
});

test("the queue runs at most `concurrency` jobs and refuses past `max` waiting or running", async () => {
  const q = createQueue({ concurrency: 2, max: 3 });
  let running = 0;
  let peak = 0;
  const gates = [];
  const job = () =>
    new Promise((resolve) => {
      running += 1;
      peak = Math.max(peak, running);
      gates.push(() => {
        running -= 1;
        resolve();
      });
    });
  assert.equal(q.push(job), true);
  assert.equal(q.push(job), true);
  assert.equal(q.push(job), true); // waits
  assert.equal(q.push(job), false); // queue full
  assert.equal(q.size(), 3);
  await new Promise((r) => setImmediate(r));
  assert.equal(running, 2);
  gates.shift()();
  await new Promise((r) => setImmediate(r));
  assert.equal(running, 2);
  while (gates.length) gates.shift()();
  await q.drain();
  assert.equal(peak, 2);
  assert.equal(q.size(), 0);
});

test("a failing job does not stop the queue", async () => {
  const q = createQueue({ concurrency: 1, max: 5 });
  let ran = false;
  q.push(async () => {
    throw new Error("boom");
  });
  q.push(async () => {
    ran = true;
  });
  await q.drain();
  assert.equal(ran, true);
});

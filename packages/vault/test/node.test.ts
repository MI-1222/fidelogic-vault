/**
 * Node.js 向けの入口 (`node.ts`、`node-port.ts`、`node-worker.ts`) のテスト。
 *
 * 実際の Wasm での一連の操作は、`worker_threads` の足場を使う結合テストと、
 * 組み立てた配布物を使う `package.test.ts` が確かめる。
 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Worker } from "node:worker_threads";
import * as node from "../src/node.ts";
import { wrapNodeWorker } from "../src/node-port.ts";
import type { EndpointListener } from "../src/protocol.ts";

/** `source` を実行する Worker を包み、通知の記録と終了を返す。 */
function startScript(source: string) {
  const worker = new Worker(source, { eval: true });
  const events: string[] = [];
  const messages: unknown[] = [];
  const listener: EndpointListener = {
    message: (data) => {
      events.push("message");
      messages.push(data);
    },
    failure: () => events.push("failure"),
  };
  const port = wrapNodeWorker(worker);
  port.listen(listener);
  const exited = new Promise<number>((resolve) => worker.once("exit", resolve));
  return { port, events, messages, exited };
}

describe("Node.js の入口", () => {
  test("公開するのは createNodeWorker だけである", () => {
    assert.deepEqual(Object.keys(node), ["createNodeWorker"]);
    assert.equal(typeof node.createNodeWorker, "function");
  });

  test("Worker の外で読み込むと、起動に失敗する", async () => {
    await assert.rejects(import("../src/node-worker.ts"), /Worker の外で読み込んだ/);
  });
});

describe("worker_threads の Worker の包み", () => {
  test("要求を転送付きで送り、通知を受け取る", async () => {
    const { port, events, messages } = startScript(`
      const { parentPort } = require("node:worker_threads");
      parentPort.on("message", (buffer) => parentPort.postMessage(buffer.byteLength));
    `);
    const buffer = new ArrayBuffer(8);

    port.postMessage(buffer, [buffer]);
    while (messages.length === 0) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }

    assert.equal(buffer.byteLength, 0);
    assert.deepEqual(messages, [8]);
    assert.deepEqual(events, ["message"]);
    port.terminate();
  });

  test("捕捉されない例外は、内容を渡さない故障になる", async () => {
    const { events, messages, exited } = startScript(`throw new Error("canary-error");`);

    await exited;
    await new Promise((resolve) => setImmediate(resolve));

    assert.deepEqual(messages, []);
    assert.deepEqual(events, ["failure", "failure"]);
  });

  test("Worker の中からの終了は、故障になる", async () => {
    const { events, exited } = startScript(`process.exit(0);`);

    await exited;
    await new Promise((resolve) => setImmediate(resolve));

    assert.deepEqual(events, ["failure"]);
  });

  test("停止すると Worker が終了する", async () => {
    const { port, exited } = startScript(`setInterval(() => {}, 1000);`);

    port.terminate();

    assert.equal(typeof (await exited), "number");
  });
});

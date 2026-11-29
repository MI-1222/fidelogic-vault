/** Worker の入口 `worker.ts` が、グローバルスコープのイベントを扱うことのテスト。 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";

const EMPTY_MODULE = new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));

/** 入口を、模擬のグローバルスコープで読み込み直す。 */
async function loadEntry(label: string) {
  const handlers = new Map<string, (event: unknown) => void>();
  const posted: unknown[] = [];
  Object.defineProperty(globalThis, "self", {
    configurable: true,
    value: {
      addEventListener: (type: string, handler: (event: unknown) => void) => {
        handlers.set(type, handler);
      },
      postMessage: (message: unknown) => posted.push(message),
    },
  });
  // クエリを変えると、同じモジュールがもう一度評価される。
  await import(`../src/worker.ts?${label}`);
  return { handlers, posted };
}

const settle = () => new Promise((resolve) => setImmediate(resolve));

describe("Worker の入口", () => {
  test("要求を受け取り、実際のインスタンス化の結果を返す", async () => {
    const { handlers, posted } = await loadEntry("message");

    handlers.get("message")?.({ data: { id: 1, op: "init", module: EMPTY_MODULE } });
    await settle();

    // 空のモジュールはエクスポートを持たないため、初期化に失敗する。
    assert.deepEqual(posted, [{ type: "fatal" }]);
  });

  for (const type of ["error", "unhandledrejection"]) {
    test(`${type} は既定の伝播を止め、内容を含まない fatal にする`, async () => {
      const { handlers, posted } = await loadEntry(type);
      let prevented = 0;

      handlers.get(type)?.({
        message: "canary-error",
        reason: "canary-reason",
        preventDefault: () => {
          prevented += 1;
        },
      });

      assert.equal(prevented, 1);
      assert.deepEqual(posted, [{ type: "fatal" }]);
    });
  }

  test("受け取れないメッセージは fatal にする", async () => {
    const { handlers, posted } = await loadEntry("messageerror");

    handlers.get("messageerror")?.({});

    assert.deepEqual(posted, [{ type: "fatal" }]);
  });
});

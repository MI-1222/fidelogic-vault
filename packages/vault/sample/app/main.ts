/**
 * サンプル SPA の画面。
 *
 * 秘密 (パスワード、リカバリーコード、秘密のフィールドの値) は、入力欄の文字列を `TextEncoder` で `Uint8Array` にして SDK に渡す。
 * 入力欄の値と、画面に表示した平文は JavaScript の文字列と DOM に残り、SDK は消去できない。
 * 表示はすべて `textContent` で行い、HTML として解釈させない。
 */
import {
  type EntrySummary,
  type LockReason,
  SessionWorkerError,
  VaultClient,
  VaultError,
  VaultLoadError,
  type VaultMetadata,
} from "../../src/index.ts";
import { indexedDbTarget, opfsTarget } from "./targets.ts";
import { SampleError } from "./errors.ts";
import { createStoredVault, OpenedVault, type VaultTarget } from "./vault-service.ts";
import { moduleWorkerFactory } from "./worker-policy.ts";

/** ビルドの工程が埋め込む、`vault.wasm` の SRI のハッシュ。 */
declare const VAULT_WASM_INTEGRITY: string;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function element<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (found === null) {
    throw new Error(`画面の要素 ${id} の検索に失敗しました。`);
  }
  return found as T;
}

const status = element<HTMLParagraphElement>("status");
const storeSelect = element<HTMLSelectElement>("store");
const lockedView = element<HTMLElement>("locked-view");
const unlockedView = element<HTMLElement>("unlocked-view");
const unlockForm = element<HTMLFormElement>("unlock-form");
const unlockSecret = element<HTMLInputElement>("unlock-secret");
const createForm = element<HTMLFormElement>("create-form");
const createPassword = element<HTMLInputElement>("create-password");
const recoveryPanel = element<HTMLElement>("recovery-panel");
const recoveryCode = element<HTMLElement>("recovery-code");
const recoveryConfirm = element<HTMLButtonElement>("recovery-confirm");
const epochOutput = element<HTMLOutputElement>("epoch");
const dirtyMark = element<HTMLElement>("dirty");
const entryList = element<HTMLUListElement>("entries");
const entryForm = element<HTMLFormElement>("entry-form");
const entryInputs = {
  title: element<HTMLInputElement>("entry-title"),
  username: element<HTMLInputElement>("entry-username"),
  url: element<HTMLInputElement>("entry-url"),
  password: element<HTMLInputElement>("entry-password"),
} as const;

let client: VaultClient | undefined;
/** `VaultClient.load` の失敗。以後の操作は、この失敗で失敗させる。 */
let loadFailure: unknown;
let opened: OpenedVault | undefined;

/** 失敗の固定のメッセージ。 */
const SAMPLE_MESSAGES: Record<SampleError["code"], string> = {
  busy: "この Vault は別のタブで開かれています。",
  notFound: "保管先に Vault がありません。",
  alreadyExists: "保管先には既に Vault があります。",
  conflict: "保管先の Vault が別の書き込みで変わりました。施錠して開き直してください。",
  corrupted: "保管先の Vault を読めません。",
  writeFailed:
    "保管先への書き込みに失敗しました。保管先は変わっていないため、もう一度実行できます。",
  unavailable: "この環境では、選んだ保管先を使えません。",
  closed: "施錠した Vault は操作できません。開き直してください。",
};

/** SDK が自動で施錠した理由ごとの表示。保存していない変更が失われたことを、すべてに含める。 */
const AUTO_LOCK_MESSAGES: Record<LockReason, string> = {
  expired:
    "無操作の期限か再認証の連続失敗により、自動で施錠しました。保存していない変更は失われました。",
  hidden: "タブが隠れたため、自動で施錠しました。保存していない変更は失われました。",
  pagehide: "ページを離れたため、自動で施錠しました。保存していない変更は失われました。",
};

/** 失敗をメッセージとコードにする。 */
function describeFailure(error: unknown): { message: string; code: string } {
  if (error instanceof SampleError) {
    return { message: SAMPLE_MESSAGES[error.code], code: error.code };
  }
  if (error instanceof VaultError) {
    switch (error.code) {
      case "authenticationFailed":
        return { message: "解錠に失敗しました。", code: error.code };
      case "rollbackDetected":
        return {
          message: "保管先の Vault の世代がセッションと一致しません。施錠して開き直してください。",
          code: error.code,
        };
      default:
        return { message: "Vault の操作に失敗しました。", code: error.code };
    }
  }
  if (error instanceof SessionWorkerError || error instanceof VaultLoadError) {
    // SDK のメッセージは種類ごとに固定で、原因の例外や可変の値を含まないため、そのまま表示できる。
    return { message: error.message, code: error.code };
  }
  return { message: "予期しない失敗が起きました。", code: "unexpected" };
}

/** 状態の表示を更新する。`data-sequence` は操作が終わるたびに 1 つ増える。 */
function report(message: string, code = ""): void {
  status.textContent = message;
  status.dataset["code"] = code;
  status.dataset["state"] = "ready";
  status.dataset["sequence"] = String(Number(status.dataset["sequence"] ?? "0") + 1);
}

/** 操作の間はボタンを無効にし、結果を状態の表示に出す。 */
async function run(operation: () => Promise<string>): Promise<void> {
  const buttons = [...document.querySelectorAll("button")].filter(
    (button) => button !== recoveryConfirm,
  );
  for (const button of buttons) {
    button.disabled = true;
  }
  status.dataset["state"] = "busy";
  try {
    report(await operation());
  } catch (error) {
    const { message, code } = describeFailure(error);
    report(message, code);
  } finally {
    for (const button of buttons) {
      button.disabled = false;
    }
  }
}

/** 入力欄の値を UTF-8 のバイト列にし、入力欄を空にする。 */
function takeInput(input: HTMLInputElement): Uint8Array {
  const bytes = encoder.encode(input.value);
  input.value = "";
  return bytes;
}

/** 選んでいる保管先を開く。 */
function selectedTarget(): Promise<VaultTarget> {
  return storeSelect.value === "opfs" ? opfsTarget() : indexedDbTarget();
}

function requireClient(): VaultClient {
  if (client === undefined) {
    throw loadFailure ?? new SampleError("unavailable");
  }
  return client;
}

/** リカバリーコードを表示し、「控えました」が押されるまで待つ。表示は押された後に消す。 */
function presentRecoveryCode(code: Uint8Array): Promise<void> {
  recoveryCode.textContent = decoder.decode(code);
  recoveryPanel.hidden = false;
  report("リカバリーコードを控えてください。");
  return new Promise((resolve) => {
    recoveryConfirm.addEventListener(
      "click",
      () => {
        recoveryCode.textContent = "";
        recoveryPanel.hidden = true;
        resolve();
      },
      { once: true },
    );
  });
}

function showMetadata(metadata: VaultMetadata, dirty: boolean): void {
  epochOutput.textContent = String(metadata.epoch);
  dirtyMark.hidden = !dirty;
}

function textOf(value: Uint8Array | undefined): string {
  return value === undefined ? "" : decoder.decode(value);
}

/** 1 件のエントリの行を作る。 */
function entryRow(session: OpenedVault, entry: EntrySummary): HTMLLIElement {
  const row = document.createElement("li");
  row.dataset["entryId"] = entry.entryId;
  for (const [name, value] of [
    ["title", textOf(entry.title) || "(無題)"],
    ["username", textOf(entry.username)],
    ["url", textOf(entry.url)],
  ] as const) {
    const cell = document.createElement("span");
    cell.className = name;
    cell.textContent = value;
    row.append(cell);
  }
  if (entry.secretFields.password) {
    const revealed = document.createElement("output");
    revealed.className = "password";
    const reveal = document.createElement("button");
    reveal.type = "button";
    reveal.textContent = "パスワードを表示";
    reveal.addEventListener("click", () =>
      run(async () => {
        // 表示した文字列は消去できない。施錠で DOM から取り除く。
        revealed.textContent = await session.session.withSecretField(
          entry.entryId,
          "password",
          (value) => decoder.decode(value),
        );
        return "パスワードを表示しました。";
      }),
    );
    row.append(reveal, revealed);
  }
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "delete";
  remove.textContent = "削除";
  remove.addEventListener("click", () =>
    run(async () => {
      await session.session.deleteEntry(entry.entryId);
      await render(session, true);
      return "エントリを削除しました。保存すると保管先に反映されます。";
    }),
  );
  row.append(remove);
  return row;
}

/**
 * 解錠中の画面を、セッションの内容で描き直す。
 *
 * 一覧の取得を待つ間に施錠された場合 (`pagehide` など) は、描き直さない。
 */
async function render(session: OpenedVault, dirty: boolean): Promise<void> {
  const entries = await session.session.listEntries();
  if (opened !== session) {
    return;
  }
  entryList.replaceChildren(...entries.map((entry) => entryRow(session, entry)));
  showMetadata(session.session.metadata, dirty);
  lockedView.hidden = true;
  unlockedView.hidden = false;
}

/**
 * 施錠の画面に戻し、解錠中に表示した値と、送信していない入力を DOM から取り除く。
 *
 * 作成の途中に表示したリカバリーコードは、ここでは消さない。作成は、利用者が控えたことを確かめるまで決着しないためである。
 */
function showLocked(): void {
  entryList.replaceChildren();
  entryForm.reset();
  unlockForm.reset();
  createForm.reset();
  epochOutput.textContent = "";
  unlockedView.hidden = true;
  lockedView.hidden = false;
  storeSelect.disabled = false;
}

/** 施錠の画面に戻してから、開いている Vault を閉じる。閉じることに失敗しても、画面は施錠の状態になる。 */
async function closeOpened(): Promise<void> {
  const current = opened;
  opened = undefined;
  showLocked();
  await current?.close();
}

/**
 * SDK が自動で施錠したときの後始末。ユーザーの施錠と同じく、画面を戻し、`close` でロックを解放する。
 *
 * SDK は Worker を止めるだけで、ロックは解放しない。ここで解放しなければ、画面は解錠状態のまま残り、
 * 別のタブも同じ Vault を開けない。
 * `opened` が対象でない場合は、何もしない。ユーザーの施錠や、`pagehide` の `closeOpened` が先に処理した場合である。
 */
function handleAutoLocked(reason: LockReason, vault: OpenedVault): void {
  if (opened !== vault) {
    return;
  }
  closeOpened().then(
    () => report(AUTO_LOCK_MESSAGES[reason], `autoLocked:${reason}`),
    (error: unknown) => {
      // 画面は施錠の状態になっている。施錠の理由も、失敗の表示に添える。
      const { message, code } = describeFailure(error);
      report(`${AUTO_LOCK_MESSAGES[reason]}${message}`, code);
    },
  );
}

createForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const password = takeInput(createPassword);
  void run(async () => {
    try {
      const metadata = await createStoredVault(
        requireClient(),
        await selectedTarget(),
        password,
        presentRecoveryCode,
      );
      return `Vault を作成して保管しました (世代 ${metadata.epoch})。`;
    } finally {
      // 保管先を開く前に失敗した場合も、パスワードの配列を残さない。
      password.fill(0);
    }
  });
});

unlockForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const method = (event.submitter as HTMLButtonElement | null)?.value;
  const secret = takeInput(unlockSecret);
  void run(async () => {
    try {
      const candidate = await OpenedVault.open(
        requireClient(),
        await selectedTarget(),
        handleAutoLocked,
      );
      // 解錠の途中でページを離れた場合も、`pagehide` で閉じられるようにする。
      opened = candidate;
      storeSelect.disabled = true;
      try {
        if (method === "recovery") {
          await candidate.session.unlockWithRecoveryCode(secret);
        } else {
          await candidate.session.unlockWithPassword(secret);
        }
        await render(candidate, false);
        // 作成の欄に入力したまま解錠した場合も、送信していないパスワードを DOM に残さない。
        createForm.reset();
      } catch (error) {
        if (opened === candidate) {
          await closeOpened();
        }
        throw error;
      }
      return "解錠しました。";
    } finally {
      // SDK に渡す前に失敗した場合も、秘密の配列を残さない。
      secret.fill(0);
    }
  });
});

entryForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const fields: Record<string, Uint8Array> = {};
  for (const [name, input] of Object.entries(entryInputs)) {
    const value = takeInput(input);
    // 空の値はフィールドの削除を意味するため、追加では渡さない。
    if (value.length > 0) {
      fields[name] = value;
    }
  }
  void run(async () => {
    const session = opened;
    if (session === undefined) {
      throw new SampleError("notFound");
    }
    await session.session.upsertEntry(fields);
    await render(session, true);
    return "エントリを追加しました。保存すると保管先に反映されます。";
  });
});

element<HTMLButtonElement>("save").addEventListener("click", () =>
  run(async () => {
    const session = opened;
    if (session === undefined) {
      throw new SampleError("notFound");
    }
    const metadata = await session.save();
    showMetadata(metadata, false);
    return `保存しました (世代 ${metadata.epoch})。`;
  }),
);

element<HTMLButtonElement>("lock").addEventListener("click", () =>
  run(async () => {
    await closeOpened();
    return "施錠しました。";
  }),
);

// ページを離れるときも、Worker の消去を依頼する。ロックはページの破棄で解放される。
// ページが破棄されずに戻る場合に備えて、施錠と破棄の確認の失敗を表示する。
addEventListener("pagehide", () => {
  closeOpened().catch((error: unknown) => {
    const { message, code } = describeFailure(error);
    report(message, code);
  });
});

void run(async () => {
  try {
    client = await VaultClient.load(
      { integrity: VAULT_WASM_INTEGRITY },
      {
        createWorker: moduleWorkerFactory(new URL("./worker.js", import.meta.url)),
      },
    );
  } catch (error) {
    loadFailure = error;
    throw error;
  }
  return "準備ができました。";
});

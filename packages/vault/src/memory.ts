/**
 * Wasm の線形メモリの読み書きと、受け渡しに使う領域の寿命の管理。
 *
 * 線形メモリが拡張されると、以前に作ったビューは長さ 0 になり、書き込みは例外にならずに失われる。
 * そのため、ビューは保持せず、読み書きのたびに {@link viewOf} で作り直す。
 *
 * エクスポートは {@link LinearMemory.call} で呼ぶ。
 * エクスポートから例外が出ると、モジュールは後処理を終えずに停止しているため、
 * 同じインスタンスはそれ以後使わない。
 *
 * @example
 * ```ts
 * const bytes = memory.scope((scope) => {
 *   const input = scope.input(source);
 *   const output = scope.hostBuffer();
 *   const status = memory.call((e) => e.some_export, input.ptr, input.len, output.outPtr);
 *   return scope.copyHostBuffer(output);
 * });
 * ```
 */

/**
 * 領域の管理と読み書きに使う、Wasm モジュールのエクスポート。
 *
 * 関数はレシーバー (`this`) を指定せずに呼び出す。
 */
export interface AllocatorExports {
  readonly memory: WebAssembly.Memory;
  /** ゼロで初期化した領域を確保する。失敗は 0。 */
  fidelogic_wasm_alloc(len: number): number;
  /** 領域をゼロ消去してから解放する。成功は 0。 */
  fidelogic_wasm_dealloc(ptr: number, len: number): number;
}

/** 線形メモリ上の領域。長さが 0 の領域のポインタは 0 である。 */
export interface Region {
  readonly ptr: number;
  readonly len: number;
}

/**
 * モジュールが可変長の出力 (ポインタと長さの組) を書き込む出力引数。
 *
 * 1 つの出力引数は、1 回の呼び出しにだけ使う。使い回すと、先の出力の領域が解放されない。
 */
export interface HostBufferSlot {
  /** エクスポートの出力引数に渡すポインタ。 */
  readonly outPtr: number;
}

/** 線形メモリの操作の失敗の種類。 */
export type LinearMemoryErrorCode =
  | "allocationFailed"
  | "deallocationFailed"
  | "instanceDiscarded"
  | "scopeClosed";

const ERROR_MESSAGES: Record<LinearMemoryErrorCode, string> = {
  allocationFailed: "Wasm の領域の確保に失敗しました。",
  deallocationFailed: "Wasm の領域の解放に失敗しました。",
  instanceDiscarded: "使用できなくなった Wasm のインスタンスへの操作に失敗しました。",
  scopeClosed: "終了したスコープへの操作に失敗しました。",
};

/** 線形メモリの操作の失敗。メッセージは種類ごとに固定で、可変の値を含まない。 */
export class LinearMemoryError extends Error {
  readonly code: LinearMemoryErrorCode;

  constructor(code: LinearMemoryErrorCode) {
    super(ERROR_MESSAGES[code]);
    this.name = "LinearMemoryError";
    this.code = code;
  }
}

/** wasm32 のアドレス空間で表せる長さの上限。 */
const MAX_REGION_LEN = 0xffff_ffff;

/** 出力引数の大きさ。32 ビットのポインタと長さの組である。 */
const HOST_BUFFER_SLOT_LEN = 8;

/**
 * 現在の線形メモリの `[ptr, ptr + len)` を指すビューを作る。
 *
 * ビューは、次にエクスポートを呼ぶか確保するまでの間だけ使う。保持してはならない。
 *
 * @param ptr 先頭のアドレス。Wasm から渡る符号付きの値は、符号なしに直して扱う。
 * @param len バイト長。`ptr` と同じく符号なしに直して扱う。
 * @throws {RangeError} 範囲が線形メモリを超える場合。
 */
export function viewOf(
  memory: WebAssembly.Memory,
  ptr: number,
  len: number,
): Uint8Array<ArrayBuffer> {
  return new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0);
}

/**
 * 1 回の受け渡しで使う領域をまとめて扱う。{@link LinearMemory.scope} が作る。
 *
 * 確保した領域と、出力引数が指す領域は、スコープの終了時に解放する。
 * スコープの終了後の操作は `scopeClosed`、
 * インスタンスが使えなくなった後の操作は `instanceDiscarded` の {@link LinearMemoryError} になる。
 */
export interface MemoryScope {
  /**
   * ゼロで初期化した領域を確保する。長さが 0 の場合は、モジュールを呼ばずに空の領域を返す。
   *
   * @throws {LinearMemoryError} `allocationFailed`: 長さが不正か、確保できない場合。
   */
  alloc(len: number): Region;

  /**
   * 領域を確保して `bytes` を複製する。
   *
   * 複製元の消去は呼び出し元の責任である。
   *
   * @param bytes JavaScript のヒープ上の配列。線形メモリのビューは渡さない (確保で無効になりうる)。
   * @throws {LinearMemoryError} `allocationFailed`: 確保できない場合。
   */
  input(bytes: Uint8Array): Region;

  /**
   * 空の出力引数を確保する。
   *
   * @throws {LinearMemoryError} `allocationFailed`: 確保できない場合。
   */
  hostBuffer(): HostBufferSlot;

  /** 領域の内容を、JavaScript のヒープへ複製する。複製の消去は呼び出し元の責任である。 */
  copy(region: Region): Uint8Array<ArrayBuffer>;

  /**
   * 領域の先頭の 32 ビット符号なし整数を、リトルエンディアンで読み出す。
   *
   * @throws {RangeError} 領域が 4 バイトに満たない場合。
   */
  readU32(region: Region): number;

  /**
   * 出力引数が指す領域の内容を、JavaScript のヒープへ複製する。出力が空の場合は長さ 0 の配列。
   *
   * 複製の消去は呼び出し元の責任である。
   */
  copyHostBuffer(slot: HostBufferSlot): Uint8Array<ArrayBuffer>;
}

/** {@link MemoryScope} の実装。 */
class Scope<E extends AllocatorExports> implements MemoryScope {
  readonly #owner: LinearMemory<E>;
  readonly #memory: WebAssembly.Memory;
  readonly #discard: () => void;
  /** このスコープが確保した領域。 */
  readonly #regions: Region[] = [];
  /** 出力引数。指す領域も解放の対象である。 */
  readonly #slots: HostBufferSlot[] = [];
  #closed = false;

  constructor(owner: LinearMemory<E>, memory: WebAssembly.Memory, discard: () => void) {
    this.#owner = owner;
    this.#memory = memory;
    this.#discard = discard;
  }

  alloc(len: number): Region {
    this.#assertUsable();
    // 範囲外の値は、Wasm の境界で別の長さに丸められるため、渡す前に拒否する。
    if (!Number.isInteger(len) || len < 0 || len > MAX_REGION_LEN) {
      throw new LinearMemoryError("allocationFailed");
    }
    if (len === 0) {
      return { ptr: 0, len: 0 };
    }
    const ptr = this.#owner.call((e) => e.fidelogic_wasm_alloc, len) >>> 0;
    if (ptr === 0) {
      throw new LinearMemoryError("allocationFailed");
    }
    const region = { ptr, len };
    this.#regions.push(region);
    return region;
  }

  input(bytes: Uint8Array): Region {
    const region = this.alloc(bytes.length);
    viewOf(this.#memory, region.ptr, region.len).set(bytes);
    return region;
  }

  hostBuffer(): HostBufferSlot {
    const slot = { outPtr: this.alloc(HOST_BUFFER_SLOT_LEN).ptr };
    this.#slots.push(slot);
    return slot;
  }

  copy(region: Region): Uint8Array<ArrayBuffer> {
    this.#assertUsable();
    return viewOf(this.#memory, region.ptr, region.len).slice();
  }

  readU32(region: Region): number {
    this.#assertUsable();
    return this.#dataView(region.ptr, region.len).getUint32(0, true);
  }

  copyHostBuffer(slot: HostBufferSlot): Uint8Array<ArrayBuffer> {
    this.#assertUsable();
    return this.copy(this.#readSlot(slot));
  }

  /**
   * スコープを終了し、出力引数が指す領域と、確保した領域を解放する。
   *
   * 途中で失敗しても残りの領域を処理し、最初の失敗を送出する。
   */
  close(): void {
    this.#closed = true;
    let failure: { error: unknown } | undefined;
    const attempt = (release: () => void): void => {
      try {
        release();
      } catch (error) {
        failure ??= { error };
      }
    };
    // 出力引数の中身は、出力引数の領域を解放する前に読む。
    for (const slot of this.#slots) {
      attempt(() => {
        const output = this.#readSlot(slot);
        if (output.ptr !== 0 || output.len !== 0) {
          this.#release(output);
        }
      });
    }
    for (const region of this.#regions.reverse()) {
      attempt(() => this.#release(region));
    }
    if (failure !== undefined) {
      throw failure.error;
    }
  }

  /** 領域を解放する。インスタンスが使えない場合は、モジュールを呼ばずに直接ゼロ消去する。 */
  #release(region: Region): void {
    if (this.#owner.discarded) {
      this.#wipe(region);
      return;
    }
    let status: number;
    try {
      status = this.#owner.call((e) => e.fidelogic_wasm_dealloc, region.ptr, region.len);
    } catch (error) {
      this.#wipe(region);
      throw error;
    }
    if (status !== 0) {
      // 解放の拒否は、確保の記録と食い違っていることを意味する。
      this.#discard();
      this.#wipe(region);
      throw new LinearMemoryError("deallocationFailed");
    }
  }

  /** モジュールを呼ばずに、領域をゼロで上書きする。 */
  #wipe(region: Region): void {
    try {
      viewOf(this.#memory, region.ptr, region.len).fill(0);
    } catch {
      // 停止したモジュールが残した範囲外の値は、消去の対象にできない。元の例外を優先する。
    }
  }

  #readSlot(slot: HostBufferSlot): Region {
    const view = this.#dataView(slot.outPtr, HOST_BUFFER_SLOT_LEN);
    return { ptr: view.getUint32(0, true), len: view.getUint32(4, true) };
  }

  #dataView(ptr: number, len: number): DataView {
    const bytes = viewOf(this.#memory, ptr, len);
    return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  #assertUsable(): void {
    if (this.#closed) {
      throw new LinearMemoryError("scopeClosed");
    }
    if (this.#owner.discarded) {
      throw new LinearMemoryError("instanceDiscarded");
    }
  }
}

/**
 * 1 つの Wasm インスタンスの線形メモリと、エクスポートの呼び出しを管理する。
 *
 * エクスポートから例外が出るか、解放が拒否されると、インスタンスは使えない状態になる。
 * この状態は戻らない。呼び出し元はインスタンスを捨てる (Worker で動かす場合は Worker を破棄する)。
 * モジュール内部の秘密は消去できないため、線形メモリごと手放す必要がある。
 */
export class LinearMemory<E extends AllocatorExports> {
  readonly #exports: E;
  #discarded = false;

  constructor(exports: E) {
    this.#exports = exports;
  }

  /** インスタンスが使えない状態かどうか。 */
  get discarded(): boolean {
    return this.#discarded;
  }

  /**
   * エクスポートを呼び出す。
   *
   * @example
   * ```ts
   * const status = memory.call((e) => e.fidelogic_wasm_vault_lock, handle);
   * ```
   *
   * @param select 呼び出すエクスポートを選ぶ。呼び出しはしない。
   * @param args エクスポートの引数。
   * @returns エクスポートの戻り値。Wasm の `i32` は符号付きで返る。
   * @throws {LinearMemoryError} `instanceDiscarded`: インスタンスが使えない場合。
   * @throws エクスポートから出た例外は、種類によらずそのまま送出し、インスタンスを使えなくする。
   */
  call<A extends unknown[], R>(select: (exports: E) => (...args: A) => R, ...args: A): R {
    if (this.#discarded) {
      throw new LinearMemoryError("instanceDiscarded");
    }
    const exported = select(this.#exports);
    try {
      return exported(...args);
    } catch (error) {
      this.#discarded = true;
      throw error;
    }
  }

  /**
   * 領域の確保、引数の受け渡し、解放を 1 つにまとめて実行する。
   *
   * `body` が戻るか例外を送出すると、スコープの領域をゼロ消去して解放する。
   * インスタンスが使えなくなった場合は、モジュールを呼ばずに、スコープの領域を直接ゼロ消去する。
   * モジュール内部の複製は消去しない。
   *
   * @param body 同期の処理。非同期の処理を渡すと、最初の中断の時点で領域が解放される。
   * @returns `body` の戻り値。
   * @throws {LinearMemoryError} `instanceDiscarded`: 開始の時点でインスタンスが使えない場合。
   * @throws {LinearMemoryError} `deallocationFailed`: `body` が成功した後の解放が拒否された場合。
   * @throws `body` の例外はそのまま送出する。解放の失敗が重なる場合も、`body` の例外を優先する。
   */
  scope<T>(body: (scope: MemoryScope) => T): T {
    if (this.#discarded) {
      throw new LinearMemoryError("instanceDiscarded");
    }
    const scope = new Scope(this, this.#exports.memory, () => {
      this.#discarded = true;
    });
    let result: T;
    try {
      result = body(scope);
    } catch (error) {
      try {
        scope.close();
      } catch {
        // `body` の例外を優先する。解放の失敗はインスタンスの状態に反映されている。
      }
      throw error;
    }
    scope.close();
    return result;
  }
}

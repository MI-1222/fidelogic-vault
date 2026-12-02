/**
 * WebAuthn PRF の補助 (`@fidelogic/vault/webauthn`)。
 *
 * `@fidelogic/vault` の入口は、この補助を読み込まない。補助を使わずに、アプリが `navigator.credentials` を直接呼び、
 * 得た PRF の出力を `VaultSession.unlockWithPrf` などへ渡してもよい。
 * 補助は、登録 (`create()`) と解錠 (`get()`) の呼び出しで間違えやすい点だけを引き受ける。
 *
 * - 能力の判定は助言である。登録や解錠を止める根拠にしない ({@link probePrfSupport})。
 * - `create()` と `get()` の両方で、`userVerification` を `required` にそろえる。
 *   食い違うと、認証器が別の内部の秘密を使い、同じ salt でも別の出力になりうる。
 * - PRF の評価に使う salt は、`eval.first` に渡す ({@link prfCreateOptions}、{@link prfGetOptions})。
 * - 結果の取り出しは、出力を複製も保持もせずに、ブラウザが返した領域を指す `Uint8Array` で返す
 *   ({@link readPrfOutput})。SDK が呼び出しの中でゼロで上書きするため、ブラウザが返した領域も消える。
 *
 * `navigator.credentials` は呼ばない。DOM の型にも依存せず、渡された値の形だけを使う。
 * 出力は文字列にしない。
 */
import { assertBytes, assertFunction, assertObject } from "./arguments.ts";

/** PRF の評価に使う salt の長さ (バイト)。`generatePrfSalt` の出力と同じである。 */
const PRF_SALT_LEN = 32;

/**
 * ブラウザが報告した PRF の対応。
 *
 * - `available`: 対応していると報告した。
 * - `unavailable`: 対応していないと報告した。誤った報告がありうるため、登録を止める根拠にしない。
 * - `unknown`: 判定できない (API が無い、項目が無い、取得に失敗した)。
 */
export type PrfSupport = "available" | "unavailable" | "unknown";

/** `PublicKeyCredential.getClientCapabilities` を持つ値。 */
interface CapabilityProvider {
  getClientCapabilities?: () => Promise<{ readonly "extension:prf"?: boolean }>;
}

/**
 * ブラウザが報告する PRF の対応を調べる。助言であり、結果によらず登録と解錠を試せる。
 *
 * 報告は、実際に使える認証器と一致するとは限らない。対応していても `false` と報告する提供元と、
 * 対応していないのに通る提供元がある。結果は、画面の案内にだけ使う。
 *
 * @returns 例外は投げない。`getClientCapabilities` が無い場合と、失敗した場合は `unknown`。
 */
export async function probePrfSupport(): Promise<PrfSupport> {
  const provider = (globalThis as { PublicKeyCredential?: CapabilityProvider }).PublicKeyCredential;
  try {
    if (typeof provider?.getClientCapabilities !== "function") {
      return "unknown";
    }
    const supported = (await provider.getClientCapabilities())["extension:prf"];
    return supported === true ? "available" : supported === false ? "unavailable" : "unknown";
  } catch {
    return "unknown";
  }
}

/** `create()` の `publicKey` の指定のうち、補助が読む項目。 */
interface CreateOptionsLike {
  readonly authenticatorSelection?: object;
  readonly extensions?: object;
}

/** `get()` の `publicKey` の指定のうち、補助が読む項目。 */
interface GetOptionsLike {
  readonly extensions?: object;
}

/**
 * {@link prfCreateOptions} の戻り値の型。足す項目は、元の型の同名の項目を置き換える。
 * 交差にすると、元が別のリテラル (`"preferred"` など) の場合に型が `never` に潰れるため、`Omit` で除く。
 */
type WithPrfCreate<T extends CreateOptionsLike> = Omit<
  T,
  "authenticatorSelection" | "extensions"
> & {
  readonly authenticatorSelection: Omit<
    NonNullable<T["authenticatorSelection"]>,
    "userVerification"
  > & {
    readonly userVerification: "required";
  };
  readonly extensions: object;
};

/** {@link prfGetOptions} の戻り値の型。{@link WithPrfCreate} と同じ理由で、`Omit` で除く。 */
type WithPrfGet<T extends GetOptionsLike> = Omit<T, "userVerification" | "extensions"> & {
  readonly userVerification: "required";
  readonly extensions: object;
};

/** `extensions` に、`prf.eval.first` を足した複製を返す。`prf` の既存の指定は置き換える。 */
function withPrfEval(extensions: object | undefined, salt: Uint8Array): object {
  assertBytes(salt);
  if (salt.length !== PRF_SALT_LEN) {
    throw new RangeError("PRF の salt の長さが 32 バイトではありません。");
  }
  return { ...extensions, prf: { eval: { first: salt } } };
}

/**
 * `navigator.credentials.create({ publicKey })` に渡す指定へ、PRF の評価を足す。
 *
 * `extensions.prf.eval.first` に `salt` を入れ、`authenticatorSelection.userVerification` を `required` にする。
 * 既にある `userVerification` と `prf` は置き換え、他の項目は保つ。渡した指定は変えず、複製を返す。
 * `salt` は、後で `VaultSession.addPrfSlot` に渡す値と同じにする。
 *
 * @param options `PublicKeyCredentialCreationOptions`。`challenge`、`rp`、`user` などはアプリが決める。
 * @param salt 32 バイトの salt。通常は `generatePrfSalt()` の値で、秘密ではない。
 * @throws {TypeError} `options` がオブジェクトでないか、`salt` が `Uint8Array` でない場合。
 * @throws {RangeError} `salt` が 32 バイトでない場合。
 */
export function prfCreateOptions<T extends object & CreateOptionsLike>(
  options: T,
  salt: Uint8Array,
): WithPrfCreate<T> {
  assertObject(options);
  const extensions = withPrfEval(options.extensions, salt);
  return {
    ...options,
    authenticatorSelection: { ...options.authenticatorSelection, userVerification: "required" },
    extensions,
  } as WithPrfCreate<T>;
}

/**
 * `navigator.credentials.get({ publicKey })` に渡す指定へ、PRF の評価を足す。
 *
 * `extensions.prf.eval.first` に `salt` を入れ、`userVerification` を `required` にする。
 * 既にある `userVerification` と `prf` は置き換え、他の項目 (`allowCredentials` など) は保つ。
 * 渡した指定は変えず、複製を返す。解錠では、`VaultSession.prfSalt` が返す salt を渡す。
 *
 * @param options `PublicKeyCredentialRequestOptions`。`challenge` などはアプリが決める。
 * @param salt 32 バイトの salt。
 * @throws {TypeError} `options` がオブジェクトでないか、`salt` が `Uint8Array` でない場合。
 * @throws {RangeError} `salt` が 32 バイトでない場合。
 */
export function prfGetOptions<T extends object & GetOptionsLike>(
  options: T,
  salt: Uint8Array,
): WithPrfGet<T> {
  assertObject(options);
  const extensions = withPrfEval(options.extensions, salt);
  return { ...options, userVerification: "required", extensions } as WithPrfGet<T>;
}

/** PRF の出力を取り出せる値。`create()` と `get()` が返す `PublicKeyCredential` が当てはまる。 */
export interface ExtensionResultsSource {
  getClientExtensionResults(): unknown;
}

/**
 * `ArrayBuffer.prototype.byteLength` の getter。
 * 内部スロットを検査するため、`ArrayBuffer` でない値 (`SharedArrayBuffer` と、名前を偽ったオブジェクトを含む) では例外を投げ、
 * 別の realm の `ArrayBuffer` では正しく動く。
 */
const arrayBufferByteLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")
  ?.get as (this: unknown) => number;

/** `value` が `ArrayBuffer` (別の realm のものを含む) かを返す。 */
function isArrayBuffer(value: unknown): value is ArrayBuffer {
  try {
    arrayBufferByteLength.call(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * `create()` か `get()` が返した資格情報から、PRF の出力を取り出す。
 *
 * 出力は複製せず、ブラウザが返した領域を指す `Uint8Array` で返す。保持もしない。
 * `unlockWithPrf` と `addPrfSlot` は渡された配列をゼロで上書きするため、ブラウザが返した領域も消える。
 * ブラウザや認証器の内部にある出力の複製は、消せない。
 * 同じ資格情報から 2 回取り出さない。1 回目の消去の後、ブラウザが同じ領域を返すと、2 回目はゼロだけの出力になりうる。
 *
 * 出力が無い場合は `undefined` を返す。`create()` が出力を返さない認証器がある。
 * 登録では、`undefined` のときに、同じ salt で `get()` を呼んで評価する。
 * 長さの検査はしない。SDK が受け付ける長さ (32 バイト以上) かは、SDK が検査する。
 *
 * @param credential `create()` か `get()` の結果。
 * @returns PRF の出力。無い場合は `undefined`。
 * @throws {TypeError} `credential` の形が不正な場合と、出力が `ArrayBuffer` でも `ArrayBufferView` でもない場合。
 */
export function readPrfOutput(credential: ExtensionResultsSource): Uint8Array | undefined {
  assertObject(credential);
  assertFunction(credential.getClientExtensionResults);
  const results = credential.getClientExtensionResults() as
    | { readonly prf?: { readonly results?: { readonly first?: unknown } | null } | null }
    | null
    | undefined;
  const first = results?.prf?.results?.first;
  if (first === undefined || first === null) {
    return undefined;
  }
  if (isArrayBuffer(first)) {
    return new Uint8Array(first);
  }
  if (ArrayBuffer.isView(first)) {
    return new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
  }
  throw new TypeError("PRF の出力の型が不正です。");
}

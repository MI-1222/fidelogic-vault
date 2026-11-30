/**
 * OPFS (Origin Private File System) の保管先。
 *
 * 2 つのファイル (面) に交互に書き込み、読み込みでは完全な面のうち世代の新しい方を選ぶ。
 * 名前の変更 (`FileSystemHandle.move()`) は非標準で、エンジンによって挙動が異なるため使わない。
 * 書き込みが途中で失敗しても、もう一方の面に直前の Vault が残る。
 *
 * 面の内容は、長さ n の Vault のバイト列の後に、{@link FOOTER_LEN} バイトの完了の印を付けたものである。
 * 印は次の 3 つを順に並べる (整数はビッグエンディアン)。
 *
 * - 4 バイトの `FVSF`。
 * - 4 バイトの n。
 * - 8 バイトの、Vault のヘッダーの世代。
 *
 * `createWritable` への書き込みは `close` まで元のファイルに反映されないが、反映の途中で終了した場合の状態を仕様は定めない。
 * 印は、反映が途中で止まった面を見分けるためにある。途中で切れた面は、印が無いか、長さか世代が一致しない。
 * 前の内容の上に新しい内容の先頭だけが重なった場合も、先頭のヘッダーの世代と、残った古い印の世代が食い違う。
 * 印は本体の内容を確かめず、改ざんも防がない。本体の検証と改ざんの検知は、解錠の認証と保存の世代の照合が担う。
 *
 * 空の面は、無い面として扱う。`getFileHandle` の `create` は書き込みの前に空のファイルを作るため、
 * 最初の書き込みが中断すると空の面が残る。空の面は Vault を含まないため、作成を拒む理由にならない。
 *
 * 照合と置き換えは 1 つのトランザクションにならない。照合の後、書き込みの前に別の書き込みが入る余地があるため、
 * Web Locks API の排他の中で使う。Safari のプライベートブラウズなど、OPFS を使えない環境がある。
 */
import { readVaultMetadata } from '../../src/index.ts';
import { SampleError } from './errors.ts';
import { assertReplaceable, type VaultStore } from './store.ts';

/** 2 つの面のファイルの名前。0 番目と 1 番目の面の順である。 */
export const OPFS_FACE_NAMES = ['vault-0.fvl', 'vault-1.fvl'] as const;
const FOOTER_MAGIC = [0x46, 0x56, 0x53, 0x46] as const;
/** 完了の印の長さ。 */
export const FOOTER_LEN = 16;

type FaceIndex = 0 | 1;

/** 完全な面。 */
interface Face {
  readonly index: FaceIndex;
  readonly vault: Uint8Array<ArrayBuffer>;
  readonly epoch: bigint;
}

/** 2 つの面を読んだ結果。 */
interface Faces {
  /** 完全な面のうち、世代の新しい方。世代が同じ場合は 0 番目の面。 */
  readonly newest: Face | undefined;
  /** 存在するが完全でない面があるか。 */
  readonly hasIncomplete: boolean;
}

/** Vault のバイト列に完了の印を付ける。 */
export function encodeFace(vault: Uint8Array): Uint8Array<ArrayBuffer> {
  const { epoch } = readVaultMetadata(vault);
  const face = new Uint8Array(vault.length + FOOTER_LEN);
  face.set(vault);
  const footer = new DataView(face.buffer, vault.length, FOOTER_LEN);
  FOOTER_MAGIC.forEach((byte, offset) => footer.setUint8(offset, byte));
  footer.setUint32(4, vault.length);
  footer.setBigUint64(8, epoch);
  return face;
}

/** 面の内容から Vault を取り出す。完全でなければ `undefined`。 */
export function decodeFace(
  face: Uint8Array<ArrayBuffer>,
): { vault: Uint8Array<ArrayBuffer>; epoch: bigint } | undefined {
  if (face.length < FOOTER_LEN) {
    return undefined;
  }
  const vaultLength = face.length - FOOTER_LEN;
  const footer = new DataView(
    face.buffer,
    face.byteOffset + vaultLength,
    FOOTER_LEN,
  );
  if (FOOTER_MAGIC.some((byte, offset) => footer.getUint8(offset) !== byte)) {
    return undefined;
  }
  if (footer.getUint32(4) !== vaultLength) {
    return undefined;
  }
  const vault = face.slice(0, vaultLength);
  let epoch: bigint;
  try {
    epoch = readVaultMetadata(vault).epoch;
  } catch {
    return undefined;
  }
  return epoch === footer.getBigUint64(8) ? { vault, epoch } : undefined;
}

/** 面のファイルを読む。無ければ `undefined`。 */
async function readFile(
  directory: FileSystemDirectoryHandle,
  index: FaceIndex,
): Promise<Uint8Array<ArrayBuffer> | undefined> {
  let handle: FileSystemFileHandle;
  try {
    handle = await directory.getFileHandle(OPFS_FACE_NAMES[index]);
  } catch (error) {
    if (error instanceof DOMException && error.name === 'NotFoundError') {
      return undefined;
    }
    throw error;
  }
  return new Uint8Array(await (await handle.getFile()).arrayBuffer());
}

/** 2 つの面を読み、新しい方を選ぶ。 */
async function readFaces(directory: FileSystemDirectoryHandle): Promise<Faces> {
  let newest: Face | undefined;
  let hasIncomplete = false;
  for (const index of [0, 1] as const) {
    const content = await readFile(directory, index);
    if (content === undefined || content.length === 0) {
      continue;
    }
    const decoded = decodeFace(content);
    if (decoded === undefined) {
      hasIncomplete = true;
    } else if (newest === undefined || decoded.epoch > newest.epoch) {
      newest = { index, ...decoded };
    }
  }
  return { newest, hasIncomplete };
}

/**
 * OPFS の保管先を開く。
 *
 * @param directoryName OPFS の根の下に作るディレクトリの名前。
 * @throws {SampleError} `unavailable`: OPFS か `createWritable` を使えない。
 */
export async function openOpfsStore(
  directoryName: string,
): Promise<VaultStore> {
  let directory: FileSystemDirectoryHandle;
  try {
    if (
      typeof globalThis.FileSystemFileHandle?.prototype.createWritable !==
      'function'
    ) {
      throw new SampleError('unavailable');
    }
    const root = await navigator.storage.getDirectory();
    directory = await root.getDirectoryHandle(directoryName, { create: true });
  } catch {
    throw new SampleError('unavailable');
  }

  return {
    async read() {
      const { newest, hasIncomplete } = await readFaces(directory);
      if (newest !== undefined) {
        return newest.vault;
      }
      if (hasIncomplete) {
        throw new SampleError('corrupted');
      }
      return undefined;
    },

    async replace(next, expectedEpoch) {
      assertReplaceable(next, expectedEpoch);
      const face = encodeFace(next);
      const { newest, hasIncomplete } = await readFaces(directory);
      // 完全な面が無く、壊れた面だけがある場合は、空とみなさない。
      const current = newest?.epoch ?? (hasIncomplete ? 'invalid' : null);
      if (current !== expectedEpoch) {
        throw new SampleError('conflict');
      }
      // 新しい方の面を残し、もう一方へ書き込む。
      const target: FaceIndex =
        newest === undefined ? 0 : newest.index === 0 ? 1 : 0;
      const handle = await directory.getFileHandle(OPFS_FACE_NAMES[target], {
        create: true,
      });
      const writable = await handle.createWritable({ keepExistingData: false });
      try {
        await writable.write(face);
        await writable.close();
      } catch (error) {
        await writable.abort().catch(() => undefined);
        throw error;
      }
    },
  };
}

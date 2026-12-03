//! # 端末と入力元からの読み込み (`sys::tty`)
//!
//! マスターパスワードなどの秘密を読み込むための、OS によって手順が異なる処理を置く。
//! 読み込んだ内容は解釈しない。行の編集と長さの検査は [`crate::secret_input`] が行う。
//!
//! ## 担う処理
//!
//! - 制御端末 ([`Terminal`])。標準入力ではなく `/dev/tty` を開き、エコーと行入力モードを止めて読み込む ([`HiddenInput`])。
//! - 非対話の入力元 ([`InputStream`])。引き継いだファイル記述子、権限を検査したパスワードファイル、メモのファイル。
//! - 対話モードのコマンドの入力元 ([`InputStream::commands`])。
//! - 入出力の中断と無操作の上限。入力の読み込み、端末への書き込み、待てる出力先への書き込み ([`WaitableOutput`]) は、[`InterruptWatcher`] と合わせて待機する。
//! - バッファを持たない標準出力 ([`standard_output`])。
//!
//! ## 行入力モードを止める理由
//!
//! 端末の行入力モード (`ICANON`) には、OS が定める 1 行の長さの上限がある。
//! macOS では、上限を超えた分が改行を含めて捨てられ、文字を消して改行すると、切り詰められた行がそのまま渡る。
//! パスワードが黙って切り詰められることを避けるため、1 バイトずつ読み込み、行の編集と上限の検査を CLI 側で行う。
//! 端末のシグナル生成 (`ISIG`) は有効にするため、`Ctrl+C` は `SIGINT` になる。
//!
//! ## 端末属性の復元
//!
//! [`HiddenInput`] は、破棄するときに属性を元に戻す。戻す前と戻した後に、読み残した入力を捨てる。
//! 入力途中の秘密が、後続のシェルに渡らないようにするためである。
//! 戻す前の破棄から属性の復元までの間に届いた入力も、戻した後の破棄で捨てる。
//! 戻した後の破棄より後に届いた入力は、後続のプログラムへの入力として残る。
//! 対象のシグナルは [`InterruptWatcher`] が記録するだけにするため、中断した場合も通常の経路で復元する。
//! `SIGKILL` などでプロセスが終了した場合は復元できない。
//!
//! ## OS ごとの差
//!
//! | 処理 | POSIX | Windows (未対応) |
//! | :-- | :-- | :-- |
//! | 制御端末 | `/dev/tty` | `CONIN$` |
//! | エコーの停止と復元 | `termios` の `ECHO` と `ICANON` を `tcsetattr` で切り替える | `SetConsoleMode` で `ENABLE_ECHO_INPUT` と `ENABLE_LINE_INPUT` を外す |
//! | 引き継いだ入力元 | ファイル記述子の番号 | ハンドル |
//! | パスワードファイルの権限 | グループと他者の権限が無いことを検査する | ACL を検査する |

#![allow(unsafe_code)]

use core::fmt;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use super::signal::{Interest, InterruptWatcher, Wakeup, is_selectable};

/// 制御端末のパス。
const CONTROLLING_TERMINAL: &str = "/dev/tty";

/// パスワードファイルに許さない権限 (グループと他者の読み書き実行)。
const FORBIDDEN_PASSWORD_FILE_MODE: u32 = 0o077;

/// OS の API の呼び出しが失敗した手順。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtyStep {
    /// 端末属性の取得。
    ReadAttributes,
    /// 端末属性の変更。
    WriteAttributes,
    /// 端末への書き込み。
    WriteTerminal,
    /// パスワードファイルを開く処理と、属性の確認。
    OpenPasswordFile,
    /// メモのファイルを開く処理と、属性の確認。
    OpenNotesFile,
    /// 引き継いだファイル記述子の確認。
    InspectDescriptor,
    /// 入力の読み込み。
    Read,
}

impl TtyStep {
    /// 手順の名称を日本語で返す。
    const fn label(self) -> &'static str {
        match self {
            Self::ReadAttributes => "端末属性の取得",
            Self::WriteAttributes => "端末属性の変更",
            Self::WriteTerminal => "端末への書き込み",
            Self::OpenPasswordFile => "パスワードファイルを開く処理",
            Self::OpenNotesFile => "メモのファイルを開く処理",
            Self::InspectDescriptor => "ファイル記述子の確認",
            Self::Read => "入力の読み込み",
        }
    }
}

/// 端末と入力元の操作の失敗を表すエラー。
///
/// パスや秘密情報は含まない。`errno` は OS が返したエラー番号であり、診断のためだけに保持する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtyError {
    /// 制御端末を開けない。
    NoTerminal {
        /// OS が返したエラー番号。取得できなかった場合は 0。
        errno: i32,
    },
    /// 端末属性を変更した後も、エコーまたは行入力モードが有効である。
    EchoNotDisabled,
    /// ファイル記述子の番号が、扱える範囲に無い。
    UnsupportedDescriptor,
    /// ファイル記述子が、呼び出し元から引き継いだものではない。
    DescriptorNotInherited,
    /// 非対話の入力元に、端末が指定された。
    DescriptorIsTerminal,
    /// パスワードファイルが通常のファイルではない。
    PasswordFileNotRegular,
    /// パスワードファイルに、グループまたは他者の権限がある。
    PasswordFilePermissions,
    /// メモのファイルが通常のファイルではない。
    NotesFileNotRegular,
    /// 無操作の時間が、設定した上限に達した。
    IdleTimeout,
    /// OS の API の呼び出しが失敗した。
    Os {
        /// 失敗した手順。
        step: TtyStep,
        /// OS が返したエラー番号。取得できなかった場合は 0。
        errno: i32,
    },
}

impl TtyError {
    /// `std::io::Error` から、失敗した手順とエラー番号を取り出す。
    fn os(step: TtyStep, error: &io::Error) -> Self {
        Self::Os {
            step,
            errno: error.raw_os_error().unwrap_or(0),
        }
    }

    /// 直前に失敗した OS の API のエラー番号を持つ値を作る。
    fn last_os(step: TtyStep) -> Self {
        Self::os(step, &io::Error::last_os_error())
    }
}

impl fmt::Display for TtyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTerminal { errno } => write!(
                f,
                "端末を開けません (errno: {errno})。端末が無い環境では、`--password-stdin` などで入力してください。"
            ),
            Self::EchoNotDisabled => f.write_str("端末のエコーを無効にできませんでした。"),
            Self::UnsupportedDescriptor => {
                f.write_str("指定されたファイル記述子の番号は扱えません。")
            }
            Self::DescriptorNotInherited => f.write_str(
                "指定されたファイル記述子は、呼び出し元から引き継いだものではありません。",
            ),
            Self::DescriptorIsTerminal => f.write_str(
                "非対話の入力元に端末は指定できません。端末から入力する場合は、指定を省略してください。",
            ),
            Self::PasswordFileNotRegular => {
                f.write_str("パスワードファイルが通常のファイルではありません。")
            }
            Self::PasswordFilePermissions => f.write_str(
                "パスワードファイルにグループまたは他者の権限があります。権限を `0600` にしてください。",
            ),
            Self::NotesFileNotRegular => {
                f.write_str("メモのファイルが通常のファイルではありません。")
            }
            Self::IdleTimeout => f.write_str("無操作の時間が上限に達しました。"),
            Self::Os { step, errno } => {
                write!(f, "{}に失敗しました (errno: {errno})。", step.label())
            }
        }
    }
}

impl std::error::Error for TtyError {}

/// 端末の行編集に使う制御文字。無効化されているキーは `None`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditKeys {
    /// 直前の 1 文字を消すキー (`VERASE`)。
    pub erase: Option<u8>,
    /// 行全体を消すキー (`VKILL`)。
    pub kill: Option<u8>,
    /// 入力の終わりを示すキー (`VEOF`)。
    pub end_of_input: Option<u8>,
}

/// 1 回の読み込みの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOutcome {
    /// 読み込んだバイト数 (1 以上)。
    Data(usize),
    /// 入力の終端。端末の場合は切断である。
    EndOfInput,
    /// 中断のシグナルを受けた。読み込みは行っていない。
    Interrupted,
}

/// `descriptor` が読み込めるようになるまで待ち、1 回読み込む。
///
/// `buffer` は空でないこと。空の場合は [`ReadOutcome::EndOfInput`] になる。
fn read_descriptor(
    descriptor: RawFd,
    buffer: &mut [u8],
    watcher: &InterruptWatcher,
) -> Result<ReadOutcome, TtyError> {
    loop {
        let wakeup = watcher
            .wait(descriptor, Interest::Readable)
            .map_err(|error| TtyError::os(TtyStep::Read, &error))?;
        match wakeup {
            Wakeup::Ready => {}
            Wakeup::Interrupted => return Ok(ReadOutcome::Interrupted),
            Wakeup::TimedOut => return Err(TtyError::IdleTimeout),
        }
        // 秘密を中間バッファに置かないよう、呼び出し側の領域へ直接読み込む。
        // SAFETY: `buffer` は `buffer.len()` バイトの書き込み可能な領域であり、呼び出しの間は生存している。
        let read = unsafe { libc::read(descriptor, buffer.as_mut_ptr().cast(), buffer.len()) };
        match usize::try_from(read) {
            Ok(0) => return Ok(ReadOutcome::EndOfInput),
            Ok(count) => return Ok(ReadOutcome::Data(count)),
            Err(_) => {
                let error = io::Error::last_os_error();
                // 中断と、非ブロッキングの記述子で内容がまだ無い場合は、待機からやり直す。
                if !matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    return Err(TtyError::os(TtyStep::Read, &error));
                }
            }
        }
    }
}

/// 切断した端末の読み込みの失敗を、入力の終端にそろえる。
///
/// Linux では、切断の処理の途中で読み込むと、終端ではなく `EIO` になることがある。
/// 端末以外の入力元の `EIO` は、読み込みの失敗のまま返すため、この変換を適用しない。
fn end_of_input_on_hangup(result: Result<ReadOutcome, TtyError>) -> Result<ReadOutcome, TtyError> {
    match result {
        Err(TtyError::Os {
            step: TtyStep::Read,
            errno: libc::EIO,
        }) => Ok(ReadOutcome::EndOfInput),
        other => other,
    }
}

/// 非対話の入力元の持ち主。
#[derive(Debug)]
enum Source {
    /// 本プロセスが開いたファイル。破棄時に閉じる。
    Owned(File),
    /// 呼び出し元から引き継いだ記述子。閉じない。
    Inherited(RawFd),
}

/// 非対話の入力元と、対話モードのコマンドの入力元。
#[derive(Debug)]
pub struct InputStream {
    source: Source,
    /// 端末を指すコマンドの入力元か。切断の読み込みの失敗を、入力の終端にそろえる。
    is_terminal: bool,
}

impl InputStream {
    /// 呼び出し元から引き継いだファイル記述子を入力元にする。記述子は閉じない。
    ///
    /// `/proc/self/fd` などから開き直さず、番号のまま読み込む。
    ///
    /// # Errors
    ///
    /// - 番号が 0 以上 `FD_SETSIZE` 未満でない場合は [`TtyError::UnsupportedDescriptor`]。
    /// - 記述子が開いていない場合は [`TtyError::Os`]。
    /// - `FD_CLOEXEC` が設定されている場合は [`TtyError::DescriptorNotInherited`]。
    ///   `exec` をまたいで引き継いだ記述子には設定されていないため、本プロセスが内部で開いた記述子である。
    /// - 記述子が端末を指す場合は [`TtyError::DescriptorIsTerminal`]。そのまま読むと入力がエコーされるためである。
    pub fn inherited(descriptor: i32) -> Result<Self, TtyError> {
        if !is_selectable(descriptor) {
            return Err(TtyError::UnsupportedDescriptor);
        }
        // SAFETY: `F_GETFD` は整数引数だけを取り、記述子の属性を読み取る。無効な番号は `EBADF` になる。
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        if flags < 0 {
            return Err(TtyError::last_os(TtyStep::InspectDescriptor));
        }
        if flags & libc::FD_CLOEXEC != 0 {
            return Err(TtyError::DescriptorNotInherited);
        }
        // SAFETY: `isatty` は整数引数だけを取る。
        if unsafe { libc::isatty(descriptor) } == 1 {
            return Err(TtyError::DescriptorIsTerminal);
        }
        Ok(Self {
            source: Source::Inherited(descriptor),
            is_terminal: false,
        })
    }

    /// 標準入力を、対話モードのコマンドの入力元にする。秘密の入力ではないため、端末も受け付ける。
    ///
    /// 端末は行入力モードのまま読むため、入力はエコーされ、改行ごとに届く。記述子は閉じない。
    ///
    /// # Errors
    ///
    /// 標準入力が開いていない場合は [`TtyError::Os`]。
    pub fn commands() -> Result<Self, TtyError> {
        let descriptor = libc::STDIN_FILENO;
        // SAFETY: `F_GETFD` は整数引数だけを取り、記述子の属性を読み取る。
        if unsafe { libc::fcntl(descriptor, libc::F_GETFD) } < 0 {
            return Err(TtyError::last_os(TtyStep::InspectDescriptor));
        }
        // SAFETY: `isatty` は整数引数だけを取る。
        let is_terminal = unsafe { libc::isatty(descriptor) } == 1;
        Ok(Self {
            source: Source::Inherited(descriptor),
            is_terminal,
        })
    }

    /// メモを読み込むファイルを開く。シンボリックリンクは参照先を開く。権限は検査しない。
    ///
    /// # Errors
    ///
    /// - 開けない場合と、属性を取得できない場合は [`TtyError::Os`]。
    /// - 通常のファイル以外の場合は [`TtyError::NotesFileNotRegular`]。
    ///   FIFO は `O_NONBLOCK` で開くため、書き込み側を待たずに失敗する。
    pub fn notes_file(path: &Path) -> Result<Self, TtyError> {
        let (file, metadata) = open_input_file(path, TtyStep::OpenNotesFile)?;
        if !metadata.is_file() {
            return Err(TtyError::NotesFileNotRegular);
        }
        Ok(Self {
            source: Source::Owned(file),
            is_terminal: false,
        })
    }

    /// パスワードファイルを開く。シンボリックリンクは参照先を開く。
    ///
    /// 種別と権限は、開いた後の記述子に対して検査する。検査と読み込みの対象がずれないようにするためである。
    /// 権限はモードのビットだけを見る。macOS の拡張 ACL は検査しないため、ACL で他者に読み取りを許可したファイルも受け付ける。
    ///
    /// # Errors
    ///
    /// - 開けない場合と、属性を取得できない場合は [`TtyError::Os`]。
    /// - 通常のファイル以外 (ディレクトリ、FIFO など) の場合は [`TtyError::PasswordFileNotRegular`]。
    ///   FIFO は `O_NONBLOCK` で開くため、書き込み側を待たずに失敗する。
    /// - グループまたは他者の権限がある場合は [`TtyError::PasswordFilePermissions`]。
    pub fn password_file(path: &Path) -> Result<Self, TtyError> {
        let (file, metadata) = open_input_file(path, TtyStep::OpenPasswordFile)?;
        if !metadata.is_file() {
            return Err(TtyError::PasswordFileNotRegular);
        }
        if metadata.permissions().mode() & FORBIDDEN_PASSWORD_FILE_MODE != 0 {
            return Err(TtyError::PasswordFilePermissions);
        }
        Ok(Self {
            source: Source::Owned(file),
            is_terminal: false,
        })
    }

    /// 入力元が端末かを返す。`true` になりうるのは、[`InputStream::commands`] で作った入力元だけである。
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        self.is_terminal
    }

    /// 入力元が読み込めるようになるまで待ち、1 回読み込む。
    ///
    /// # Args
    ///
    /// - `buffer`: 読み込み先。空でないこと。
    ///
    /// # Errors
    ///
    /// 待機または読み込みに失敗した場合は [`TtyError::Os`]、無操作の上限に達した場合は [`TtyError::IdleTimeout`]。
    pub fn read(
        &mut self,
        buffer: &mut [u8],
        watcher: &InterruptWatcher,
    ) -> Result<ReadOutcome, TtyError> {
        let descriptor = match &self.source {
            Source::Owned(file) => file.as_raw_fd(),
            Source::Inherited(descriptor) => *descriptor,
        };
        let result = read_descriptor(descriptor, buffer, watcher);
        if self.is_terminal {
            end_of_input_on_hangup(result)
        } else {
            result
        }
    }

    /// `buffer` が埋まるか、入力が終わるまで、繰り返し読み込む。
    ///
    /// 秘密の入力の上限検査で使う。上限より 1 バイト大きい `buffer` を渡し、埋まるまで読めた場合に超過とみなす。
    /// 読み込み先を呼び出し側が確保するため、このメソッドは読み込んだ内容の複写を作らない。
    ///
    /// # Args
    ///
    /// - `buffer`: 読み込み先。先頭から詰める。
    ///
    /// # Returns
    ///
    /// - 読み込んだバイト数。入力が終わった場合は、`buffer` の長さ未満になる。
    /// - 中断のシグナルを受けた場合は `None`。読み込み済みの内容は `buffer` に残るため、呼び出し側が消去する。
    ///
    /// # Errors
    ///
    /// [`InputStream::read`] の失敗。
    pub fn read_to_fill(
        &mut self,
        buffer: &mut [u8],
        watcher: &InterruptWatcher,
    ) -> Result<Option<usize>, TtyError> {
        let mut filled = 0usize;
        while let Some(rest) = buffer.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            match self.read(rest, watcher)? {
                ReadOutcome::Data(count) => filled = filled.saturating_add(count),
                ReadOutcome::EndOfInput => break,
                ReadOutcome::Interrupted => return Ok(None),
            }
        }
        Ok(Some(filled))
    }
}

/// 入力元のファイルを、待たずに開いて属性を取得する。
fn open_input_file(path: &Path, step: TtyStep) -> Result<(File, Metadata), TtyError> {
    let open_error = |error: io::Error| TtyError::os(step, &error);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(open_error)?;
    let metadata = file.metadata().map_err(open_error)?;
    Ok((file, metadata))
}

/// 標準出力を、内部のバッファを持たないファイルとして返す。
///
/// 標準ライブラリの標準出力はバッファを消去しないため、秘密の項目を書くときに複写が残る。
/// 返すのは記述子の複製で、閉じても標準出力は閉じない。
///
/// # Errors
///
/// 記述子を複製できない場合。
pub fn standard_output() -> io::Result<File> {
    io::stdout().as_fd().try_clone_to_owned().map(File::from)
}

/// 待ってから出力先へ書く 1 回の書き込みの、最大のバイト数。
///
/// POSIX が保証する `PIPE_BUF` の最小値である。パイプは、書き込める状態と報告した後、
/// この大きさまでの書き込みを待たずに受け付ける。
const MAX_WAITED_WRITE_LEN: usize = 512;

/// 待った書き込みの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputProgress {
    /// 書き込んだバイト数。
    Written(usize),
    /// 書き込む前に、中断のシグナルを受けた。
    Interrupted,
    /// 書き込める状態になる前に、無操作の時間が上限に達した。
    IdleTimeout,
}

/// 書き込める状態になるまで、中断と無操作の上限を見ながら待てる出力先。
///
/// 読み手が止まった出力先への書き込みは、既定では戻らなくなり、中断のシグナルと無操作の上限が働かない。
/// 待てる出力先は、書き込みの前に [`InterruptWatcher`] と合わせて待つ。
pub trait WaitableOutput: Write {
    /// 書き込める状態になるまで待ち、`buffer` の先頭から 1 回に限って書く。
    ///
    /// 書き込むのは、512 バイトまでである。呼び出し側は、書き込んだ分を除いて呼び直す。
    /// 既定の実装は待たずに書く。メモリなど、読み手を持たない出力先に使う。
    ///
    /// # Errors
    ///
    /// 待機または書き込みに失敗した場合。
    fn write_waiting(
        &mut self,
        buffer: &[u8],
        _watcher: &InterruptWatcher,
    ) -> io::Result<OutputProgress> {
        self.write(buffer).map(OutputProgress::Written)
    }
}

impl WaitableOutput for Vec<u8> {}

impl WaitableOutput for File {
    /// 記述子の設定は変えない。標準出力の記述子は、シェルなどと開いたファイルを共有するためである。
    ///
    /// 待つ前に空きを確かめ、1 回の書き込みを 512 バイトまでに分けて、書き込みが戻らなくなることを避ける。
    /// 端末は空きの大きさを保証しないため、空きがわずかな状態では、書き込みが待つことがある。
    fn write_waiting(
        &mut self,
        buffer: &[u8],
        watcher: &InterruptWatcher,
    ) -> io::Result<OutputProgress> {
        let descriptor = self.as_raw_fd();
        let chunk = buffer
            .get(..buffer.len().min(MAX_WAITED_WRITE_LEN))
            .unwrap_or_default();
        loop {
            match watcher.wait(descriptor, Interest::Writable)? {
                Wakeup::Ready => {}
                Wakeup::Interrupted => return Ok(OutputProgress::Interrupted),
                Wakeup::TimedOut => return Ok(OutputProgress::IdleTimeout),
            }
            match self.write(chunk) {
                Ok(written) => return Ok(OutputProgress::Written(written)),
                // 中断と、空きがまだ無い場合 (非ブロッキングの記述子) は、待機からやり直す。
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// 制御端末。
#[derive(Debug)]
pub struct Terminal {
    device: File,
}

impl Terminal {
    /// 制御端末 `/dev/tty` を開く。標準入出力のリダイレクトの影響を受けない。
    ///
    /// 出力が停止した端末で書き込みが戻らなくならないよう、非ブロッキングで開く。
    /// 本プロセスが開いた記述子の設定であり、シェルなどが持つ端末の記述子には影響しない。
    ///
    /// # Errors
    ///
    /// 制御端末が無いなどの理由で開けない場合は [`TtyError::NoTerminal`]。
    pub fn open() -> Result<Self, TtyError> {
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(CONTROLLING_TERMINAL)
            .map_err(|error| TtyError::NoTerminal {
                errno: error.raw_os_error().unwrap_or(0),
            })?;
        Ok(Self { device })
    }

    /// 端末に `text` を書く。
    ///
    /// # Returns
    ///
    /// 書き終えた場合は `true`。書き終える前に中断のシグナルを受けた場合は `false`。
    ///
    /// # Errors
    ///
    /// 書き込みに失敗した場合は [`TtyError::Os`]、無操作の上限に達した場合は [`TtyError::IdleTimeout`]。
    pub fn write(&self, text: &str, watcher: &InterruptWatcher) -> Result<bool, TtyError> {
        let write_error = |error: io::Error| TtyError::os(TtyStep::WriteTerminal, &error);
        let mut remaining = text.as_bytes();
        while !remaining.is_empty() {
            let wakeup = watcher
                .wait(self.device.as_raw_fd(), Interest::Writable)
                .map_err(write_error)?;
            match wakeup {
                Wakeup::Ready => {}
                Wakeup::Interrupted => return Ok(false),
                Wakeup::TimedOut => return Err(TtyError::IdleTimeout),
            }
            match self.write_once(remaining) {
                Ok(written) => remaining = remaining.get(written..).unwrap_or_default(),
                // 中断と、空きがまだ無い場合は、待機からやり直す。
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => return Err(write_error(error)),
            }
        }
        Ok(true)
    }

    /// 端末で改行する。入力の後始末に使い、中断されていても試みる。
    ///
    /// 待たずに戻るため、出力が停止した端末では改行されないことがある。
    /// 失敗しても入力の結果は変わらないため、結果を返さない。
    pub fn end_line(&self) {
        self.write_without_waiting("\n");
    }

    /// 端末に `text` を、待たずに書けるところまで書く。画面の後始末に使い、中断されていても試みる。
    ///
    /// 出力が停止した端末などで書き込めない場合は、残りを捨てて戻る。
    /// 呼び出し側の結果は変わらないため、結果を返さない。
    pub fn write_without_waiting(&self, text: &str) {
        let mut remaining = text.as_bytes();
        while !remaining.is_empty() {
            match self.write_once(remaining) {
                Ok(written) if written > 0 => {
                    remaining = remaining.get(written..).unwrap_or_default();
                }
                // 書き込みは待たないため、中断された場合はすぐにやり直す。
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                _ => break,
            }
        }
    }

    /// `write` を 1 回呼ぶ。`EINTR` を再試行しない。
    fn write_once(&self, bytes: &[u8]) -> io::Result<usize> {
        // SAFETY: `bytes` は `bytes.len()` バイトの読み取り可能な領域であり、呼び出しの間は生存している。
        let written =
            unsafe { libc::write(self.device.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        usize::try_from(written).map_err(|_| io::Error::last_os_error())
    }

    /// エコーと行入力モードを止める。読み残していた入力は捨てる。
    ///
    /// # Errors
    ///
    /// - 端末属性の取得や変更に失敗した場合は [`TtyError::Os`]。
    /// - 変更後もエコーまたは行入力モードが有効な場合は [`TtyError::EchoNotDisabled`]。
    ///
    /// いずれの場合も、端末属性を呼び出し前の状態に戻すことを試みる。
    pub fn hide_input(&self) -> Result<HiddenInput<'_>, TtyError> {
        let descriptor = self.device.as_raw_fd();
        let original = read_attributes(descriptor)?;
        // 以降の失敗では、この値の `Drop` が属性を元に戻す。
        let hidden = HiddenInput {
            terminal: self,
            original,
            restored: false,
        };

        let mut silent = original;
        silent.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON);
        silent.c_lflag |= libc::ISIG;
        // 1 バイト届くまで待つ。
        silent.c_cc[libc::VMIN] = 1;
        silent.c_cc[libc::VTIME] = 0;
        apply_attributes(descriptor, &silent)?;

        // `tcsetattr` は、一部の変更だけに成功しても成功を返すため、読み戻して確認する。
        let applied = read_attributes(descriptor)?;
        if applied.c_lflag & (libc::ECHO | libc::ICANON) != 0 {
            return Err(TtyError::EchoNotDisabled);
        }
        Ok(hidden)
    }
}

/// エコーと行入力モードを止めている間だけ存在する値。破棄すると端末属性を元に戻す。
#[must_use = "値を破棄すると、直ちに端末属性を元に戻す。"]
pub struct HiddenInput<'a> {
    terminal: &'a Terminal,
    /// 変更前の端末属性。
    original: libc::termios,
    /// 元に戻し終えたか。
    restored: bool,
}

impl HiddenInput<'_> {
    /// 変更前の端末属性が定める、行編集のキーを返す。
    #[must_use]
    pub fn edit_keys(&self) -> EditKeys {
        let key = |index: usize| {
            self.original
                .c_cc
                .get(index)
                .copied()
                .filter(|&value| value != libc::_POSIX_VDISABLE)
        };
        EditKeys {
            erase: key(libc::VERASE),
            kill: key(libc::VKILL),
            end_of_input: key(libc::VEOF),
        }
    }

    /// 端末が読み込めるようになるまで待ち、1 回読み込む。
    ///
    /// 端末が切断された場合は [`ReadOutcome::EndOfInput`] を返す。
    ///
    /// # Args
    ///
    /// - `buffer`: 読み込み先。空でないこと。
    ///
    /// # Errors
    ///
    /// 待機または読み込みに失敗した場合は [`TtyError::Os`]。
    pub fn read(
        &mut self,
        buffer: &mut [u8],
        watcher: &InterruptWatcher,
    ) -> Result<ReadOutcome, TtyError> {
        end_of_input_on_hangup(read_descriptor(
            self.terminal.device.as_raw_fd(),
            buffer,
            watcher,
        ))
    }

    /// 読み残した入力を捨て、端末属性を元に戻す。
    ///
    /// # Errors
    ///
    /// 入力の破棄と属性の適用のいずれかに失敗した場合は [`TtyError::Os`]。
    /// 属性の適用に成功して、2 回目の破棄だけに失敗した場合も含む。このとき、値の破棄でもう一度試みる。
    pub fn restore(mut self) -> Result<(), TtyError> {
        self.restore_attributes()
    }

    fn restore_attributes(&mut self) -> Result<(), TtyError> {
        apply_attributes(self.terminal.device.as_raw_fd(), &self.original)?;
        self.restored = true;
        Ok(())
    }
}

impl Drop for HiddenInput<'_> {
    fn drop(&mut self) {
        if !self.restored {
            // 失敗した場合は報告先が無いため、結果を無視する。
            let _ = self.restore_attributes();
        }
    }
}

/// 端末属性を取得する。
fn read_attributes(descriptor: RawFd) -> Result<libc::termios, TtyError> {
    // SAFETY: `termios` は整数と整数の配列だけを持ち、全ビット 0 は有効な値である。
    let mut attributes: libc::termios = unsafe { core::mem::zeroed() };
    // SAFETY: `attributes` は書き込み可能な有効な構造体であり、呼び出しの間は生存している。
    if unsafe { libc::tcgetattr(descriptor, &mut attributes) } != 0 {
        return Err(TtyError::last_os(TtyStep::ReadAttributes));
    }
    Ok(attributes)
}

/// 読み残した入力を捨て、端末属性を直ちに適用する。
///
/// `TCSAFLUSH` は出力の完了を待つため、出力が停止した端末では戻らなくなる。
/// そのため、入力の破棄 (`tcflush`) と適用 (`TCSANOW`) を分けて行う。
/// 端末属性を変更する側 ([`Terminal::hide_input`]) の適用でも、同じ順序で行う。
/// 破棄を適用の前に行うのは、適用までの間に届いた入力がエコーされないようにするためである。
/// 適用までの間に届いた入力は、この破棄では捨てられない。
/// そのため、適用の後にもう一度破棄し、後続のプログラムに渡らないようにする。
/// 適用から 2 回目の破棄までの間に届いた入力は、復元後の属性でエコーされた後に捨てられる。
/// 2 回目の破棄より後に届いた入力は、後続のプログラムへの入力であり、捨てない。
/// 属性の復元を優先するため、破棄に失敗しても適用は試みる。
///
/// # Errors
///
/// 破棄と適用のいずれかに失敗した場合は [`TtyError::Os`]。
fn apply_attributes(descriptor: RawFd, attributes: &libc::termios) -> Result<(), TtyError> {
    flush_and_apply(
        || {
            retry_on_interrupt(|| {
                // SAFETY: `tcflush` は整数引数だけを取る。
                unsafe { libc::tcflush(descriptor, libc::TCIFLUSH) }
            })
        },
        || {
            retry_on_interrupt(|| {
                // SAFETY: `attributes` は有効な `termios` への参照で、呼び出しの間は生存している。
                unsafe { libc::tcsetattr(descriptor, libc::TCSANOW, attributes) }
            })
        },
    )
}

/// 入力の破棄、属性の適用、入力の破棄の順に呼ぶ。`apply_attributes` の本体。
///
/// 前の破棄に失敗しても適用は試み、適用に失敗しても後の破棄は行う。
/// 結果は、最初に失敗したものを返す。
fn flush_and_apply(
    mut flush: impl FnMut() -> Result<(), TtyError>,
    mut apply: impl FnMut() -> Result<(), TtyError>,
) -> Result<(), TtyError> {
    let flushed_before = flush();
    let applied = apply();
    let flushed_after = flush();
    flushed_before.and(applied).and(flushed_after)
}

/// 端末属性を操作するシステムコールを、`EINTR` の間は再試行する。
///
/// 属性の復元は、中断のシグナルを受けた後にも完了させる必要がある。
fn retry_on_interrupt(mut call: impl FnMut() -> libc::c_int) -> Result<(), TtyError> {
    loop {
        if call() == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(TtyError::os(TtyStep::WriteAttributes, &error));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ReadOutcome, TtyError, TtyStep, end_of_input_on_hangup, flush_and_apply};

    /// OS の API の失敗を表す結果。
    fn os_error(step: TtyStep, errno: i32) -> Result<ReadOutcome, TtyError> {
        Err(TtyError::Os { step, errno })
    }

    #[test]
    fn test_only_read_failure_with_eio_is_end_of_input() {
        assert_eq!(
            end_of_input_on_hangup(os_error(TtyStep::Read, libc::EIO)),
            Ok(ReadOutcome::EndOfInput),
            "切断した端末の読み込みの変換に失敗。"
        );
        for unchanged in [
            os_error(TtyStep::Read, libc::EBADF),
            os_error(TtyStep::WriteTerminal, libc::EIO),
            Err(TtyError::EchoNotDisabled),
            Ok(ReadOutcome::Data(1)),
            Ok(ReadOutcome::EndOfInput),
            Ok(ReadOutcome::Interrupted),
        ] {
            assert_eq!(
                end_of_input_on_hangup(unchanged),
                unchanged,
                "{unchanged:?} を変えないことの確認に失敗。"
            );
        }
    }

    /// 呼び出しの記録。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Call {
        Flush,
        Apply,
    }

    /// 呼び出しの順序を記録しながら `flush_and_apply` を実行し、記録と結果を返す。
    fn run_recording(
        flush_result: Result<(), TtyError>,
        apply_result: Result<(), TtyError>,
    ) -> (Vec<Call>, Result<(), TtyError>) {
        let calls = core::cell::RefCell::new(Vec::new());
        let result = flush_and_apply(
            || {
                calls.borrow_mut().push(Call::Flush);
                flush_result
            },
            || {
                calls.borrow_mut().push(Call::Apply);
                apply_result
            },
        );
        (calls.into_inner(), result)
    }

    #[test]
    fn test_input_is_flushed_again_after_attributes_are_applied() {
        let (calls, result) = run_recording(Ok(()), Ok(()));
        assert_eq!(result, Ok(()), "成功する呼び出しの結果の確認に失敗。");
        assert_eq!(
            calls,
            [Call::Flush, Call::Apply, Call::Flush],
            "適用の後にも入力を破棄することの確認に失敗。"
        );
    }

    #[test]
    fn test_attributes_are_applied_and_input_flushed_after_flush_failure() {
        let failure = TtyError::Os {
            step: TtyStep::WriteAttributes,
            errno: libc::EIO,
        };
        let (calls, result) = run_recording(Err(failure), Ok(()));
        assert_eq!(
            calls,
            [Call::Flush, Call::Apply, Call::Flush],
            "破棄の失敗の後も適用と再度の破棄を試みることの確認に失敗。"
        );
        assert_eq!(result, Err(failure), "破棄の失敗の報告に失敗。");
    }

    #[test]
    fn test_first_failure_is_reported_when_several_calls_fail() {
        let error = |errno: i32| TtyError::Os {
            step: TtyStep::WriteAttributes,
            errno,
        };
        let cases = [
            (Err(error(1)), Err(error(2)), Err(error(3)), error(1)),
            (Ok(()), Err(error(2)), Err(error(3)), error(2)),
            (Ok(()), Ok(()), Err(error(3)), error(3)),
        ];
        for (before, apply, after, expected) in cases {
            let mut flush_results = [before, after].into_iter();
            let calls = core::cell::Cell::new(0);
            let result = flush_and_apply(
                || {
                    calls.set(calls.get() + 1);
                    flush_results.next().unwrap_or(Ok(()))
                },
                || {
                    calls.set(calls.get() + 1);
                    apply
                },
            );
            assert_eq!(
                result,
                Err(expected),
                "最初に失敗した呼び出しの報告に失敗。"
            );
            assert_eq!(
                calls.get(),
                3,
                "失敗の後も全ての呼び出しを行うことの確認に失敗。"
            );
        }
    }

    #[test]
    fn test_input_is_flushed_after_apply_failure() {
        let failure = TtyError::Os {
            step: TtyStep::WriteAttributes,
            errno: libc::EINVAL,
        };
        let (calls, result) = run_recording(Ok(()), Err(failure));
        assert_eq!(
            calls,
            [Call::Flush, Call::Apply, Call::Flush],
            "適用の失敗の後も入力を破棄することの確認に失敗。"
        );
        assert_eq!(result, Err(failure), "適用の失敗の報告に失敗。");
    }
}

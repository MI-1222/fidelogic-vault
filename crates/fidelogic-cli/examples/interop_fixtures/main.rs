//! # 相互運用テスト用の Vault の生成 (`interop_fixtures`)
//!
//! v1 形式のフィクスチャを `tests/vectors/interop/` に書き出す、または書き出し済みのファイルと一致するかを確かめる。
//! フィクスチャの内容と、乱数を固定する方法は `fixtures.rs` のモジュール doc にある。
//!
//! ## Usage
//!
//! ```text
//! cargo run -p fidelogic-cli --example interop_fixtures -- --check
//! cargo run -p fidelogic-cli --example interop_fixtures -- --write
//! ```
//!
//! - `--check`: 作り直した結果と、ディレクトリの内容を比べる。一致しないファイルを挙げ、終了コード 1 で終わる。
//! - `--write`: ディレクトリの内容を、作り直した結果で置き換える。生成物に無いファイルは消さない。
//!
//! 一致しなくなった場合は、形式か CLI の組み立ての処理が変わっている。
//! 形式を意図して変えた場合に限り、`--write` で作り直す。
//! 最適化しないビルドでは、64 MiB の鍵導出に時間がかかる。`--release` を付けると速い。

mod fixtures;

use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

use fixtures::{fixture_dir, generate};

/// 実行の種類。
enum Mode {
    /// 書き出し済みのファイルと比べる。
    Check,
    /// 書き出す。
    Write,
}

fn main() -> ExitCode {
    let mut stderr = io::stderr();
    let mode = match std::env::args().nth(1).as_deref() {
        Some("--check") if std::env::args().len() == 2 => Mode::Check,
        Some("--write") if std::env::args().len() == 2 => Mode::Write,
        _ => {
            let _ = writeln!(stderr, "使い方: interop_fixtures (--check | --write)");
            return ExitCode::from(2);
        }
    };
    match run(&mode, &mut stderr) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            let _ = writeln!(stderr, "フィクスチャの生成に失敗: {error}");
            ExitCode::FAILURE
        }
    }
}

/// 生成と比較、または書き出しを行う。一致しないファイルがあった場合は `false` を返す。
fn run(mode: &Mode, stderr: &mut impl Write) -> Result<bool, Box<dyn Error>> {
    let directory = fixture_dir();
    let files = generate()?;
    match mode {
        Mode::Write => {
            fs::create_dir_all(&directory)?;
            for file in &files {
                fs::write(directory.join(&file.name), &file.contents)?;
                writeln!(stderr, "書き出しました: {}", file.name)?;
            }
            Ok(true)
        }
        Mode::Check => {
            let mut matched = true;
            for file in &files {
                let on_disk = fs::read(directory.join(&file.name)).ok();
                if on_disk.as_deref() != Some(file.contents.as_slice()) {
                    writeln!(stderr, "一致しません: {}", file.name)?;
                    matched = false;
                }
            }
            if matched {
                writeln!(stderr, "{} 個のファイルの一致を確認。", files.len())?;
            }
            Ok(matched)
        }
    }
}

//! 書き込める状態を待つ出力先 ([`WaitableOutput`]) を、実際のパイプで確かめる統合テスト。
//!
//! 読み手が止まったパイプを満杯にし、待機が無操作の上限と中断のシグナルで戻ること、
//! 読み手が読み進めると書き込みを再開することを検査する。

use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use fidelogic_cli::sys::signal::InterruptWatcher;
use fidelogic_cli::sys::tty::{OutputProgress, WaitableOutput};

type TestResult = Result<(), Box<dyn Error>>;

/// 1 回の書き込みの上限。`WaitableOutput` の doc に書いた値である。
const MAX_WRITE_LEN: usize = 512;

/// 無操作の上限として使う、短い時間。
const SHORT_IDLE: Duration = Duration::from_millis(200);

/// 待機が戻らない不具合を、テストの失敗として検出するための長い上限。
const SAFETY_IDLE: Duration = Duration::from_secs(30);

/// [`InterruptWatcher`] はプロセスで 1 つだけのため、同じプロセスで使うテストを直列にする。
static WATCHER_LOCK: Mutex<()> = Mutex::new(());

/// 書き込み側を `File` にしたパイプ。
fn pipe() -> Result<(std::io::PipeReader, File), Box<dyn Error>> {
    let (reader, writer) = std::io::pipe()?;
    Ok((reader, File::from(OwnedFd::from(writer))))
}

/// 書き込みが待たされるまで書き込み、書き込んだバイト数を返す。上限は呼び出し側が設定しておく。
fn fill(writer: &mut File, watcher: &InterruptWatcher) -> Result<usize, Box<dyn Error>> {
    let mut total = 0;
    loop {
        match writer.write_waiting(&[0u8; MAX_WRITE_LEN], watcher)? {
            OutputProgress::Written(count) => total += count,
            OutputProgress::IdleTimeout => return Ok(total),
            OutputProgress::Interrupted => return Err("書き込みの途中で中断されました。".into()),
        }
    }
}

#[test]
fn test_write_is_limited_to_the_atomic_length() -> TestResult {
    let _serial = WATCHER_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let watcher = InterruptWatcher::install()?;
    let (mut reader, mut writer) = pipe()?;
    let buffer = vec![7u8; MAX_WRITE_LEN * 4];
    assert_eq!(
        writer.write_waiting(&buffer, &watcher)?,
        OutputProgress::Written(MAX_WRITE_LEN),
        "1 回の書き込みの分割に失敗。"
    );
    let mut received = [0u8; MAX_WRITE_LEN * 4];
    let count = reader.read(&mut received)?;
    assert_eq!(count, MAX_WRITE_LEN, "書き込んだ量の確認に失敗。");
    assert!(
        received.iter().take(count).all(|&byte| byte == 7),
        "書き込んだ内容の確認に失敗。"
    );
    Ok(())
}

#[test]
fn test_short_and_empty_writes_are_passed_through() -> TestResult {
    let _serial = WATCHER_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let watcher = InterruptWatcher::install()?;
    let (mut reader, mut writer) = pipe()?;
    for len in [0, 1, MAX_WRITE_LEN - 1] {
        let buffer = vec![9u8; len];
        assert_eq!(
            writer.write_waiting(&buffer, &watcher)?,
            OutputProgress::Written(len),
            "{len} バイトの書き込みに失敗。"
        );
    }
    let mut received = [0u8; MAX_WRITE_LEN * 2];
    assert_eq!(
        reader.read(&mut received)?,
        MAX_WRITE_LEN,
        "書き込んだ量の合計の確認に失敗。"
    );
    Ok(())
}

#[test]
fn test_full_pipe_times_out_and_resumes_after_reading() -> TestResult {
    let _serial = WATCHER_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let watcher = InterruptWatcher::install()?;
    let (mut reader, mut writer) = pipe()?;
    watcher.set_idle_limit(Some(SHORT_IDLE));
    let filled = fill(&mut writer, &watcher)?;
    assert!(filled >= MAX_WRITE_LEN, "パイプを満杯にできませんでした。");
    // 満杯の間は、待機が上限で戻り続ける。
    assert_eq!(
        writer.write_waiting(&[0u8; MAX_WRITE_LEN], &watcher)?,
        OutputProgress::IdleTimeout,
        "満杯のパイプでの上限の確認に失敗。"
    );
    // 読み手が読み進めると、書き込みを再開する。
    let mut drained = [0u8; 4096];
    assert!(reader.read(&mut drained)? > 0);
    assert_eq!(
        writer.write_waiting(&[0u8; MAX_WRITE_LEN], &watcher)?,
        OutputProgress::Written(MAX_WRITE_LEN),
        "読み進めた後の再開に失敗。"
    );
    Ok(())
}

#[test]
fn test_full_pipe_returns_when_interrupted() -> TestResult {
    let _serial = WATCHER_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let watcher = InterruptWatcher::install()?;
    let (_reader, mut writer) = pipe()?;
    watcher.set_idle_limit(Some(SHORT_IDLE));
    fill(&mut writer, &watcher)?;
    // 満杯になった後は、中断のシグナルだけが待機を戻す。
    watcher.set_idle_limit(Some(SAFETY_IDLE));
    let sender = thread::spawn(|| {
        thread::sleep(SHORT_IDLE);
        // SAFETY: ハンドラーを登録したシグナルは、記録するだけである。
        unsafe { libc::kill(libc::getpid(), libc::SIGINT) }
    });
    let progress = writer.write_waiting(&[0u8; MAX_WRITE_LEN], &watcher)?;
    assert_eq!(sender.join().map_err(|_| "送信の失敗")?, 0);
    assert_eq!(
        progress,
        OutputProgress::Interrupted,
        "中断での復帰に失敗。"
    );
    assert!(watcher.is_interrupted(), "中断の記録に失敗。");
    Ok(())
}

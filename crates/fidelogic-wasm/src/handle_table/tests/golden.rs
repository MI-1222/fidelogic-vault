//! ハンドル表のゴールデンベクタの照合。
//!
//! `proofs/Theories/HandleTableGolden.v` の `handle_table_golden_suite` を読み取り、
//! 表の出力と状態が Rocq のモデル (`HandleTableFsm.v`) と一致することを確かめる。
//! 期待する出力とモデルの一致は、同じファイルの定理 `handle_table_golden_suite_conformance` が示す。
//!
//! 読み取りは、ベクタが使う項 (数値、構成子の適用、リスト) だけを受け付け、
//! 未知の構成子と余分な引数は失敗にする。

use super::*;

use alloc::format;
use alloc::string::String;
use core::iter::Peekable;
use core::str::Chars;

use fidelogic_core::error::PrecisError;

/// ベクタを定義する Rocq のソース。
const SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../proofs/Theories/HandleTableGolden.v"
));

/// ベクタの定義の開始を表す行。
const SUITE_HEADER: &str = "Definition handle_table_golden_suite : list GoldenScenario :=";

/// ベクタのシナリオの数。読み取りの漏れを検出する。
const SCENARIO_COUNT: usize = 9;

/// 字句。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Number(u64),
    Word(String),
    Punct(char),
}

/// 項。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Term {
    Number(u64),
    /// 構成子の適用。引数の無い定数を含む。
    Apply(String, Vec<Term>),
    List(Vec<Term>),
}

/// 1 字句の先読みを持つ読み取り器。
struct Parser<'a> {
    chars: Peekable<Chars<'a>>,
    peeked: Option<Token>,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            chars: source.chars().peekable(),
            peeked: None,
        }
    }

    /// 入れ子を含むコメントの本体を読み飛ばす。開き括弧は読み終えていること。
    fn skip_comment(&mut self) {
        let mut depth = 1usize;
        let mut previous = '\0';
        while depth > 0 {
            let current = self.chars.next().expect("コメントの終端の読み取りに失敗。");
            previous = match (previous, current) {
                ('(', '*') => {
                    depth += 1;
                    '\0'
                }
                ('*', ')') => {
                    depth -= 1;
                    '\0'
                }
                _ => current,
            };
        }
    }

    /// 次の字句を読む。
    fn lex(&mut self) -> Token {
        loop {
            let first = self.chars.next().expect("字句の読み取りに失敗。");
            match first {
                c if c.is_whitespace() => {}
                '(' if self.chars.next_if_eq(&'*').is_some() => self.skip_comment(),
                '(' | ')' | '[' | ']' | ';' | '.' => return Token::Punct(first),
                c if c.is_ascii_digit() => {
                    let mut text = String::from(c);
                    while let Some(digit) = self.chars.next_if(char::is_ascii_digit) {
                        text.push(digit);
                    }
                    return Token::Number(text.parse().expect("数値の読み取りに失敗。"));
                }
                c if c.is_ascii_alphabetic() => {
                    let mut text = String::from(c);
                    while let Some(rest) = self
                        .chars
                        .next_if(|&next| next.is_ascii_alphanumeric() || next == '_')
                    {
                        text.push(rest);
                    }
                    return Token::Word(text);
                }
                other => panic!("未対応の文字の読み取りに失敗: {other:?}"),
            }
        }
    }

    fn peek(&mut self) -> &Token {
        if self.peeked.is_none() {
            let token = self.lex();
            self.peeked = Some(token);
        }
        self.peeked.as_ref().expect("先読みに失敗。")
    }

    fn advance(&mut self) -> Token {
        match self.peeked.take() {
            Some(token) => token,
            None => self.lex(),
        }
    }

    fn expect(&mut self, punct: char) {
        let token = self.advance();
        assert_eq!(token, Token::Punct(punct), "区切り文字の読み取りに失敗。");
    }

    /// 次の字句が、引数になる項の先頭かどうか。
    fn starts_atom(&mut self) -> bool {
        matches!(
            self.peek(),
            Token::Number(_) | Token::Word(_) | Token::Punct('(' | '[')
        )
    }

    /// 引数を伴わない形の項。定数、数値、括弧で囲んだ項、リスト。
    fn atom(&mut self) -> Term {
        match self.advance() {
            Token::Number(value) => Term::Number(value),
            Token::Word(name) => Term::Apply(name, Vec::new()),
            Token::Punct('(') => {
                let term = self.term();
                self.expect(')');
                term
            }
            Token::Punct('[') => {
                let mut items = Vec::new();
                if *self.peek() == Token::Punct(']') {
                    self.advance();
                    return Term::List(items);
                }
                loop {
                    items.push(self.term());
                    match self.advance() {
                        Token::Punct(';') => {}
                        Token::Punct(']') => return Term::List(items),
                        other => panic!("リストの読み取りに失敗: {other:?}"),
                    }
                }
            }
            other => panic!("項の読み取りに失敗: {other:?}"),
        }
    }

    /// 構成子の適用を含む項。
    fn term(&mut self) -> Term {
        if let Token::Word(_) = self.peek() {
            let Token::Word(name) = self.advance() else {
                panic!("構成子の読み取りに失敗。");
            };
            let mut arguments = Vec::new();
            while self.starts_atom() {
                arguments.push(self.atom());
            }
            Term::Apply(name, arguments)
        } else {
            self.atom()
        }
    }
}

/// 構成子の名前と引数。
fn application(term: &Term) -> (&str, &[Term]) {
    match term {
        Term::Apply(name, arguments) => (name.as_str(), arguments.as_slice()),
        other => panic!("構成子の適用の読み取りに失敗: {other:?}"),
    }
}

fn list(term: &Term) -> &[Term] {
    match term {
        Term::List(items) => items,
        other => panic!("リストの読み取りに失敗: {other:?}"),
    }
}

fn number<T: TryFrom<u64>>(term: &Term) -> T {
    match term {
        Term::Number(value) => {
            T::try_from(*value).unwrap_or_else(|_| panic!("数値の範囲の確認に失敗: {value}"))
        }
        other => panic!("数値の読み取りに失敗: {other:?}"),
    }
}

fn vault_state(term: &Term) -> VaultState {
    match application(term) {
        ("Locked", []) => VaultState::Locked,
        ("Unlocking", []) => VaultState::Unlocking,
        ("Unlocked", []) => VaultState::Unlocked,
        ("Zeroized", []) => VaultState::Zeroized,
        other => panic!("状態の読み取りに失敗: {other:?}"),
    }
}

fn slot_status(term: &Term) -> SlotStatus {
    match application(term) {
        ("SlotValid", []) => SlotStatus::Valid,
        ("SlotInvalid", []) => SlotStatus::Invalid,
        ("SlotUnset", []) => SlotStatus::Unset,
        other => panic!("スロットの健全性の読み取りに失敗: {other:?}"),
    }
}

fn slot_kind(term: &Term) -> SlotKind {
    match application(term) {
        ("SlotArgon2id", []) => SlotKind::Argon2id,
        ("SlotPrf", []) => SlotKind::Prf,
        ("SlotRecovery", []) => SlotKind::Recovery,
        other => panic!("スロットの種類の読み取りに失敗: {other:?}"),
    }
}

/// 解錠の処理の返り値。エラーの内側の値は、モデルが区別しないため代表値を使う。
fn auth_result(term: &Term) -> Result<(), VaultError> {
    let error = match application(term) {
        ("None", []) => return Ok(()),
        ("Some", [error]) => application(error),
        other => panic!("返り値の読み取りに失敗: {other:?}"),
    };
    Err(match error {
        ("ErrParse", []) => VaultError::Parse(TlvParseError::InvalidFormat),
        ("ErrCrypto", []) => VaultError::Crypto(CryptoError::AeadDecryptionFailed),
        ("ErrSystem", []) => VaultError::System(SystemError::EntropySourceFailed),
        ("ErrPrecis", []) => VaultError::Precis(PrecisError::EmptyInput),
        ("ErrSlotNotFound", []) => VaultError::SlotNotFound,
        ("ErrInvalidState", []) => VaultError::InvalidState,
        ("ErrAuthenticationFailed", []) => VaultError::AuthenticationFailed,
        ("ErrRollbackDetected", []) => VaultError::RollbackDetected,
        other => panic!("エラーの読み取りに失敗: {other:?}"),
    })
}

/// 状態機械の操作を適用する。状態に合わない操作の失敗は、モデルと同じく状態を変えないため無視する。
fn apply_engine_operation(engine: &mut VaultEngine, term: &Term) {
    let _ = match application(term) {
        ("OpStartUnlock", [kind]) => engine.start_unlock(slot_kind(kind)),
        ("OpCompleteUnlock", [kind, dek]) => {
            let [byte] = list(dek) else {
                panic!("DEKの読み取りに失敗: {dek:?}");
            };
            let mut dek = SecretBytes::new([number::<u8>(byte); DEK_LEN]);
            engine.complete_unlock(slot_kind(kind), &mut dek)
        }
        ("OpFailUnlock", []) => engine.fail_unlock(),
        ("OpLock", []) => engine.lock(),
        ("OpZeroizeKey", []) => engine.zeroize_key(),
        ("OpEmergencyZeroize", []) => {
            engine.emergency_zeroize();
            Ok(())
        }
        ("OpReset", []) => engine.reset(),
        other => panic!("状態機械の操作の読み取りに失敗: {other:?}"),
    };
}

/// 指定した状態の状態機械を作る。解錠状態の作成には、健全な Slot 0 を要する。
fn engine_in_state(state: VaultState, slots: KekSlots) -> VaultEngine {
    let mut engine = VaultEngine::new(slots);
    match state {
        VaultState::Locked => {}
        VaultState::Unlocking => {
            assert_eq!(engine.start_unlock(SlotKind::Argon2id), Ok(()));
        }
        VaultState::Unlocked => {
            assert_eq!(unlock_engine(&mut engine, 1), Ok(()));
        }
        VaultState::Zeroized => engine.emergency_zeroize(),
    }
    engine
}

fn expected_output(term: &Term) -> TableOutput {
    match application(term) {
        ("GOpened", [raw]) => TableOutput::Opened(SessionHandle::from_raw(number(raw))),
        ("GDone", []) => TableOutput::Done,
        ("GObserved", [byte, id]) => TableOutput::Observed {
            dek_byte: number(byte),
            id: number(id),
        },
        ("GRejected", [code]) => TableOutput::Rejected(match number::<u32>(code) {
            4 => AUTH_FAILED,
            5 => INVALID_STATE,
            other => panic!("状態コードの読み取りに失敗: {other}"),
        }),
        other => panic!("期待する出力の読み取りに失敗: {other:?}"),
    }
}

/// 1 手を表に適用して、期待する出力か状態と照合する。
fn check_step<const N: usize>(table: &mut HandleTable<Payload, N>, step: &Term, context: &str) {
    let handle = |raw: &Term| SessionHandle::from_raw(number(raw));
    let (actual, expected) = match application(step) {
        ("GOpen", [state, argon2id, prf, recovery, id, expected]) => {
            let slots = KekSlots::new(
                slot_status(argon2id),
                slot_status(prf),
                slot_status(recovery),
            );
            let engine = engine_in_state(vault_state(state), slots);
            let actual = match table.open(engine, Payload::new(number(id))) {
                Ok(handle) => TableOutput::Opened(handle),
                Err(code) => TableOutput::Rejected(code),
            };
            (actual, expected)
        }
        ("GUnlock", [raw, operations, result, expected]) => {
            let result = auth_result(result);
            let outcome = table.unlock(handle(raw), |engine, _| {
                for operation in list(operations) {
                    apply_engine_operation(engine, operation);
                }
                result
            });
            let actual = match outcome {
                Ok(()) => TableOutput::Done,
                Err(code) => TableOutput::Rejected(code),
            };
            (actual, expected)
        }
        ("GLock", [raw, expected]) => {
            let input = TableInput::Lock {
                handle: handle(raw),
            };
            (apply(table, input), expected)
        }
        ("GAccess", [raw, expected]) => {
            let input = TableInput::Access {
                handle: handle(raw),
            };
            (apply(table, input), expected)
        }
        ("GDestroy", [raw, expected]) => {
            let input = TableInput::Destroy {
                handle: handle(raw),
            };
            (apply(table, input), expected)
        }
        ("GState", [raw, expected]) => {
            let expected = match application(expected) {
                ("None", []) => Err(INVALID_STATE),
                ("Some", [state]) => Ok(vault_state(state)),
                other => panic!("期待する状態の読み取りに失敗: {other:?}"),
            };
            assert_eq!(
                table.state(handle(raw)),
                expected,
                "{context}の状態の照合に失敗。"
            );
            return;
        }
        other => panic!("手の読み取りに失敗: {other:?}"),
    };
    assert_eq!(
        actual,
        expected_output(expected),
        "{context}の出力の照合に失敗。"
    );
}

/// `generations` の世代を持つ `N` 行の表で、全手を照合する。
///
/// 世代が 1 の行は新しい表の行をそのまま使い、最初の世代も照合の対象にする。
fn run_scenario<const N: usize>(generations: &[Term], steps: &[Term], scenario: usize) {
    let mut table = HandleTable::<Payload, N>::new();
    for (row, generation) in table.rows.iter_mut().zip(generations) {
        let generation: u32 = number(generation);
        assert!(
            generation <= MAX_GENERATION,
            "最初の世代の範囲の確認に失敗。"
        );
        if generation != 1 {
            row.generation = generation;
        }
    }
    for (index, step) in steps.iter().enumerate() {
        let context = format!("シナリオ{scenario}の手{index}");
        check_step(&mut table, step, &context);
    }
}

#[test]
fn test_table_matches_rocq_golden_vectors() {
    let (_, definition) = SOURCE
        .split_once(SUITE_HEADER)
        .expect("ベクタの定義の検索に失敗。");
    let mut parser = Parser::new(definition);
    let suite = parser.term();
    parser.expect('.');

    let scenarios = list(&suite);
    assert_eq!(
        scenarios.len(),
        SCENARIO_COUNT,
        "シナリオの数の照合に失敗。"
    );
    for (index, scenario) in scenarios.iter().enumerate() {
        let ("mkGoldenScenario", [generations, steps]) = application(scenario) else {
            panic!("シナリオの読み取りに失敗: {scenario:?}");
        };
        let (generations, steps) = (list(generations), list(steps));
        assert!(!steps.is_empty(), "手の無いシナリオの検出。");
        match generations.len() {
            0 => run_scenario::<0>(generations, steps, index),
            1 => run_scenario::<1>(generations, steps, index),
            2 => run_scenario::<2>(generations, steps, index),
            3 => run_scenario::<3>(generations, steps, index),
            rows => panic!("未対応の行数の読み取りに失敗: {rows}"),
        }
    }
}

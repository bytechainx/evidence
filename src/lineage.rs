//! B4：macro provider 溯源绑定（lineage binding）。
//!
//! 记录 provider 请求标识 → raw SHA → lineage → PIT 的溯源绑定链，并纳入
//! [`DecisionComposition`]，使决策与输入数据来源可追溯。
//!
//! ## `CONTRACT_GAP`（跨域，未决）
//!
//! `macro_data` 域的 provider PIT/lineage **数据采集本身**不在本 crate 范围
//! （本 crate 不依赖 `contracts` / 分析域，见 `lib.rs` 模块文档）。本模块只
//! **消费其契约**：`provider_request_id` / `raw_sha256` / `lineage` / `pit`
//! 四字段。因此 [`verify_lineage`] 校验的是**结构性一致性**（字段存在且格式
//! 合法，使 raw SHA→lineage→PIT 链完整可追溯）；provider 侧真实数据的
//! **内容级对账**须待 `macro_data` 域提供数据契约后由该域实现。

use crate::{validate_component, validate_digest, CommaPolicy, EvidenceError};

/// 单条 macro provider 溯源绑定。
///
/// 字段私有，仅 [`LineageBinding::new`] 可构造通过校验的实例；
/// [`verify_lineage`] 独立复验全部不变量，不信任构造结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageBinding {
    /// macro provider 请求标识（非空，无行协议保留字符）。
    provider_request_id: String,
    /// provider 返回原始数据的 SHA-256 摘要（64 位十六进制）。
    raw_sha256: String,
    /// 溯源标识（lineage），例如数据批次血缘标识（非空）。
    lineage: String,
    /// PIT（Point-in-Time）时间点：严格 RFC 3339 时间戳或规范 `i64` Unix epoch 整数字符串。
    pit: String,
}

impl LineageBinding {
    /// 创建并校验一条溯源绑定。
    ///
    /// # Errors
    ///
    /// 当任一字段为空、包含保留字符、`raw_sha256` 非 64 位十六进制或 `pit` 格式不合法时，
    /// 返回对应的 [`EvidenceError`]。
    pub fn new(
        provider_request_id: impl Into<String>,
        raw_sha256: impl Into<String>,
        lineage: impl Into<String>,
        pit: impl Into<String>,
    ) -> Result<Self, EvidenceError> {
        let binding = Self {
            provider_request_id: provider_request_id.into(),
            raw_sha256: raw_sha256.into(),
            lineage: lineage.into(),
            pit: pit.into(),
        };
        verify_lineage(&binding)?;
        Ok(binding)
    }

    /// macro provider 请求标识。
    #[must_use]
    pub fn provider_request_id(&self) -> &str {
        &self.provider_request_id
    }

    /// provider 原始数据的 SHA-256 摘要（64 位十六进制）。
    #[must_use]
    pub fn raw_sha256(&self) -> &str {
        &self.raw_sha256
    }

    /// 溯源标识（lineage）。
    #[must_use]
    pub fn lineage(&self) -> &str {
        &self.lineage
    }

    /// PIT 时间点。
    #[must_use]
    pub fn pit(&self) -> &str {
        &self.pit
    }
}

/// 决策与输入数据溯源的组合视图（B4 FR-002）。
///
/// 字段私有，仅 [`DecisionComposition::new`] 可构造通过校验的实例；
/// [`verify_composition`] 独立复验全部不变量。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionComposition {
    /// 决策标识（非空，无行协议保留字符）。
    decision_id: String,
    /// 该决策输入的全部溯源绑定（至少一条）。
    composition: Vec<LineageBinding>,
    /// 可选的外部记录引用（如证据记录标识）。
    record_ref: Option<String>,
}

impl DecisionComposition {
    /// 创建并校验一个决策组合。
    ///
    /// # Errors
    ///
    /// 当 `decision_id`、`record_ref` 或任一 [`LineageBinding`] 校验失败，或 `composition`
    /// 为空时，返回对应的 [`EvidenceError`]。
    pub fn new(
        decision_id: impl Into<String>,
        composition: Vec<LineageBinding>,
        record_ref: Option<String>,
    ) -> Result<Self, EvidenceError> {
        let document = Self {
            decision_id: decision_id.into(),
            composition,
            record_ref,
        };
        verify_composition(&document)?;
        Ok(document)
    }

    /// 决策标识。
    #[must_use]
    pub fn decision_id(&self) -> &str {
        &self.decision_id
    }

    /// 输入溯源绑定集合。
    #[must_use]
    pub fn composition(&self) -> &[LineageBinding] {
        &self.composition
    }

    /// 外部记录引用（可选）。
    #[must_use]
    pub fn record_ref(&self) -> Option<&str> {
        self.record_ref.as_deref()
    }
}

/// 溯源一致性校验（B4 FR-003）：校验单个 [`LineageBinding`] 的结构性不变量。
///
/// 校验内容：`provider_request_id` / `lineage` 非空且无保留字符、
/// `raw_sha256` 为 64 位十六进制、`pit` 为严格 RFC 3339 时间戳或规范 `i64` Unix epoch 整数字符串。
/// 内容级与 provider 数据对账见模块文档 `CONTRACT_GAP`。
///
/// # Errors
///
/// 当任一字段不满足结构性不变量时，返回对应的 [`EvidenceError`]。
pub fn verify_lineage(binding: &LineageBinding) -> Result<(), EvidenceError> {
    validate_component(
        "provider_request_id",
        &binding.provider_request_id,
        CommaPolicy::Allowed,
    )?;
    validate_digest("raw_sha256", &binding.raw_sha256)?;
    validate_component("lineage", &binding.lineage, CommaPolicy::Allowed)?;
    validate_pit(&binding.pit)
}

/// 溯源组合一致性校验（B4 FR-003）：校验 [`DecisionComposition`] 及其中每个绑定。
///
/// # Errors
///
/// 当 `decision_id`、`record_ref` 或任一子绑定校验失败，或 `composition` 为空时，
/// 返回对应的 [`EvidenceError`]。
pub fn verify_composition(composition: &DecisionComposition) -> Result<(), EvidenceError> {
    validate_component(
        "decision_id",
        &composition.decision_id,
        CommaPolicy::Allowed,
    )?;
    if let Some(record_ref) = &composition.record_ref {
        validate_component("record_ref", record_ref, CommaPolicy::Allowed)?;
    }
    if composition.composition.is_empty() {
        return Err(EvidenceError::EmptyField("composition"));
    }
    for binding in &composition.composition {
        verify_lineage(binding)?;
    }
    Ok(())
}

/// 校验 PIT 时间点：规范 `i64` Unix epoch 整数字符串或严格 RFC 3339 时间戳。
fn validate_pit(value: &str) -> Result<(), EvidenceError> {
    validate_component("pit", value, CommaPolicy::Reserved)?;
    if is_canonical_i64_epoch(value) || is_rfc3339(value) {
        Ok(())
    } else {
        Err(EvidenceError::LineageInvalid(format!(
            "pit 必须是 RFC 3339 时间戳或规范 i64 Unix epoch 整数字符串，实际：{value}"
        )))
    }
}

/// 规范 `i64` Unix epoch 整数字符串校验。
///
/// 允许 `"0"`、负 epoch 与任意合法 `i64`（覆盖秒/毫秒/微秒/纳秒）；
/// 严格拒绝前导零、`"-0"`、`"+..."`、非数字字符与超 `i64` 大数。
fn is_canonical_i64_epoch(value: &str) -> bool {
    if value == "0" {
        return true;
    }
    let digits = match value.strip_prefix('-') {
        Some(rest) => rest,
        None => value,
    };
    let bytes = digits.as_bytes();
    match bytes.first() {
        Some(first) if (b'1'..=b'9').contains(first) => {}
        _ => return false,
    }
    bytes.iter().all(u8::is_ascii_digit) && value.parse::<i64>().is_ok()
}

/// 严格 RFC 3339 时间戳校验（语法形状 + 真实公历闰年/天数 + 时分秒与时区偏移边界）。
fn is_rfc3339(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }

    let Some(year) = parse_four_digits(&bytes[0..4]) else {
        return false;
    };
    let Some(month) = parse_two_digits(&bytes[5..7]) else {
        return false;
    };
    let Some(day) = parse_two_digits(&bytes[8..10]) else {
        return false;
    };
    let Some(max_day) = days_in_month(year, month) else {
        return false;
    };
    if day == 0 || day > max_day {
        return false;
    }

    let Some(hour) = parse_two_digits(&bytes[11..13]) else {
        return false;
    };
    let Some(minute) = parse_two_digits(&bytes[14..16]) else {
        return false;
    };
    let Some(second) = parse_two_digits(&bytes[17..19]) else {
        return false;
    };
    if hour > 23 || minute > 59 || second > 60 {
        return false;
    }

    let mut index = 19;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let fraction_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == fraction_start {
            return false;
        }
    }

    let rest = &bytes[index..];
    rest == b"Z" || is_utc_offset(rest)
}

/// `±HH:MM` 时区偏移校验（小时 `0..=23`、分钟 `0..=59`）。
fn is_utc_offset(bytes: &[u8]) -> bool {
    if bytes.len() != 6 || (bytes[0] != b'+' && bytes[0] != b'-') || bytes[3] != b':' {
        return false;
    }
    let Some(hour) = parse_two_digits(&bytes[1..3]) else {
        return false;
    };
    let Some(minute) = parse_two_digits(&bytes[4..6]) else {
        return false;
    };
    hour <= 23 && minute <= 59
}

fn parse_two_digits(bytes: &[u8]) -> Option<u8> {
    if bytes.len() != 2 || !bytes[0].is_ascii_digit() || !bytes[1].is_ascii_digit() {
        return None;
    }
    Some((bytes[0] - b'0') * 10 + (bytes[1] - b'0'))
}

fn parse_four_digits(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 4 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc: u16 = 0;
    for &byte in bytes {
        acc = acc * 10 + u16::from(byte - b'0');
    }
    Some(acc)
}

fn is_leap_year(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: u16, month: u8) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{verify_composition, verify_lineage, DecisionComposition, LineageBinding};
    use crate::{sha256_hex, EvidenceError};

    const REQUEST_ID: &str = "provider-request-001";
    const LINEAGE: &str = "fred/series/2026-08-27";
    const PIT_RFC3339: &str = "2026-08-27T12:34:56Z";
    const PIT_MILLIS: &str = "1785249296000";

    fn raw_sha() -> String {
        sha256_hex(b"raw-provider-payload")
    }

    fn sample_binding() -> LineageBinding {
        LineageBinding::new(REQUEST_ID, raw_sha(), LINEAGE, PIT_RFC3339).expect("绑定有效")
    }

    fn sample_composition() -> DecisionComposition {
        DecisionComposition::new(
            "decision-001",
            vec![sample_binding()],
            Some("evidence-record-001".into()),
        )
        .expect("组合有效")
    }

    #[test]
    fn lineage_roundtrip() {
        let binding = sample_binding();
        assert_eq!(binding.provider_request_id(), REQUEST_ID);
        assert_eq!(binding.raw_sha256(), raw_sha());
        assert_eq!(binding.lineage(), LINEAGE);
        assert_eq!(binding.pit(), PIT_RFC3339);
        assert!(verify_lineage(&binding).is_ok());
    }

    #[test]
    fn composition_roundtrip() {
        let document = sample_composition();
        assert_eq!(document.decision_id(), "decision-001");
        assert_eq!(document.composition().len(), 1);
        assert_eq!(document.record_ref(), Some("evidence-record-001"));
        assert!(verify_composition(&document).is_ok());
    }

    #[test]
    fn composition_accepts_missing_record_ref() {
        let document = DecisionComposition::new("decision-002", vec![sample_binding()], None)
            .expect("组合有效");
        assert_eq!(document.record_ref(), None);
    }

    #[test]
    fn accepts_rfc3339_with_fraction_and_offset() {
        let binding = LineageBinding::new(
            REQUEST_ID,
            raw_sha(),
            LINEAGE,
            "2026-08-27T12:34:56.123+08:00",
        )
        .expect("带小数秒与偏移的 RFC3339 有效");
        assert!(verify_lineage(&binding).is_ok());
    }

    #[test]
    fn accepts_unix_millis() {
        let binding =
            LineageBinding::new(REQUEST_ID, raw_sha(), LINEAGE, PIT_MILLIS).expect("Unix 毫秒有效");
        assert!(verify_lineage(&binding).is_ok());
    }

    #[test]
    fn rejects_empty_provider_request_id() {
        let result = LineageBinding::new("", raw_sha(), LINEAGE, PIT_RFC3339);
        assert!(matches!(
            result,
            Err(EvidenceError::EmptyField("provider_request_id"))
        ));
    }

    #[test]
    fn rejects_empty_lineage() {
        let result = LineageBinding::new(REQUEST_ID, raw_sha(), "", PIT_RFC3339);
        assert!(matches!(result, Err(EvidenceError::EmptyField("lineage"))));
    }

    #[test]
    fn rejects_empty_pit() {
        let result = LineageBinding::new(REQUEST_ID, raw_sha(), LINEAGE, "");
        assert!(matches!(result, Err(EvidenceError::EmptyField("pit"))));
    }

    #[test]
    fn rejects_malformed_raw_sha256() {
        let result = LineageBinding::new(REQUEST_ID, "not-a-sha", LINEAGE, PIT_RFC3339);
        assert!(matches!(
            result,
            Err(EvidenceError::InvalidDigest("raw_sha256"))
        ));
    }

    #[test]
    fn rejects_short_raw_sha256() {
        // 长度不足 64 的十六进制摘要 → 拒绝。
        let result = LineageBinding::new(REQUEST_ID, "abcd", LINEAGE, PIT_RFC3339);
        assert!(matches!(
            result,
            Err(EvidenceError::InvalidDigest("raw_sha256"))
        ));
    }

    #[test]
    fn rejects_non_rfc3339_pit() {
        // 不是时间戳形状、也不是数字串 → 拒绝。
        let result = LineageBinding::new(REQUEST_ID, raw_sha(), LINEAGE, "2026-08-27");
        assert!(matches!(result, Err(EvidenceError::LineageInvalid(_))));
    }

    #[test]
    fn accepts_canonical_i64_epoch_pits() {
        let valid_epochs = [
            "0",
            "-1",
            "-1000",
            "-2208988800000",
            "-9223372036854775808",
            "1",
            "1234567890",
            PIT_MILLIS,
            "1785249296000000000",
            "9223372036854775807",
        ];
        for pit in valid_epochs {
            let result = LineageBinding::new(REQUEST_ID, raw_sha(), LINEAGE, pit);
            assert!(
                result.is_ok(),
                "合法 i64 epoch pit {pit} 应被接受：{result:?}"
            );
            if let Ok(binding) = result {
                assert!(verify_lineage(&binding).is_ok(), "pit={pit}");
            }
        }
    }

    #[test]
    fn rejects_non_canonical_or_out_of_range_epoch_pits() {
        let invalid_epochs = [
            "00",
            "01",
            "0000000000000",
            "-0",
            "-01",
            "-0000000000000",
            "+0",
            "+1",
            "+1785249296000",
            "-",
            "1234abc",
            "1_000",
            " 1000",
            "1000 ",
            "9223372036854775808",
            "-9223372036854775809",
            "99999999999999999999999999",
        ];
        for pit in invalid_epochs {
            let result = LineageBinding::new(REQUEST_ID, raw_sha(), LINEAGE, pit);
            assert!(
                matches!(result, Err(EvidenceError::LineageInvalid(_))),
                "非法 epoch pit 必须被拒绝：{pit}"
            );
        }
    }

    #[test]
    fn accepts_valid_rfc3339_calendar_and_timezone_boundaries() {
        let valid_timestamps = [
            "2024-02-29T23:59:59Z",
            "2000-02-29T00:00:00Z",
            "2026-02-28T23:59:59Z",
            "2016-12-31T23:59:60Z",
            "2026-04-30T00:00:00+00:00",
            "2026-01-31T00:00:00-00:00",
            "2026-08-27T12:34:56.123456789+23:59",
            "2026-08-27T00:00:00.0-23:59",
        ];
        for pit in valid_timestamps {
            let result = LineageBinding::new(REQUEST_ID, raw_sha(), LINEAGE, pit);
            assert!(
                result.is_ok(),
                "合法 RFC 3339 pit {pit} 应被接受：{result:?}"
            );
            if let Ok(binding) = result {
                assert!(verify_lineage(&binding).is_ok(), "pit={pit}");
            }
        }
    }

    #[test]
    fn rejects_invalid_rfc3339_calendar_time_and_timezone_values() {
        let invalid_timestamps = [
            "2026-02-30T99:99:99+99:99",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-08-27T24:00:00Z",
            "2026-08-27T12:60:00Z",
            "2026-08-27T12:34:61Z",
            "2026-08-27T12:34:56+24:00",
            "2026-08-27T12:34:56-24:00",
            "2026-08-27T12:34:56+08:60",
            "2026-08-27T12:34:56-08:60",
            "2026-08-27T12:34:56.Z",
            "2026-08-27T12:34:56Zextra",
            "2026-08-27 12:34:56Z",
        ];
        for pit in invalid_timestamps {
            let result = LineageBinding::new(REQUEST_ID, raw_sha(), LINEAGE, pit);
            assert!(
                matches!(result, Err(EvidenceError::LineageInvalid(_))),
                "非法 RFC 3339 pit 必须被拒绝：{pit}"
            );
        }
    }

    #[test]
    fn verify_rejects_tampered_raw_sha256() {
        // 构造后篡改 raw_sha256 → 独立 verify 拒绝（不信任构造结果）。
        let mut binding = sample_binding();
        binding.raw_sha256 = "tampered-sha-value".into();
        assert!(matches!(
            verify_lineage(&binding),
            Err(EvidenceError::InvalidDigest(_))
        ));
    }

    #[test]
    fn verify_rejects_tampered_pit() {
        // 构造后篡改 pit → 独立 verify 拒绝。
        let mut binding = sample_binding();
        binding.pit = "not-a-pit".into();
        assert!(matches!(
            verify_lineage(&binding),
            Err(EvidenceError::LineageInvalid(_))
        ));
    }

    #[test]
    fn verify_rejects_tampered_provider_request_id() {
        // 构造后篡改 provider_request_id 为非法值（空串）→ 独立 verify 拒绝。
        let mut binding = sample_binding();
        binding.provider_request_id.clear();
        assert!(matches!(
            verify_lineage(&binding),
            Err(EvidenceError::EmptyField("provider_request_id"))
        ));

        // 篡改为含行协议保留字符的非法值 → 拒绝。
        let mut binding = sample_binding();
        binding.provider_request_id = "provider|tampered".into();
        assert!(matches!(
            verify_lineage(&binding),
            Err(EvidenceError::InvalidCharacter("provider_request_id"))
        ));
    }

    #[test]
    fn verify_rejects_tampered_lineage() {
        // 构造后篡改 lineage 为非法值（空串）→ 独立 verify 拒绝。
        let mut binding = sample_binding();
        binding.lineage.clear();
        assert!(matches!(
            verify_lineage(&binding),
            Err(EvidenceError::EmptyField("lineage"))
        ));

        // 篡改为含行协议保留字符的非法值 → 拒绝。
        let mut binding = sample_binding();
        binding.lineage = "lineage|tampered".into();
        assert!(matches!(
            verify_lineage(&binding),
            Err(EvidenceError::InvalidCharacter("lineage"))
        ));
    }

    #[test]
    fn composition_rejects_empty_bindings() {
        let result = DecisionComposition::new("decision-003", vec![], None);
        assert!(matches!(
            result,
            Err(EvidenceError::EmptyField("composition"))
        ));
    }

    #[test]
    fn composition_rejects_tampered_binding() {
        // composition 内某个绑定被篡改 → verify_composition 拒绝。
        let mut binding = sample_binding();
        binding.raw_sha256 = "tampered-sha".into();
        let result = DecisionComposition::new("decision-004", vec![binding], None);
        assert!(matches!(result, Err(EvidenceError::InvalidDigest(_))));
    }

    #[test]
    fn composition_rejects_empty_decision_id() {
        let result = DecisionComposition::new("", vec![sample_binding()], None);
        assert!(matches!(
            result,
            Err(EvidenceError::EmptyField("decision_id"))
        ));
    }
}

//! Evidence 追加端口与持久性契约。
//!
//! 从 crate 根下沉而来：集中定义 [`EvidenceDurability`]、同步追加面 [`EvidenceStore`]、
//! 异步追加面 [`AsyncEvidenceStore`]、同步到异步的兼容桥以及内部共享幂等查重原语
//! `idempotent_lookup`。公开类型经 crate 根 `pub use` 原样导出，路径与拆分前一致。

use crate::{AppendReceipt, EvidenceAppendOutcome, EvidenceError, EvidenceRecord, ReceiptBinding};

/// Evidence store 提供的持久性能力。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceDurability {
    /// 仅进程内保存，进程退出后不可恢复。
    Volatile,
    /// 本地介质已执行追加 flush 与 sync；不代表远程高可用或合规审计。
    LocalDurable,
    /// 由远程持久化服务确认；具体数据库映射由 consumer-owned adapter 持有。
    RemoteDurable,
}

/// Evidence 追加面；领域与应用通过该 seam 注入实现。
pub trait EvidenceStore: Send + Sync {
    /// 返回该 store 能够提供的持久性能力。
    fn durability(&self) -> EvidenceDurability {
        EvidenceDurability::Volatile
    }

    /// 追加一条已经校验的 Evidence 记录。
    ///
    /// # Errors
    ///
    /// 当记录校验失败、存储已关闭、锁中毒或持久化失败时，返回对应的 [`EvidenceError`]。
    fn append(&self, record: &EvidenceRecord) -> Result<AppendReceipt, EvidenceError>;

    /// 以规范化记录作为幂等键追加 Evidence。
    ///
    /// 未实现该能力的适配器默认拒绝调用，避免调用方把普通追加误认为可重试。
    ///
    /// # Errors
    ///
    /// 当适配器不支持幂等追加，或追加校验、加锁、持久化失败时，返回对应的 [`EvidenceError`]。
    fn append_idempotent(&self, _record: &EvidenceRecord) -> Result<AppendReceipt, EvidenceError> {
        Err(EvidenceError::IdempotencyUnsupported)
    }

    /// 追加 Evidence 并写入 B1 receipt 绑定（commit / environment / artifact 摘要）。
    ///
    /// # Errors
    ///
    /// 当适配器不支持 receipt 绑定，或记录/绑定校验、持久化失败时，返回对应的 [`EvidenceError`]。
    fn append_with_binding(
        &self,
        _record: &EvidenceRecord,
        _binding: &ReceiptBinding,
    ) -> Result<AppendReceipt, EvidenceError> {
        Err(EvidenceError::BindingUnsupported)
    }

    /// 幂等追加并写入 B1 receipt 绑定。
    ///
    /// # Errors
    ///
    /// 当适配器不支持 receipt 绑定、已有记录绑定冲突，或校验/持久化失败时，
    /// 返回对应的 [`EvidenceError`]。
    fn append_idempotent_with_binding(
        &self,
        _record: &EvidenceRecord,
        _binding: &ReceiptBinding,
    ) -> Result<AppendReceipt, EvidenceError> {
        Err(EvidenceError::BindingUnsupported)
    }
}

/// 异步 Evidence 追加面，供远程持久化适配器使用。
///
/// 该 port 与同步 [`EvidenceStore`] 并列，避免让本地文件实现承担异步
/// runtime 依赖；实现方仍必须返回完整 [`AppendReceipt`]，调用方不得把
/// `append` 的网络错误当作成功。
#[async_trait::async_trait]
pub trait AsyncEvidenceStore: Send + Sync {
    /// 返回该 store 能够提供的持久性能力。
    fn durability(&self) -> EvidenceDurability {
        EvidenceDurability::Volatile
    }

    /// 异步追加一条已经校验的 Evidence 记录。
    async fn append(&self, record: &EvidenceRecord) -> Result<AppendReceipt, EvidenceError>;

    /// 以规范化记录作为幂等键追加 Evidence。
    async fn append_idempotent(
        &self,
        _record: &EvidenceRecord,
    ) -> Result<AppendReceipt, EvidenceError> {
        Err(EvidenceError::IdempotencyUnsupported)
    }

    /// 异步追加并写入 B1 receipt 绑定。
    async fn append_with_binding(
        &self,
        _record: &EvidenceRecord,
        _binding: &ReceiptBinding,
    ) -> Result<AppendReceipt, EvidenceError> {
        Err(EvidenceError::BindingUnsupported)
    }

    /// 异步幂等追加并写入 B1 receipt 绑定。
    async fn append_idempotent_with_binding(
        &self,
        _record: &EvidenceRecord,
        _binding: &ReceiptBinding,
    ) -> Result<AppendReceipt, EvidenceError> {
        Err(EvidenceError::BindingUnsupported)
    }

    /// 追加并保留“已追加 / 幂等重放 / 结果未知”的区别。
    ///
    /// 默认实现兼容已有异步 store；只有能够判断远程提交不确定性的适配器才应
    /// 覆盖该方法返回 [`EvidenceAppendOutcome::ResultUnknown`]。
    async fn append_idempotent_outcome(
        &self,
        record: &EvidenceRecord,
    ) -> Result<EvidenceAppendOutcome, EvidenceError> {
        self.append_idempotent(record)
            .await
            .map(EvidenceAppendOutcome::Appended)
    }

    /// 幂等追加并保留 outcome 区分，同时写入 B1 receipt 绑定。
    async fn append_idempotent_outcome_with_binding(
        &self,
        record: &EvidenceRecord,
        binding: &ReceiptBinding,
    ) -> Result<EvidenceAppendOutcome, EvidenceError> {
        self.append_idempotent_with_binding(record, binding)
            .await
            .map(EvidenceAppendOutcome::Appended)
    }
}

/// 同步 store 的异步兼容桥；不会伪造远程持久性能力。
#[async_trait::async_trait]
impl<T> AsyncEvidenceStore for T
where
    T: EvidenceStore + ?Sized,
{
    fn durability(&self) -> EvidenceDurability {
        EvidenceStore::durability(self)
    }

    async fn append(&self, record: &EvidenceRecord) -> Result<AppendReceipt, EvidenceError> {
        EvidenceStore::append(self, record)
    }

    async fn append_idempotent(
        &self,
        record: &EvidenceRecord,
    ) -> Result<AppendReceipt, EvidenceError> {
        EvidenceStore::append_idempotent(self, record)
    }

    async fn append_with_binding(
        &self,
        record: &EvidenceRecord,
        binding: &ReceiptBinding,
    ) -> Result<AppendReceipt, EvidenceError> {
        EvidenceStore::append_with_binding(self, record, binding)
    }

    async fn append_idempotent_with_binding(
        &self,
        record: &EvidenceRecord,
        binding: &ReceiptBinding,
    ) -> Result<AppendReceipt, EvidenceError> {
        EvidenceStore::append_idempotent_with_binding(self, record, binding)
    }
}

pub(crate) fn idempotent_lookup<'a>(
    entries: &'a [AppendReceipt],
    record: &EvidenceRecord,
    binding: Option<&ReceiptBinding>,
) -> Result<Option<&'a AppendReceipt>, EvidenceError> {
    let Some(existing) = entries.iter().find(|entry| entry.record == *record) else {
        return Ok(None);
    };
    if let Some(binding) = binding {
        if existing.binding.as_ref() != Some(binding) {
            return Err(EvidenceError::BindingMismatch);
        }
    }
    Ok(Some(existing))
}

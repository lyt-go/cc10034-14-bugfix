"""跨模块数据流服务：提供业务Service之间的关联查询和联动操作。

不改变各Service已有的CRUD/状态流转能力，仅在需要跨模块消费时通过本模块完成。
"""
from __future__ import annotations

from typing import Any

from app.store import store


def find_rows(module: str, *, status: str | None = None) -> list[dict[str, Any]]:
    """读取指定模块的全部行，可按状态筛选。"""
    rows = store.rows(module)
    if status:
        return [r for r in rows if r.get("status") == status]
    return list(rows)


def find_by_field(module: str, field: str, value: str) -> list[dict[str, Any]]:
    """按字段值匹配模块行，用于跨模块关联。"""
    rows = store.rows(module)
    return [r for r in rows if str(r.get(field, "")).casefold() == value.casefold()]


# ——————————— 跨模块联动方法 ———————————


def mask_rules_for_classify(classify_tag_id: int) -> list[dict[str, Any]]:
    """给定一个分级标签，返回适用于该标签的生效脱敏规则。"""
    row = store.find("classify_tag", classify_tag_id)
    if not row:
        return []
    requirement = str(row.get("脱敏要求", "")).casefold()
    rules = store.rows("mask_rule")
    results: list[dict[str, Any]] = []
    for r in rules:
        if r.get("status") == "已生效":
            results.append(r)
    return results


def noise_engine_for_budget(privacy_budget_id: int) -> list[dict[str, Any]]:
    """给定一个隐私预算，返回匹配的已生效噪声配置。"""
    row = store.find("privacy_budget", privacy_budget_id)
    if not row:
        return []
    eps = row.get("总预算Epsilon", "")
    noises = store.rows("noise_engine")
    results: list[dict[str, Any]] = []
    for n in noises:
        if n.get("status") == "已生效":
            results.append(n)
    return results


def budget_for_differential_query(privacy_budget_id: int) -> dict[str, Any] | None:
    """给定差分查询关联的预算ID，返回剩余预算信息。"""
    row = store.find("privacy_budget", privacy_budget_id)
    if not row:
        return None
    return {
        "budget_id": row.get("id"),
        "total": row.get("总预算Epsilon"),
        "consumed": row.get("已消耗Epsilon"),
        "status": row.get("status"),
        "reset_time": row.get("重置时间"),
    }


def gradient_config_for_secure_agg(secure_agg_id: int) -> list[dict[str, Any]]:
    """给定安全聚合任务，返回已启用的梯度加密配置。"""
    row = store.find("secure_agg", secure_agg_id)
    if not row:
        return []
    configs = store.rows("gradient_encrypt")
    results: list[dict[str, Any]] = []
    for c in configs:
        if c.get("status") in ("已启用", "待验证"):
            results.append(c)
    return results


def anomaly_rules_for_audit(access_audit_id: int) -> list[dict[str, Any]]:
    """给定访问审计记录，返回匹配的异常检测规则。"""
    row = store.find("access_audit", access_audit_id)
    if not row:
        return []
    level = str(row.get("敏感等级", "")).casefold()
    rules = store.rows("anomaly_detect")
    results: list[dict[str, Any]] = []
    for r in rules:
        if r.get("status") in ("已启用", "待验证"):
            results.append(r)
    return results


def consent_for_grant(grant_approval_id: int) -> dict[str, Any] | None:
    """给定授权申请，检查关联的数据主体是否已有有效同意记录。"""
    row = store.find("grant_approval", grant_approval_id)
    if not row:
        return None
    applicant = str(row.get("申请人", ""))
    consents = store.rows("consent_registry")
    for c in consents:
        if str(c.get("数据主体", "")).casefold().find(applicant.casefold()) >= 0 and c.get("status") == "已同意":
            return c
    return None


def k_anonymity_for_pseudonym(pseudonym_id: int) -> list[dict[str, Any]]:
    """给定假名映射，返回相关的K匿名检查结果。"""
    row = store.find("pseudonym", pseudonym_id)
    if not row:
        return []
    checks = store.rows("k_anonymity")
    results: list[dict[str, Any]] = []
    for c in checks:
        if c.get("status") in ("已通过", "未通过"):
            results.append(c)
    return results


def risk_scan_for_watermark(watermark_id: int) -> list[dict[str, Any]]:
    """给定水印记录，返回**同一关联样本**的扫描结果。

    检测面板与溯源入口共用这一份样本关联：只返回扫描任务
    「关联样本标识」与水印记录完全一致的报告，同一数据集导出的
    其他样本（例如样本乙）的扫描结论不得出现在样本甲的凭据里。
    """
    row = store.find("watermark", watermark_id)
    if not row:
        return []
    sample_key = str(row.get("关联样本标识", "")).strip()
    if not sample_key:
        return []
    scans = store.rows("risk_scan")
    return [
        s for s in scans
        if str(s.get("关联样本标识", "")).strip().casefold() == sample_key.casefold()
        and s.get("status") in ("已完成", "已确认", "扫描中")
    ]


# 已产出正式结论、可作为检测/溯源凭据的扫描状态。
EFFECTIVE_SCAN_STATUSES = ("已完成", "已确认")


def _is_high_risk(level: Any) -> bool:
    """风险等级以包含「高」字判定为高风险（如「高」「暂定为高」）。"""
    return "高" in str(level or "")


def completed_scans_for_sample(sample_key: str) -> list[dict[str, Any]]:
    """返回某样本全部已出具结论的扫描报告，按扫描 ID（即出具先后）排序。"""
    key = str(sample_key or "").strip().casefold()
    if not key:
        return []
    scans = store.rows("risk_scan")
    reports = [
        s for s in scans
        if str(s.get("关联样本标识", "")).strip().casefold() == key
        and s.get("status") in EFFECTIVE_SCAN_STATUSES
    ]
    return sorted(reports, key=lambda s: int(s.get("id", 0)))


def verify_scan_sample(scan_id: int, sample_key: str) -> dict[str, Any] | None:
    """核对某份扫描报告是否属于指定样本，跨样本引用一律返回 None。"""
    scan = store.find("risk_scan", scan_id)
    if scan is None:
        return None
    if str(scan.get("关联样本标识", "")).strip().casefold() != str(sample_key or "").strip().casefold():
        return None
    return scan


def sample_risk_credential(sample_key: str) -> dict[str, Any]:
    """扫描服务核对**具体样本**后出具的样本风险凭据。

    同一样本复扫可能给出与首份报告不同的结论，这里同时返回首份
    报告（原报告）、最新报告、结论是否冲突以及溯源路由，页面据此
    表明本次的确切依据，而不是笼统展示一份扫描记录。
    """
    reports = completed_scans_for_sample(sample_key)
    first_report = reports[0] if reports else None
    latest_report = reports[-1] if reports else None
    latest_level = str(latest_report.get("风险等级", "")) if latest_report else ""
    high_risk = bool(latest_report) and _is_high_risk(latest_level)
    first_level = str(first_report.get("风险等级", "")) if first_report else ""
    conflict = bool(reports) and _is_high_risk(latest_level) != _is_high_risk(first_level)

    if not reports:
        route = "不可溯源"
        can_trace = False
        message = "该样本尚无已完成的扫描报告，不能借用其他样本的结论，请先完成本样本扫描"
    elif high_risk:
        route = "人工复核"
        can_trace = False
        message = f"最新报告{latest_report.get('报告编号', '')}结论为高风险，须转人工复核，暂不能发起普通溯源"
    else:
        route = "普通溯源"
        can_trace = True
        message = f"最新报告{latest_report.get('报告编号', '')}结论为{latest_level or '非高'}风险，可发起普通溯源"

    return {
        "关联样本标识": sample_key,
        "reports": reports,
        "report_count": len(reports),
        "first_report": first_report,
        "latest_report": latest_report,
        "latest_risk_level": latest_level,
        "high_risk": high_risk,
        "conflict": conflict,
        "route": route,
        "can_trace": can_trace,
        "message": message,
    }


def watermark_risk_credential(watermark_id: int) -> dict[str, Any] | None:
    """水印检测工作台与溯源入口共用的凭据：绑定样本 + 该样本的扫描结论。"""
    row = store.find("watermark", watermark_id)
    if not row:
        return None
    sample_key = str(row.get("关联样本标识", "")).strip()
    credential = sample_risk_credential(sample_key)
    credential.update({
        "watermark_id": row.get("id"),
        "水印编号": row.get("水印编号"),
        "目标数据集": row.get("目标数据集"),
        "检测依据报告编号": row.get("检测依据报告编号"),
        "检测依据扫描ID": row.get("检测依据扫描ID"),
        "检测时风险等级": row.get("检测时风险等级"),
        "watermark_status": row.get("status"),
    })
    return credential


def classify_tags_for_deploy(deploy_policy_id: int) -> list[dict[str, Any]]:
    """给定策略分发记录，返回适用的分级标签。"""
    row = store.find("deploy_policy", deploy_policy_id)
    if not row:
        return []
    tags = store.rows("classify_tag")
    results: list[dict[str, Any]] = []
    for t in tags:
        if t.get("status") in ("已分级", "需重审"):
            results.append(t)
    return results


def gradient_config_for_federated(federated_train_id: int) -> list[dict[str, Any]]:
    """给定联邦训练任务，返回关联的梯度加密配置。"""
    row = store.find("federated_train", federated_train_id)
    if not row:
        return []
    configs = store.rows("gradient_encrypt")
    results: list[dict[str, Any]] = []
    for c in configs:
        if c.get("status") in ("已启用", "待验证"):
            results.append(c)
    return results


# ——————————— 汇总快照 ———————————


def cross_module_summary() -> dict[str, Any]:
    """生成跨模块关联快照，用于容量展示。"""
    pairs = [
        ("mask_rule+classify_tag", len(mask_rules_for_classify(2))),
        ("privacy_budget+noise_engine", len(noise_engine_for_budget(1))),
        ("differential_sql+budget", bool(budget_for_differential_query(1))),
        ("secure_agg+gradient_encrypt", len(gradient_config_for_secure_agg(1))),
        ("access_audit+anomaly_detect", len(anomaly_rules_for_audit(2))),
        ("grant_approval+consent_registry", bool(consent_for_grant(2))),
        ("pseudonym+k_anonymity", len(k_anonymity_for_pseudonym(1))),
        ("watermark+risk_scan", len(risk_scan_for_watermark(2))),
        ("deploy_policy+classify_tag", len(classify_tags_for_deploy(2))),
        ("federated_train+gradient_encrypt", len(gradient_config_for_federated(2))),
    ]
    total = sum(1 for _, count in pairs if count)
    return {"pairs": [{"key": k, "linked": v} for k, v in pairs], "linked_count": total}
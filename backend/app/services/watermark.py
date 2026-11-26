"""数据水印领域服务：检测与溯源必须绑定具体样本，扫描结论禁止跨样本互用。"""
from __future__ import annotations

from typing import Any

from app.services.base import BaseModuleService
from app.services.cross_service import (
    completed_scans_for_sample,
    sample_risk_credential,
    verify_scan_sample,
)
from app.store import store


class WatermarkService(BaseModuleService):
    MODULE = "watermark"
    ENTITY = "水印记录"
    OPERATION_TERM = "校验"
    LIST_FIELDS = [
        "水印编号", "目标数据集", "水印算法", "嵌入强度", "可检测性", "鲁棒性评分",
        "嵌入时间", "检测结果", "关联样本标识",
    ]
    REQUIRED_FIELDS = ["水印编号", "目标数据集", "水印算法", "关联样本标识"]
    # 人工复核是高风险复扫后的强制分流，因此加入状态序列。
    STATUS_ORDER = ["已嵌入", "已检测", "疑似泄露", "已溯源", "人工复核"]
    ACTION_RULES = {"发起检测": "已检测", "标记泄露": "疑似泄露", "标记溯源": "已溯源"}
    NEGATIVE_ACTIONS = []

    def run_action(
        self, entry_id: int, action: str, report_id: int | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        if action not in self.ACTION_RULES:
            return None, f"动作「{action}」不属于{self.MODULE}可执行范围"

        sample_key = str(entry.get("关联样本标识", "")).strip()
        if not sample_key:
            return None, "水印记录缺少关联样本标识，无法核对扫描报告，请先补齐样本绑定"

        if action == "发起检测":
            return self._confirm_detection(entry, sample_key, report_id)
        if action == "标记溯源":
            return self._start_trace(entry, sample_key, report_id)
        target = self.ACTION_RULES[action]
        entry["status"] = target
        entry["pending"] = target != self.STATUS_ORDER[-1]
        return entry, f"{self.ENTITY}已{action}"

    def _confirm_detection(
        self, entry: dict[str, Any], sample_key: str, report_id: int | None,
    ) -> tuple[dict[str, Any] | None, str]:
        """检测确认：扫描服务核对该样本后，才允许把事件推入已检测。"""
        if report_id is not None:
            chosen = verify_scan_sample(report_id, sample_key)
            if chosen is None:
                return None, f"扫描任务 {report_id} 不属于样本 {sample_key}，禁止引用其他样本的报告"
            if chosen.get("status") not in ("已完成", "已确认"):
                return None, f"扫描任务 {report_id} 尚未出具结论，不能作为检测依据"
        else:
            reports = completed_scans_for_sample(sample_key)
            if not reports:
                return None, (
                    f"样本 {sample_key} 尚无已完成的扫描报告，"
                    "不能确认检测；其他样本（如同数据集的样本乙）的扫描结论不得用于本样本"
                )
            # 默认以该样本首份已完成报告为检测的确切依据。
            chosen = reports[0]

        entry["检测依据报告编号"] = chosen.get("报告编号", chosen.get("任务编号", ""))
        entry["检测依据扫描ID"] = chosen.get("id")
        entry["检测时风险等级"] = chosen.get("风险等级", "")
        entry["检测结果"] = f"已按报告{entry['检测依据报告编号']}确认检测"
        self._apply_status(entry, "已检测")
        return entry, (
            f"检测确认成功：样本 {sample_key} 依据报告{entry['检测依据报告编号']}"
            f"（{entry['检测时风险等级'] or '风险待定'}风险）"
        )

    def _start_trace(
        self, entry: dict[str, Any], sample_key: str, report_id: int | None,
    ) -> tuple[dict[str, Any] | None, str]:
        """发起溯源：以样本最新扫描结论强制路由，原样本与原报告引用永久保留。"""
        credential = sample_risk_credential(sample_key)
        if credential["report_count"] == 0:
            return None, f"样本 {sample_key} 没有可用扫描报告，无法发起溯源"

        latest = credential["latest_report"]
        if report_id is not None:
            chosen = verify_scan_sample(report_id, sample_key)
            if chosen is None:
                return None, f"扫描任务 {report_id} 不属于样本 {sample_key}，禁止带其他样本的凭据发起溯源"
            if chosen.get("status") not in ("已完成", "已确认"):
                return None, f"扫描任务 {report_id} 尚未出具结论，不能作为溯源依据"
        else:
            chosen = latest

        # 原报告 = 检测时依据；没有历史依据时以首份报告兜底，引用始终保留。
        original_report_id = entry.get("检测依据报告编号")
        original_scan_id = entry.get("检测依据扫描ID")
        first = credential["first_report"]
        if not original_report_id and first is not None:
            original_report_id = first.get("报告编号", first.get("任务编号", ""))
            original_scan_id = first.get("id")

        entry["原样本标识"] = sample_key
        entry["原报告编号"] = original_report_id
        entry["原扫描ID"] = original_scan_id
        entry["溯源依据报告编号"] = chosen.get("报告编号", chosen.get("任务编号", ""))
        entry["溯源依据扫描ID"] = chosen.get("id")
        entry["溯源时风险等级"] = chosen.get("风险等级", "")
        entry["结论冲突"] = credential["conflict"]

        if credential["high_risk"]:
            entry["溯源路由"] = "人工复核"
            self._apply_status(entry, "人工复核", terminal=True)
            return entry, (
                f"样本 {sample_key} 最新报告{latest.get('报告编号', '')}为高风险，"
                "事件已转人工复核；原样本与原报告引用已保留"
            )

        entry["溯源路由"] = "普通溯源"
        self._apply_status(entry, "已溯源", terminal=True)
        return entry, (
            f"样本 {sample_key} 已按报告{entry['溯源依据报告编号']}发起普通溯源，"
            "原样本与原报告引用已保留"
        )

    def _apply_status(
        self, entry: dict[str, Any], target: str, *, terminal: bool = False,
    ) -> tuple[dict[str, Any], str]:
        entry["status"] = target
        entry["pending"] = not terminal and target != self.STATUS_ORDER[-1]
        entry["abnormal"] = target == "人工复核"
        return entry, f"{self.ENTITY}状态已更新为{target}"

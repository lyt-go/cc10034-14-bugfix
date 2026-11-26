"""风险扫描领域服务：扫描报告按关联样本标识隔离，结论只对该样本生效。"""
from __future__ import annotations

from app.services.base import BaseModuleService


class RiskScanService(BaseModuleService):
    MODULE = "risk_scan"
    ENTITY = "扫描任务"
    OPERATION_TERM = "校验"
    LIST_FIELDS = [
        "任务编号", "扫描范围", "扫描规则", "风险等级", "检出数量", "误报数量",
        "扫描时间", "处理状态", "关联样本标识", "扫描轮次", "报告编号",
    ]
    REQUIRED_FIELDS = ["任务编号", "扫描范围", "扫描规则", "关联样本标识"]
    STATUS_ORDER = ["待执行", "扫描中", "已完成", "已确认"]
    ACTION_RULES = {"发起扫描": "扫描中", "标记完成": "已完成", "确认风险": "已确认"}
    NEGATIVE_ACTIONS = []

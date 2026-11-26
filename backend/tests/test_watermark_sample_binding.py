"""水印检测/溯源的样本绑定测试：复现并锁定「甲乙样本扫描结论互用」缺陷的修复。

场景（与题面一致）：
1. 同一数据集导出甲、乙两份样本，只完成乙的扫描时尝试确认甲 → 必须被拒绝；
2. 甲通过首次扫描（低风险）后才能确认检测；
3. 另一窗口提交甲的高风险复扫结论并实际发起溯源；
4. 对比两页凭据：检测面板与溯源入口共用同一份样本关联，
   最新结论为高风险时案件进入人工复核，且原样本、原报告引用保留。
"""
from __future__ import annotations

from fastapi import HTTPException

from app.routers.cross_links import link_watermark_risk, watermark_credential
from app.seed import SEED_ROWS
from app.services.cross_service import (
    completed_scans_for_sample,
    risk_scan_for_watermark,
    sample_risk_credential,
    verify_scan_sample,
    watermark_risk_credential,
)
from app.services.risk_scan import RiskScanService
from app.services.watermark import WatermarkService
from app.store import store

DATASET = "客户画像v2.3"
SAMPLE_A = "SMP-TEST-A"
SAMPLE_B = "SMP-TEST-B"


def _make_watermark(sample_key: str, number: str) -> dict:
    service = WatermarkService()
    entry, missing = service.create_entry({
        "水印编号": number,
        "目标数据集": DATASET,
        "水印算法": "DCT频域水印",
        "关联样本标识": sample_key,
    })
    assert missing == []
    assert entry is not None
    return entry


def _make_scan(sample_key: str, task_no: str, report_no: str, level: str,
               status: str = "已完成") -> dict:
    service = RiskScanService()
    entry, missing = service.create_entry({
        "任务编号": task_no,
        "扫描范围": f"{DATASET}-{sample_key}",
        "扫描规则": "PII暴露检测",
        "关联样本标识": sample_key,
        "扫描轮次": "第1轮",
        "报告编号": report_no,
    })
    assert missing == []
    assert entry is not None
    entry["风险等级"] = level
    entry["status"] = status
    entry["pending"] = status == "扫描中"
    return entry


class TestSampleBindingIsolation:
    def setup_method(self):
        """每个用例从种子数据全新装载内存仓库，再构造甲乙两份样本。"""
        store._tables = {
            name: [dict(row) for row in rows] for name, rows in SEED_ROWS.items()
        }
        self.wm_a = _make_watermark(SAMPLE_A, "WATE-T-A")
        self.wm_b = _make_watermark(SAMPLE_B, "WATE-T-B")

    def teardown_method(self):
        """恢复种子仓库，避免影响同进程后续测试文件。"""
        store._tables = {
            name: [dict(row) for row in rows] for name, rows in SEED_ROWS.items()
        }

    def test_cannot_confirm_sample_a_with_only_sample_b_scan(self):
        """只完成乙的扫描时，甲不得借用乙的结论确认检测。"""
        _make_scan(SAMPLE_B, "RISK-T-B1", "RPT-B1", "低")

        entry, message = WatermarkService().run_action(self.wm_a["id"], "发起检测")
        assert entry is None
        assert "尚无已完成的扫描报告" in message

        # 跨模块联动同样不得把乙的报告带进甲的凭据。
        assert risk_scan_for_watermark(self.wm_a["id"]) == []
        credential = watermark_risk_credential(self.wm_a["id"])
        assert credential is not None
        assert credential["report_count"] == 0
        assert credential["can_trace"] is False
        assert credential["route"] == "不可溯源"

    def test_cross_sample_report_reference_is_rejected(self):
        """显式拿乙的扫描任务 id 去确认甲，也必须被服务端拒绝。"""
        scan_b = _make_scan(SAMPLE_B, "RISK-T-B1", "RPT-B1", "低")
        assert verify_scan_sample(scan_b["id"], SAMPLE_A) is None

        entry, message = WatermarkService().run_action(
            self.wm_a["id"], "发起检测", report_id=scan_b["id"])
        assert entry is None
        assert "不属于样本" in message

    def test_first_low_risk_scan_allows_detection_and_trace(self):
        """甲完成首次低风险扫描后可确认检测，并可走普通溯源。"""
        scan_a1 = _make_scan(SAMPLE_A, "RISK-T-A1", "RPT-A1", "低")

        entry, message = WatermarkService().run_action(self.wm_a["id"], "发起检测")
        assert entry is not None, message
        assert entry["status"] == "已检测"
        assert entry["检测依据报告编号"] == "RPT-A1"
        assert entry["检测依据扫描ID"] == scan_a1["id"]
        assert entry["检测时风险等级"] == "低"

        entry, message = WatermarkService().run_action(self.wm_a["id"], "标记溯源")
        assert entry is not None
        assert entry["status"] == "已溯源"
        assert entry["溯源路由"] == "普通溯源"
        # 已确认事件必须保留原样本与原报告引用。
        assert entry["原样本标识"] == SAMPLE_A
        assert entry["原报告编号"] == "RPT-A1"

    def test_high_risk_rescan_forces_manual_review_and_keeps_original_refs(self):
        """另一窗口提交高风险复扫后，溯源必须转人工复核，原引用保留。"""
        scan_a1 = _make_scan(SAMPLE_A, "RISK-T-A1", "RPT-A1", "低")
        WatermarkService().run_action(self.wm_a["id"], "发起检测")
        # 复扫：同一样本、第二轮，结论变为高风险。
        scan_a2 = _make_scan(SAMPLE_A, "RISK-T-A2", "RPT-A2", "高")

        reports = completed_scans_for_sample(SAMPLE_A)
        assert [r["报告编号"] for r in reports] == ["RPT-A1", "RPT-A2"]

        credential = sample_risk_credential(SAMPLE_A)
        assert credential["first_report"]["报告编号"] == "RPT-A1"
        assert credential["latest_report"]["报告编号"] == "RPT-A2"
        assert credential["conflict"] is True
        assert credential["high_risk"] is True
        assert credential["route"] == "人工复核"
        assert credential["can_trace"] is False

        entry, message = WatermarkService().run_action(self.wm_a["id"], "标记溯源")
        assert entry is not None
        assert entry["status"] == "人工复核"
        assert "人工复核" in message
        # 溯源依据是最新高风险报告，而原样本/原报告（首份低风险）仍然保留。
        assert entry["溯源依据报告编号"] == "RPT-A2"
        assert entry["原样本标识"] == SAMPLE_A
        assert entry["原报告编号"] == "RPT-A1"
        assert entry["原扫描ID"] == scan_a1["id"]
        assert entry["结论冲突"] is True

    def test_detection_panel_and_trace_share_same_credential(self):
        """检测面板与溯源入口通过同一接口拿到同一份样本关联凭据。"""
        _make_scan(SAMPLE_A, "RISK-T-A1", "RPT-A1", "低")
        _make_scan(SAMPLE_B, "RISK-T-B1", "RPT-B1", "低")
        _make_scan(SAMPLE_A, "RISK-T-A2", "RPT-A2", "高")

        link_body = link_watermark_risk(self.wm_a["id"])
        # 甲的凭据里只能出现甲的两份报告，乙的报告绝不出现。
        linked_numbers = {item["报告编号"] for item in link_body["risk_scans"]}
        assert linked_numbers == {"RPT-A1", "RPT-A2"}

        credential_body = watermark_credential(self.wm_a["id"])
        assert credential_body["关联样本标识"] == SAMPLE_A
        assert credential_body["latest_report"]["报告编号"] == "RPT-A2"
        assert credential_body["route"] == "人工复核"
        # 两个入口消费的是同一份后端凭据。
        assert link_body["credential"] == credential_body

    def test_in_progress_scan_is_not_a_valid_credential(self):
        """扫描中的报告不能作为检测/溯源凭据。"""
        _make_scan(SAMPLE_A, "RISK-T-A0", "RPT-A0", "高", status="扫描中")
        entry, message = WatermarkService().run_action(self.wm_a["id"], "发起检测")
        assert entry is None
        assert "尚无已完成的扫描报告" in message

    def test_credential_endpoint_404_for_missing_watermark(self):
        try:
            watermark_credential(99999)
        except HTTPException as exc:
            assert exc.status_code == 404
        else:
            raise AssertionError("不存在的水印记录应返回 404")

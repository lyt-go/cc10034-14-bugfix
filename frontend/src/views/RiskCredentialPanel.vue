<template>
  <section v-if="credential" class="credential-panel" data-testid="risk-credential-panel">
    <header class="credential-head">
      <div>
        <h3>样本风险凭据</h3>
        <p class="credential-sub">
          检测面板与溯源入口共用同一份样本关联，扫描结论仅限本样本使用
        </p>
      </div>
      <button class="btn ghost" type="button" data-testid="close-credential" @click="$emit('close')">
        关闭
      </button>
    </header>

    <div class="credential-grid">
      <div class="credential-item">
        <span class="credential-label">绑定样本</span>
        <strong data-testid="credential-sample">{{ credential['关联样本标识'] }}</strong>
      </div>
      <div class="credential-item">
        <span class="credential-label">目标数据集</span>
        <strong>{{ credential['目标数据集'] }}</strong>
      </div>
      <div class="credential-item">
        <span class="credential-label">已出具报告</span>
        <strong data-testid="credential-report-count">{{ credential.report_count }} 份</strong>
      </div>
      <div class="credential-item">
        <span class="credential-label">最新风险等级</span>
        <strong :class="riskClass" data-testid="credential-latest-level">
          {{ credential.latest_risk_level || '暂无结论' }}
        </strong>
      </div>
    </div>

    <div v-if="credential['检测依据报告编号']" class="credential-basis">
      <span class="credential-label">本次检测确切依据</span>
      <p data-testid="credential-basis">
        报告 {{ credential['检测依据报告编号'] }}（扫描任务 #{{ credential['检测依据扫描ID'] }}），
        检测时风险等级：{{ credential['检测时风险等级'] || '未记录' }}
      </p>
    </div>

    <div v-if="credential.conflict" class="credential-warning" data-testid="credential-conflict">
      复扫结论与首份报告不一致：首份
      {{ credential.first_report?.['报告编号'] }}
      （{{ credential.first_report?.['风险等级'] }}）→ 最新
      {{ credential.latest_report?.['报告编号'] }}
      （{{ credential.latest_report?.['风险等级'] }}）
    </div>

    <table class="data-table credential-table">
      <thead>
        <tr>
          <th>报告编号</th>
          <th>扫描轮次</th>
          <th>风险等级</th>
          <th>扫描时间</th>
          <th>处理状态</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="report in credential.reports" :key="String(report.id)">
          <td>{{ report['报告编号'] }}</td>
          <td>{{ report['扫描轮次'] }}</td>
          <td>{{ report['风险等级'] }}</td>
          <td>{{ report['扫描时间'] }}</td>
          <td>{{ report.status }}</td>
        </tr>
        <tr v-if="!credential.reports.length">
          <td colspan="5" class="empty-state">
            该样本尚无已完成的扫描报告，不能引用其他样本的结论
          </td>
        </tr>
      </tbody>
    </table>

    <footer class="credential-foot" :data-testid="`credential-route-${credential.route}`">
      <p :class="['route-badge', riskClass]">{{ credential.route }}</p>
      <p class="route-message">{{ credential.message }}</p>
      <button
        v-if="credential.can_trace"
        class="btn primary"
        type="button"
        data-testid="credential-trace"
        @click="$emit('trace', watermarkId)"
      >
        按最新报告发起普通溯源
      </button>
      <button
        v-else-if="credential.report_count > 0"
        class="btn warning"
        type="button"
        data-testid="credential-manual-review"
        @click="$emit('trace', watermarkId)"
      >
        提交并转人工复核
      </button>
      <p v-else class="route-blocked">暂不可发起溯源，请先完成本样本扫描</p>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'

import type { RiskCredential } from '@/data/types'

const props = defineProps<{ credential: RiskCredential; watermarkId: number }>()
defineEmits<{
  (event: 'close'): void
  (event: 'trace', watermarkId: number): void
}>()

const riskClass = computed(() =>
  props.credential.high_risk ? 'risk-high' : props.credential.report_count ? 'risk-low' : 'risk-none',
)
</script>

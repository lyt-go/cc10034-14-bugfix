/** 纯前端数据层的公共类型：与全栈版后端返回的结构保持一致，换回后端时页面不用改。 */

export type EntryRow = {
  id: number
  status: string
  pending: boolean
  abnormal: boolean
  [field: string]: string | number | boolean
}

export type ModuleMeta = {
  key: string
  name: string
  entity: string
  desc: string
  fields: string[]
  statuses: string[]
  actions: string[]
  actionTargets: Record<string, string>
  metrics: string[]
}

export type PageResult = {
  items: EntryRow[]
  total: number
  page: number
  size: number
}

export type ActionResult = {
  ok: boolean
  message: string
  entry?: EntryRow
}

export type RiskCredential = {
  watermark_id: number
  水印编号: string
  目标数据集: string
  关联样本标识: string
  watermark_status: string
  reports: EntryRow[]
  report_count: number
  first_report: EntryRow | null
  latest_report: EntryRow | null
  latest_risk_level: string
  high_risk: boolean
  conflict: boolean
  route: '普通溯源' | '人工复核' | '不可溯源'
  can_trace: boolean
  message: string
  检测依据报告编号?: string
  检测依据扫描ID?: number
  检测时风险等级?: string
}

export type OverviewResult = {
  cards: { label: string; value: number }[]
  modules: { name: string; created: number; pending: number; abnormal: number }[]
}

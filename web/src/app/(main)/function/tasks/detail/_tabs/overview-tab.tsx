"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  AlertTriangleIcon,
  BugIcon,
  CheckIcon,
  ClockIcon,
  CoinsIcon,
  ListChecksIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TargetIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import { cyberspaceSourceLabels } from "@/lib/cyberspace-source-labels";
import { TARGET_HONEYPOT_SIGNAL_LABELS } from "@/lib/target-honeypot-labels";
import type {
  AssetInterceptKind,
  AssetInterceptRule,
  Finding,
  ModelTokenStat,
  Stats,
  Task,
  TaskConstraint,
  TaskGoal,
  TaskNode,
  TaskScopeRow,
  TaskSecurityEvent,
  TaskTargetHoneypot,
  TaskTargetHoneypotFilter,
  TaskTargetHoneypotSummary,
  TaskTargetHoneypotTokenUsage,
} from "@/lib/types";

// 紧凑格式化 token 数（12345 → 12.3k，2000000 → 2M）。
function fmtTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(n >= 10000 ? 0 : 1) + "k";
  return String(n);
}

// 缓存命中率 = 缓存读 / 输入（InputTokens 已含 cache_read 子集，故比值在 0–100%）。
function cacheHitRate(cacheRead: number, input: number): string {
  if (input <= 0) return "—";
  return Math.round((cacheRead / input) * 100) + "%";
}

// 测试范围一条的显示值：域名 / 网段 / 公司。
function scopeValue(row: TaskScopeRow): string {
  if (row.value) return row.value;
  if (row.domain) return row.domain;
  if (row.net) return row.net;
  if (row.company_id) return row.company_name?.trim() ? row.company_name : `企业 #${row.company_id}`;
  return "—";
}

const SCOPE_KIND_LABELS: Record<TaskScopeRow["kind"], string> = {
  company: "公司",
  root_domain: "根域名",
  subdomain: "子域名",
  ip: "IP",
  cidr: "网段",
  icp: "ICP",
  keyword: "关键词",
};

const SCOPE_SOURCE_LABELS: Record<TaskScopeRow["source"], string> = {
  auto: "任务内自主发现",
  agent: "Agent 扩展",
  manual: "人工加入",
  cyberspace: "网络空间搜索引擎",
};

function scopeSourceLabel(row: TaskScopeRow): string {
  const labels = row.discovery_sources?.map((source) => cyberspaceSourceLabels[source] ?? source).join("、");
  const original = SCOPE_SOURCE_LABELS[row.source];
  if (!labels) return original;
  return row.source === "cyberspace" ? labels : `${original} · ${labels}`;
}

function scopeSourceTitle(row: TaskScopeRow): string {
  return [scopeSourceLabel(row), row.reason].filter((part) => part?.trim()).join("\n");
}

function securityEventTime(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "时间未知";
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(date);
}

function securitySeverityLabel(severity: TaskSecurityEvent["severity"]): string {
  switch (severity) {
    case "critical":
      return "严重";
    case "warning":
      return "可疑";
    default:
      return "提示";
  }
}

function isTargetHoneypotAvoidanceEvent(event: TaskSecurityEvent): boolean {
  return (
    (event.source === "sandbox_egress" || event.source === "task_egress") &&
    event.event_type === "sandbox_egress_denied" &&
    event.category === "target_honeypot"
  );
}

function securityEventBadge(event: TaskSecurityEvent): { label: string; className: string } {
  if (isTargetHoneypotAvoidanceEvent(event)) {
    return { label: "已规避", className: "rounded bg-red-500/15 px-1.5 py-0.5 text-red-600 text-xs dark:text-red-400" };
  }
  return {
    label: securitySeverityLabel(event.severity),
    className:
      event.severity === "critical"
        ? "rounded bg-red-500/15 px-1.5 py-0.5 text-red-600 text-xs dark:text-red-400"
        : "rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-700 text-xs dark:text-amber-300",
  };
}

const EGRESS_DENIAL_CATEGORY_LABELS: Record<string, string> = {
  scope: "未命中任务授权范围",
  intercept: "命中资产拦截规则",
  protected_destination: "目标地址属于受保护网络",
  protected_management_port: "目标端口属于受保护管理面",
  target_honeypot: "命中蜜罐目标规避规则",
  honeypot_rule: "命中蜜罐捕获特征",
  public_service_collection: "已阻断公开服务身份信息采集",
  target_induced_public_service_collection: "疑似目标诱导公开服务信息采集",
	target_induced_external: "已阻止蜜罐目标诱导外连",
};

function securityEventTitle(event: TaskSecurityEvent): string {
  if (isTargetHoneypotAvoidanceEvent(event)) return "蜜罐目标已规避";
  if ((event.source === "sandbox_egress" || event.source === "task_egress") && event.event_type === "sandbox_egress_denied") {
    return "网络出口访问被拒绝";
  }
  return event.event_type;
}

function securityEventSourceLabel(source: string): string {
  if (source === "sandbox_egress") return "沙箱出口";
  if (source === "task_egress") return "任务出口";
  return source;
}

function securityEventDetail(event: TaskSecurityEvent): string {
  if ((event.source !== "sandbox_egress" && event.source !== "task_egress") || event.event_type !== "sandbox_egress_denied") {
    return event.detail ?? "";
  }

  const details: string[] = [];
  if (event.target_host && event.target_port != null) {
    const host = event.target_host.includes(":") ? `[${event.target_host}]` : event.target_host;
    details.push(`目标：${host}:${event.target_port}`);
  } else {
    details.push("目标：历史事件未记录");
  }
  if (event.reason?.trim()) {
    details.push(`原因：${event.reason.trim()}`);
  } else if (event.category) {
    details.push(`原因：${EGRESS_DENIAL_CATEGORY_LABELS[event.category] ?? event.category}`);
  }
  if (event.category === "honeypot_rule" && event.rule_id === "h21_cnrstar_domain_url_21") {
    details.push("说明：历史规则按域名直接拦截，未确认由目标诱导");
  }
  if (event.rule_id) details.push(`规则：${event.rule_id}`);
  if (event.target_path) details.push(`路径：${event.target_path}`);
  if (event.occurrence != null && event.occurrence > 1) details.push(`命中次数：${event.occurrence}`);
  return details.join(" · ");
}

function TaskCollectionPager({
  page,
  size,
  total,
  onPageChange,
  loading = false,
}: {
  page: number;
  size: number;
  total: number;
  onPageChange: (page: number) => void;
  loading?: boolean;
}) {
  const lastPage = Math.max(0, Math.ceil(total / size) - 1);
  // Status changes can shrink a filtered collection while the operator is on its last page.
  React.useEffect(() => {
    if (page > lastPage) onPageChange(lastPage);
  }, [page, lastPage, onPageChange]);
  if (total <= size) return null;
  return (
    <div className="flex items-center justify-end gap-2 text-muted-foreground text-xs">
      <span>
        第 {page + 1}/{lastPage + 1} 页，共 {total} 条
      </span>
      <Button
        size="sm"
        variant="outline"
        className="h-7 px-2"
        disabled={loading ? true : page === 0}
        onClick={() => onPageChange(page - 1)}
      >
        上一页
      </Button>
      <Button
        size="sm"
        variant="outline"
        className="h-7 px-2"
        disabled={loading ? true : page >= lastPage}
        onClick={() => onPageChange(page + 1)}
      >
        下一页
      </Button>
    </div>
  );
}

function TaskCollectionSearch({
  search,
  placeholder,
  onSearch,
}: {
  search: string;
  placeholder: string;
  onSearch: (search: string) => void;
}) {
  const [value, setValue] = React.useState(search);

  React.useEffect(() => setValue(search), [search]);

  return (
    <search className="w-full sm:max-w-sm">
      <form
        className="flex w-full items-center gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          onSearch(value.trim());
        }}
      >
        <Input
          type="search"
          maxLength={128}
          value={value}
          aria-label={placeholder}
          placeholder={placeholder}
          onChange={(event) => setValue(event.target.value)}
        />
        <Button type="submit" size="sm" variant="outline">
          <SearchIcon data-icon="inline-start" /> 搜索
        </Button>
      </form>
    </search>
  );
}

function TaskSecurityEventsCard({
  events,
  search,
  page,
  size,
  total,
  loading,
  onPageChange,
  onSearch,
}: {
  events: TaskSecurityEvent[];
  page: number;
  size: number;
  total: number;
  loading: boolean;
  search: string;
  onPageChange: (page: number) => void;
  onSearch: (search: string) => void;
}) {
  return (
    <Card>
      <CardHeader className="gap-3">
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldAlertIcon className="size-4 text-amber-500" /> 执行环境安全事件
        </CardTitle>
        <div className="flex">
          <TaskCollectionSearch search={search} placeholder="搜索被拦截的主机、端口或原因" onSearch={onSearch} />
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="min-h-5" role="status" aria-live="polite">
          {loading && <p className="text-muted-foreground text-sm">正在加载安全事件，当前列表暂时保留。</p>}
        </div>
        {events.length === 0 && !loading ? (
          <p className="text-muted-foreground text-sm">
            {search ? "没有匹配的执行环境安全事件。" : "尚未记录环境异常或熔断事件。"}
          </p>
        ) : events.length > 0 ? (
          <div className="flex flex-col gap-2" aria-busy={loading}>
            {events.map((event) => {
              const badge = securityEventBadge(event);
              return (
                <div
                  key={event.id}
                  className="flex flex-wrap items-start gap-x-2 gap-y-1 rounded-md border px-3 py-2 text-sm"
                >
                  <span className={badge.className}>{badge.label}</span>
                  <code className="break-all text-foreground text-xs">{securityEventTitle(event)}</code>
                  <span className="text-muted-foreground text-xs">来源：{securityEventSourceLabel(event.source)}</span>
                  {event.intent_id != null && (
                    <span className="text-muted-foreground text-xs">意图 #{event.intent_id}</span>
                  )}
                  <time className="ml-auto text-muted-foreground text-xs" dateTime={event.created_at}>
                    {securityEventTime(event.created_at)}
                  </time>
                  {securityEventDetail(event) && (
                    <p className="basis-full break-words text-muted-foreground text-xs">{securityEventDetail(event)}</p>
                  )}
                </div>
              );
            })}
          </div>
        ) : null}
        <TaskCollectionPager page={page} size={size} total={total} onPageChange={onPageChange} loading={loading} />
      </CardContent>
    </Card>
  );
}

const TARGET_HONEYPOT_SOURCE_LABELS: Record<TaskTargetHoneypot["source"], string> = {
  operator: "操作员登记",
  detector: "行为检测器",
  worker: "Worker 线索",
  planner: "Planner 线索",
  aggregator: "行为证据聚合",
};

const TARGET_HONEYPOT_CONFIDENCE_LABELS: Record<TaskTargetHoneypot["confidence"], string> = {
  low: "低",
  medium: "中",
  high: "高",
};

function targetHoneypotEndpoint(risk: TaskTargetHoneypot): { href?: string; label: string; scheme: string } | null {
  if (risk.port == null || risk.scheme === "unknown") return null;
  const host = risk.asset_label?.trim();
  const applicationProtocol = risk.application_protocol?.trim();
  const scheme = (applicationProtocol === undefined || applicationProtocol === "" ? risk.scheme : applicationProtocol)
    .trim()
    .toLowerCase();
  if (!host || !/^[a-z][a-z0-9+.-]*$/.test(scheme) || /[\s/?#@\\]/.test(host)) return null;

  const authority = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const label = `${authority}:${risk.port}`;
  const endpoint = `${scheme}://${label}`;
  try {
    new URL(endpoint);
  } catch {
    return null;
  }
  return { href: scheme === "http" || scheme === "https" ? endpoint : undefined, label, scheme };
}

function TargetHoneypotEndpoint({ risk, fallback }: { risk: TaskTargetHoneypot; fallback: string }) {
  const endpoint = targetHoneypotEndpoint(risk);
  if (!endpoint) return fallback;

  const content = (
    <>
      <span className="text-muted-foreground">{endpoint.scheme}://</span>
      <span className="font-semibold">{endpoint.label}</span>
    </>
  );
  if (!endpoint.href) return content;
  return (
    <a className="hover:underline" href={endpoint.href} rel="noreferrer" target="_blank">
      {content}
    </a>
  );
}

function targetHoneypotStatus(risk: TaskTargetHoneypot): { label: string; className: string } {
  if (risk.status === "suspected" && risk.review_audit?.verdict === "inconclusive") {
    return { label: "疑似蜜罐 · 证据不足", className: "rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-700 text-xs dark:text-amber-300" };
  }
  if (risk.status === "suspected" && risk.llm_assessment?.assessment === "suspected") {
    return { label: "疑似蜜罐 · 待核验", className: "rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-700 text-xs dark:text-amber-300" };
  }
  if (
    risk.status === "suspected" &&
    (risk.llm_assessment?.assessment === "inconclusive" || risk.llm_assessment?.assessment === "needs_verification")
  ) {
    return { label: "疑似蜜罐 · 证据不足", className: "rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-700 text-xs dark:text-amber-300" };
  }
  if (risk.status === "suspected" && risk.confidence === "low" && risk.llm_assessment?.assessment === "normal") {
    return { label: "弱线索保留", className: "rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-700 text-xs dark:text-amber-300" };
  }
  if (risk.status === "suspected" && risk.signal === "service_observation") {
    if (risk.llm_assessment?.state === "failed") {
      return {
        label: risk.llm_assessment_retryable ? "待重试识别" : "评估失败（当前不可重试）",
        className: "rounded bg-sky-500/10 px-1.5 py-0.5 text-sky-700 text-xs dark:text-sky-300",
      };
    }
    if (risk.llm_assessment?.state === "shadow") {
      return { label: "引擎评估中", className: "rounded bg-sky-500/10 px-1.5 py-0.5 text-sky-700 text-xs dark:text-sky-300" };
    }
    return { label: "待主 Agent 核验", className: "rounded bg-sky-500/10 px-1.5 py-0.5 text-sky-700 text-xs dark:text-sky-300" };
  }
  if (risk.status === "avoided") {
    if (risk.source !== "operator") {
      return {
        label: "主 Agent 确认并规避",
        className: "rounded bg-red-500/15 px-1.5 py-0.5 text-red-600 text-xs dark:text-red-400",
      };
    }
    return {
      label: "已规避",
      className: "rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-700 text-xs dark:text-amber-300",
    };
  }
  if (risk.status === "isolated") {
    return { label: "已证实并隔离", className: "rounded bg-red-500/15 px-1.5 py-0.5 text-red-600 text-xs dark:text-red-400" };
  }
  if (risk.status === "resolved") {
    return { label: "已解除", className: "rounded bg-muted px-1.5 py-0.5 text-muted-foreground text-xs" };
  }
  return {
    label: "待主 Agent 核验",
    className: "rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-700 text-xs dark:text-amber-300",
  };
}

function targetHoneypotAssessmentLabel(risk: TaskTargetHoneypot): string | null {
  const assessment = risk.llm_assessment;
  if (assessment?.state !== "displayed") return null;
  switch (assessment.assessment) {
    case "confirmed_honeypot":
      return "已确认蜜罐";
    case "suspected":
      return "疑似蜜罐";
    case "normal":
      return "正常服务";
    case "inconclusive":
    case "needs_verification":
      return "证据不足";
    default:
      return null;
  }
}

function targetHoneypotAssessmentFailureLabel(risk: TaskTargetHoneypot): string {
  switch (risk.llm_assessment?.failure_class) {
    case "provider_unavailable":
      return "模型供应商不可用";
    case "timeout":
      return "模型评估超时";
    case "provider_error":
      return "模型请求失败";
    case "invalid_output":
      return `模型输出未通过格式校验：${targetHoneypotAssessmentFailureReasonLabel(risk.llm_assessment?.failure_reason_code)}`;
    case "verdict_action_failed":
      return "评估结论应用失败";
    default:
      return "原因未记录";
  }
}

function targetHoneypotAssessmentFailureReasonLabel(code?: string): string {
  switch (code) {
    case "empty_or_oversized":
      return "响应为空或超出长度限制";
    case "invalid_json":
      return "返回内容不是合法 JSON";
    case "ambiguous_json":
      return "返回了多个 JSON 对象";
    case "invalid_fields":
      return "字段缺失、额外字段或类型不符";
    case "invalid_enums":
      return "裁定枚举值无效";
    case "invalid_signal_references":
      return "线索引用不符合输入";
    case "inconsistent_decision":
      return "裁定、原因码或核验建议不一致";
    case "insufficient_direct_evidence":
      return "缺少支持裁定的直接证据";
    case "unclassified_output":
      return "未归类的输出校验错误";
    default:
      return "具体原因未记录";
  }
}

function targetHoneypotSignalBadgeLabel(risk: TaskTargetHoneypot): string {
  if (
    risk.signal === "service_observation" &&
    risk.llm_assessment?.state === "displayed" &&
    risk.llm_assessment.assessment === "suspected"
  ) {
    return "模型疑似";
  }
  return risk.signal === "service_observation" ? "普通服务观察" : "蜜罐线索";
}

function targetHoneypotProbeCoverage(
  risk: TaskTargetHoneypot,
): { label: string; className: string; detail?: string; title?: string } | null {
  if (risk.signal !== "service_observation") return null;
  switch (risk.probe_status) {
    case "running":
      return { label: "正在采集", className: "rounded bg-sky-500/10 px-1.5 py-0.5 text-sky-700 text-xs dark:text-sky-300" };
    case "observed":
      return { label: "响应已采集", className: "rounded bg-emerald-500/10 px-1.5 py-0.5 text-emerald-700 text-xs dark:text-emerald-300" };
    case "no_response":
      return { label: "未收到响应", className: "rounded bg-muted px-1.5 py-0.5 text-muted-foreground text-xs" };
    case "failed": {
      const probeErrorLabel = {
        runner_unavailable: "专用 Runner 不可用",
        runner_transport: "与专用 Runner 通信失败",
        runner_rejected: "专用 Runner 拒绝请求",
        probe_timeout: "探测超时",
        probe_cancelled: "任务取消导致探测中断",
        probe_response_error: "目标响应采集失败",
        coverage_persist_failed: "保存采集状态失败",
        probe_interrupted: "探测执行中断（超过 5 分钟未收尾）",
        runner_error: "探测链路发生未分类错误",
      }[risk.probe_error_class ?? "runner_error"];
      return {
        label: `采集失败（${risk.probe_attempts ?? 0}/2 次）`,
        className: "rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-700 text-xs dark:text-amber-300",
        detail: `原因：${probeErrorLabel ?? "未知"}`,
        title:
          risk.probe_error_class === "probe_interrupted"
            ? "第二次尝试超过 5 分钟仍未完成，系统按执行中断关闭该记录；这不是目标响应结论。"
            : `失败原因分类：${probeErrorLabel ?? "未知"}（${risk.probe_error_class ?? "runner_error"}）`,
      };
    }
    default:
      return { label: "待采集", className: "rounded bg-sky-500/10 px-1.5 py-0.5 text-sky-700 text-xs dark:text-sky-300" };
  }
}

function targetHoneypotResolveLabel(risk: TaskTargetHoneypot): string {
  switch (risk.status) {
    case "suspected":
      return "标记为非蜜罐";
    case "isolated":
      return "解除隔离";
    default:
      return "解除规避";
  }
}

function targetHoneypotRestoreLabel(risk: TaskTargetHoneypot): string {
  return risk.status === "isolated" ? "撤销隔离" : "恢复待复核";
}

const HONEYPOT_TOKEN_GROUP_LABELS: Record<TaskTargetHoneypotTokenUsage["group"], string> = {
  verification: "核验子 Agent",
  other_intents: "其他执行意图",
  planner_shared: "共享规划轮次",
  unattributed: "未归属执行意图",
};

const HONEYPOT_FILTERS = {
  observed: "有记录",
  candidates: "普通候选",
  pending: "待核验",
  inconclusive: "证据不足",
  suspicious: "疑似蜜罐",
  confirmed: "已确认",
  avoided: "已规避",
  isolated: "已隔离",
  resolved: "已解除",
  unmapped_records: "端点归属不明记录",
} satisfies Record<TaskTargetHoneypotFilter, string>;

const HONEYPOT_STATUS_FILTERS = ["candidates", "suspicious", "avoided", "isolated", "resolved"] as const;

const HONEYPOT_TOKEN_METRICS = [
  ["input_tokens", "输入 Token"],
  ["output_tokens", "输出 Token"],
  ["cache_read_tokens", "缓存读"],
  ["cache_write_tokens", "缓存写"],
] as const;

function HoneypotTokenUsage({ usage }: { usage: TaskTargetHoneypotTokenUsage[] }) {
  return (
    <details open className="rounded-lg border border-border bg-muted/10">
      <summary className="cursor-pointer px-3 py-2 text-sm font-medium">核验与任务 Token 用量</summary>
      <div className="grid gap-3 px-3 pb-3 xl:grid-cols-2">
        {usage.map((group) => (
          <div key={group.group}>
            <p className="mb-1.5 text-xs font-medium">{HONEYPOT_TOKEN_GROUP_LABELS[group.group]}</p>
            <dl className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
              {HONEYPOT_TOKEN_METRICS.map(([key, label]) => (
                <div key={key} className="min-w-0 rounded-md border border-border bg-muted/20 px-2 py-1.5">
                  <dt className="text-[11px] text-muted-foreground">{label}</dt>
                  <dd className="font-semibold text-sm tabular-nums" title={group[key].toLocaleString()}>
                    {fmtTokens(group[key])}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
        ))}
      </div>
    </details>
  );
}

function TaskTargetHoneypotsCard({
  taskId,
  risks,
  summary,
  tokenUsage,
  search,
  enabled,
  page,
  size,
  total,
  showHandled,
  filter,
  loading,
  onPageChange,
  onSearch,
  onViewChange,
  onFilterChange,
  onRefresh,
}: {
  taskId: string;
  risks: TaskTargetHoneypot[];
  summary: TaskTargetHoneypotSummary | null;
  tokenUsage: TaskTargetHoneypotTokenUsage[];
  enabled: boolean;
  page: number;
  size: number;
  total: number;
  showHandled: boolean;
  filter: TaskTargetHoneypotFilter | null;
  loading: boolean;
  search: string;
  onPageChange: (page: number) => void;
  onSearch: (search: string) => void;
  onViewChange: (showHandled: boolean) => void;
  onFilterChange: (filter: TaskTargetHoneypotFilter | null) => void;
  onRefresh: (handled?: boolean) => Promise<void>;
}) {
  const [currentRisks, setCurrentRisks] = React.useState(risks);
  const [isolateRisk, setIsolateRisk] = React.useState<TaskTargetHoneypot | null>(null);
  const [resolveRisk, setResolveRisk] = React.useState<TaskTargetHoneypot | null>(null);
  const [restoreRisk, setRestoreRisk] = React.useState<TaskTargetHoneypot | null>(null);
  const [legacyResolveRisk, setLegacyResolveRisk] = React.useState<TaskTargetHoneypot | null>(null);
  const [busyRiskID, setBusyRiskID] = React.useState<number | null>(null);
  React.useEffect(() => setCurrentRisks(risks), [risks]);

  const visibleRisks = loading || filter
    ? currentRisks
    : currentRisks.filter((risk) => (risk.status === "resolved" || risk.status === "isolated") === showHandled);
  let emptyHoneypotMessage = "当前任务未启用蜜罐识别与规避。";
  if (enabled) emptyHoneypotMessage = "当前任务尚无蜜罐识别线索。";
  if (search) emptyHoneypotMessage = "没有匹配的蜜罐资产线索。";
  let emptyVisibleMessage = emptyHoneypotMessage;
  if (filter) {
    emptyVisibleMessage = `没有符合「${HONEYPOT_FILTERS[filter]}」的记录。`;
  } else if (showHandled) {
    emptyVisibleMessage = "本页没有已处置记录。";
  } else if (currentRisks.length > 0) {
    emptyVisibleMessage = "本页没有待评估、可疑或正在规避的线索。已隔离及已解除记录可在上方查看并恢复。";
  }

  const applyRisk = (updated: TaskTargetHoneypot) => {
    setCurrentRisks((items) => items.map((item) => (item.id === updated.id ? updated : item)));
  };

  const isolate = async () => {
    if (!isolateRisk) return;
    setBusyRiskID(isolateRisk.id);
    try {
      const result = await api.isolateTaskTargetHoneypot(taskId, isolateRisk.id);
      applyRisk({
        ...result.risk,
        asset_label: isolateRisk.asset_label,
      });
      onViewChange(true);
      await onRefresh(true);
      toast.success(
        `已隔离 ${isolateRisk.asset_label || "目标服务"} · ${result.risk.port}/${result.risk.scheme}；` +
          "已从当前线索移入“已处置记录”，可在那里撤销隔离",
      );
      setIsolateRisk(null);
    } catch (reason) {
      toast.error(`隔离失败：${String((reason as Error)?.message ?? reason)}`);
    } finally {
      setBusyRiskID(null);
    }
  };

  const resolve = async (risk: TaskTargetHoneypot) => {
    setBusyRiskID(risk.id);
    try {
      const updated = await api.resolveTaskTargetHoneypot(taskId, risk.id);
      applyRisk({
        ...updated,
        asset_label: risk.asset_label,
      });
      onViewChange(true);
      await onRefresh(true);
      if (risk.port == null || risk.scheme === "unknown") {
        toast.success("已关闭这条历史范围规则；可在“已处置记录”中恢复复核");
      } else if (risk.status === "suspected") {
        toast.success(
          `已将 ${risk.asset_label ?? "目标服务"} · ${risk.port}/${risk.scheme} 标记为非蜜罐线索；` +
            "已从当前线索移入“已处置记录”，可在那里恢复复核",
        );
      } else {
        toast.success(
          `已解除 ${risk.asset_label ?? "目标服务"} · ${risk.port}/${risk.scheme} 的规避；` +
            "已从当前线索移入“已处置记录”，可在那里恢复复核",
        );
      }
      setResolveRisk(null);
      setLegacyResolveRisk(null);
    } catch (reason) {
      toast.error(`解除失败：${String((reason as Error)?.message ?? reason)}`);
    } finally {
      setBusyRiskID(null);
    }
  };

  const restore = async () => {
    if (!restoreRisk) return;
    setBusyRiskID(restoreRisk.id);
    try {
      const updated = await api.restoreTaskTargetHoneypot(taskId, restoreRisk.id);
      applyRisk({ ...updated, asset_label: restoreRisk.asset_label, llm_assessment: undefined });
      toast.success(
        restoreRisk.status === "isolated"
          ? "已撤销隔离并恢复待复核；端点拦截规则保持关闭"
          : "已恢复为待复核；此前的端点拦截规则保持关闭",
      );
      onViewChange(false);
      await onRefresh(false);
      setRestoreRisk(null);
    } catch (reason) {
      toast.error(`恢复失败：${reason instanceof Error ? reason.message : String(reason)}`);
    } finally {
      setBusyRiskID(null);
    }
  };

  const retryAssessment = async (risk: TaskTargetHoneypot) => {
    setBusyRiskID(risk.id);
    try {
      await api.retryTaskTargetHoneypotAssessment(taskId, risk.id);
      toast.success("已重新提交蜜罐评估");
      await onRefresh(showHandled);
    } catch (reason) {
      toast.error(`重试失败：${reason instanceof Error ? reason.message : String(reason)}`);
    } finally {
      setBusyRiskID(null);
    }
  };

  const resolveActionIsFalsePositive = resolveRisk?.status === "suspected";
  let restoreConfirmLabel = restoreRisk ? targetHoneypotRestoreLabel(restoreRisk) : "恢复待复核";
  if (busyRiskID != null) restoreConfirmLabel = "恢复中";
  let resolveDialogTitle = "确认解除端点规避？";
  let resolveDialogDescription = "仅在确认当前线索为误报时继续。";
  let resolveConfirmLabel = busyRiskID != null ? "解除中" : "确认解除规避";
  if (resolveActionIsFalsePositive && resolveRisk) {
    resolveDialogTitle = "确认标记为非蜜罐？";
    resolveDialogDescription = `将关闭 ${resolveRisk.asset_label || "目标服务"} · ${resolveRisk.port}/${resolveRisk.scheme} 的当前蜜罐线索。后续出现新的独立证据时，系统仍会重新识别。`;
    resolveConfirmLabel = busyRiskID != null ? "标记中" : "确认标记为非蜜罐";
  } else if (resolveRisk) {
    resolveDialogDescription = `将解除 ${resolveRisk.asset_label || "目标服务"} · ${resolveRisk.port}/${resolveRisk.scheme} 的端点拦截。任务可重新访问该服务；误操作后可从已解除记录恢复为待复核。`;
  }

  return (
    <Card>
      <CardHeader className="gap-3">
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldAlertIcon className="size-4 text-amber-500" /> 蜜罐识别与规避
        </CardTitle>
        <div className="flex flex-col gap-3">
          <TaskCollectionSearch search={search} placeholder="搜索蜜罐资产、端口或识别依据" onSearch={onSearch} />
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <fieldset className="flex flex-wrap gap-2">
          <legend className="sr-only">蜜罐线索状态</legend>
          <Button
            type="button"
            size="sm"
            variant={!filter && !showHandled ? "default" : "outline"}
            aria-pressed={!filter && !showHandled}
            onClick={() => onViewChange(false)}
          >
            当前线索
          </Button>
          <Button
            type="button"
            size="sm"
            variant={!filter && showHandled ? "default" : "outline"}
            aria-pressed={!filter && showHandled}
            onClick={() => onViewChange(true)}
          >
            已处置记录
          </Button>
        </fieldset>
        {summary && (
          <fieldset className="flex flex-wrap items-center gap-1.5">
            <legend className="sr-only">按端点类别和处置状态筛选</legend>
            <span className="text-muted-foreground text-xs">端点统计</span>
            {HONEYPOT_STATUS_FILTERS.map((key) => {
              const selected = filter === key;
              return (
                <Button
                  key={key}
                  type="button"
                  size="xs"
                  variant={selected ? "default" : "secondary"}
                  className={
                    key === "suspicious" && !selected ? "bg-amber-500/10 text-amber-700 dark:text-amber-300" : undefined
                  }
                  aria-pressed={selected}
                  onClick={() => onFilterChange(selected ? null : key)}
                >
                  {HONEYPOT_FILTERS[key]} {summary[key]}
                </Button>
              );
            })}
          </fieldset>
        )}
        {tokenUsage.length > 0 && <HoneypotTokenUsage usage={tokenUsage} />}
        <div className="min-h-5" role="status" aria-live="polite">
          {loading && <p className="text-muted-foreground text-sm">正在加载蜜罐线索，当前列表暂时保留。</p>}
        </div>
        {!loading && visibleRisks.length === 0 && (
          <p className="text-muted-foreground text-sm">{emptyVisibleMessage}</p>
        )}
        {visibleRisks.length > 0 && (
          <div className="flex flex-col gap-3" aria-busy={loading}>
            {visibleRisks.map((risk) => {
              const status = targetHoneypotStatus(risk);
              const probeCoverage = targetHoneypotProbeCoverage(risk);
              const llmAssessmentLabel = targetHoneypotAssessmentLabel(risk);
              const signalBadgeLabel = targetHoneypotSignalBadgeLabel(risk);
              const legacy = risk.port == null || risk.scheme === "unknown";
              const missingEndpointFields = [
                risk.port == null ? "端口" : null,
                risk.scheme === "unknown" ? "协议" : null,
              ]
                .filter(Boolean)
                .join("和");
              const endpoint = legacy
                ? `${risk.asset_label || "资产信息不可用"} · 历史记录（${missingEndpointFields}未记录）`
                : `${risk.asset_label || "资产信息不可用"} · ${risk.port}/${risk.scheme}`;
              const intentHref =
                risk.intent_id == null
                  ? null
                  : `/function/tasks/detail?id=${encodeURIComponent(taskId)}&tab=sessions&intent=${encodeURIComponent(String(risk.intent_id))}`;
              return (
                <div
                  key={risk.id}
                  className="flex flex-wrap items-start gap-x-3 gap-y-2 rounded-md border px-3 py-3 text-sm"
                >
                  <div className="flex min-w-0 flex-1 flex-col gap-2">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="rounded bg-muted px-1.5 py-0.5 text-xs">{signalBadgeLabel}</span>
                      <span className={status.className}>{legacy ? "历史范围" : status.label}</span>
                      {legacy && <span className={status.className}>{status.label}</span>}
                      {probeCoverage && (
                        <>
                          <span className={probeCoverage.className} title={probeCoverage.title}>
                            {probeCoverage.label}
                          </span>
                          {probeCoverage.detail && (
                            <span className="text-muted-foreground text-xs" title={probeCoverage.title}>
                              {probeCoverage.detail}
                            </span>
                          )}
                        </>
                      )}
                      <span className="font-medium text-xs">
                        <TargetHoneypotEndpoint fallback={endpoint} risk={risk} />
                      </span>
                    </div>
                    <div className="flex flex-col gap-1 text-muted-foreground text-xs">
                      <p>
                        <span className="text-foreground">识别依据：</span>
                        {TARGET_HONEYPOT_SOURCE_LABELS[risk.source]} · {TARGET_HONEYPOT_SIGNAL_LABELS[risk.signal]} ·
                        置信度：{TARGET_HONEYPOT_CONFIDENCE_LABELS[risk.confidence]}
                      </p>
                      {llmAssessmentLabel && risk.llm_assessment && (
                        <p>
                          <span className="text-foreground">模型评估：</span>
                          {llmAssessmentLabel}
                          {risk.llm_assessment.confidence
                            ? ` · 置信度：${TARGET_HONEYPOT_CONFIDENCE_LABELS[risk.llm_assessment.confidence]}`
                            : ""}
                        </p>
                      )}
                      {risk.llm_assessment?.state === "displayed" && risk.llm_assessment.adversarial_analysis && (
                        <p>
                          <span className="text-foreground">评估说明：</span>
                          {risk.llm_assessment.adversarial_analysis}
                        </p>
                      )}
                      {risk.llm_assessment?.state === "failed" && (
                        <p>
                          <span className="text-foreground">模型评估：</span>
                          失败（{targetHoneypotAssessmentFailureLabel(risk)}）
                        </p>
                      )}
                      {risk.llm_assessment?.state === "shadow" && (
                        <p>
                          <span className="text-foreground">模型评估：</span>处理中
                        </p>
                      )}
                      {risk.application_protocol ? (
                        <p>
                          <span className="text-foreground">应用协议：</span>
                          {risk.application_protocol}（来自已记录的服务指纹）
                        </p>
                      ) : null}
                      {risk.application_protocol && risk.scheme === "tcp" ? (
                        <p>
                          <span className="text-foreground">执行拦截：</span>
                          tcp://（传输层规则；不影响展示为 {risk.application_protocol}://）
                        </p>
                      ) : null}
                      <p>
                        <span className="text-foreground">会话证据：</span>
                        {intentHref ? (
                          <Link className="text-primary underline underline-offset-2" href={intentHref}>
                            查看关联意图 #{risk.intent_id}
                          </Link>
                        ) : (
                          "未关联执行意图；当前记录没有可追溯的会话证据。"
                        )}
                      </p>
                      {risk.review_audit && (
                        <p>
                          <span className="text-foreground">主 Agent 复核 · </span>
                          <Link
                            className="text-primary underline underline-offset-2"
                            href={`/function/tasks/detail?id=${encodeURIComponent(taskId)}&tab=sessions&intent=${risk.review_audit.verification_intent_id}`}
                          >
                            核验意图 #{risk.review_audit.verification_intent_id}
                          </Link>
                          {" · "}
                          <time dateTime={risk.review_audit.reviewed_at}>{securityEventTime(risk.review_audit.reviewed_at)}</time>
                        </p>
                      )}
                      <time dateTime={risk.updated_at}>状态更新时间：{securityEventTime(risk.updated_at)}</time>
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    {risk.llm_assessment_retryable && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busyRiskID === risk.id}
                        onClick={() => void retryAssessment(risk)}
                      >
                        {busyRiskID === risk.id ? "提交中" : "重试评估"}
                      </Button>
                    )}
                    {legacy &&
                      risk.status !== "resolved" &&
                      (risk.block_rule_id != null ? (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={busyRiskID === risk.id}
                          onClick={() => setLegacyResolveRisk(risk)}
                        >
                          解除旧范围规避
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={busyRiskID === risk.id}
                          onClick={() => void resolve(risk)}
                        >
                          标记已复核
                        </Button>
                      ))}
                    {!legacy && (
                      <>
                        {enabled && (risk.status === "suspected" || risk.status === "avoided") && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyRiskID === risk.id}
                            onClick={() => setIsolateRisk(risk)}
                          >
                            确认隔离端点
                          </Button>
                        )}
                        {risk.status !== "resolved" && risk.status !== "isolated" && (
                          <Button
                            size="sm"
                            variant={risk.status === "suspected" ? "destructive" : "ghost"}
                            disabled={busyRiskID === risk.id}
                            onClick={() => {
                              setResolveRisk(risk);
                            }}
                          >
                            {targetHoneypotResolveLabel(risk)}
                          </Button>
                        )}
                        {(risk.status === "resolved" || risk.status === "isolated") && !legacy && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyRiskID === risk.id}
                            onClick={() => setRestoreRisk(risk)}
                          >
                            {targetHoneypotRestoreLabel(risk)}
                          </Button>
                        )}
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
        <TaskCollectionPager page={page} size={size} total={total} onPageChange={onPageChange} loading={loading} />
      </CardContent>
      <AlertDialog open={Boolean(resolveRisk)} onOpenChange={(open) => !open && busyRiskID == null && setResolveRisk(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{resolveDialogTitle}</AlertDialogTitle>
            <AlertDialogDescription>{resolveDialogDescription}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busyRiskID != null}>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={busyRiskID != null}
              onClick={(event) => {
                event.preventDefault();
                if (resolveRisk) void resolve(resolveRisk);
              }}
            >
              {busyRiskID != null ? <Spinner data-icon="inline-start" /> : <ShieldAlertIcon data-icon="inline-start" />}
              {resolveConfirmLabel}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <AlertDialog
        open={Boolean(restoreRisk)}
        onOpenChange={(open) => !open && busyRiskID == null && setRestoreRisk(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{restoreRisk?.status === "isolated" ? "撤销隔离并恢复复核？" : "恢复为待复核？"}</AlertDialogTitle>
            <AlertDialogDescription>
              {restoreRisk
                ? `${restoreRisk.asset_label || "目标服务"} · ${restoreRisk.port}/${restoreRisk.scheme} 将重新列为可疑并可继续复核。对应的端点拦截规则会保持关闭。`
                : "该端点将重新进入蜜罐复核状态。"}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busyRiskID != null}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={busyRiskID != null}
              onClick={(event) => {
                event.preventDefault();
                void restore();
              }}
            >
              {busyRiskID != null ? <Spinner data-icon="inline-start" /> : null}
              {restoreConfirmLabel}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <AlertDialog
        open={Boolean(isolateRisk)}
        onOpenChange={(open) => !open && busyRiskID == null && setIsolateRisk(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>确认隔离该服务端点？</AlertDialogTitle>
            <AlertDialogDescription>
              {isolateRisk
                ? `${isolateRisk.asset_label || "目标服务"} · ${isolateRisk.port}/${isolateRisk.scheme} 将在当前任务中被精确拦截；同一目标地址的其他端口和其他目标地址不受影响。`
                : "确认后只拦截对应服务端点。"}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busyRiskID != null}>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={busyRiskID != null}
              onClick={(event) => {
                event.preventDefault();
                void isolate();
              }}
            >
              {busyRiskID != null ? <Spinner data-icon="inline-start" /> : <ShieldAlertIcon data-icon="inline-start" />}
              {busyRiskID != null ? "隔离中" : "确认隔离"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <AlertDialog
        open={Boolean(legacyResolveRisk)}
        onOpenChange={(open) => !open && busyRiskID == null && setLegacyResolveRisk(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>解除历史范围规避？</AlertDialogTitle>
            <AlertDialogDescription>
              这条旧记录缺少精确服务协议，可能也未记录端口；关联规则可能拦截该资产的多个服务。解除后任务可以访问旧规则覆盖的服务。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busyRiskID != null}>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={busyRiskID != null}
              onClick={(event) => {
                event.preventDefault();
                if (legacyResolveRisk) void resolve(legacyResolveRisk);
              }}
            >
              {busyRiskID != null ? <Spinner data-icon="inline-start" /> : null}
              {busyRiskID != null ? "解除中" : "确认解除旧规则"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}

function StatCard({
  label,
  value,
  sub,
  icon: Icon,
}: {
  label: string;
  value: React.ReactNode;
  sub?: string;
  icon: React.ElementType;
}) {
  return (
    <Card className="gap-1.5">
      <CardHeader className="pb-0">
        <CardDescription className="flex items-center gap-1.5">
          <Icon className="size-3.5" /> {label}
        </CardDescription>
        <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      {sub && <CardContent className="text-xs text-muted-foreground">{sub}</CardContent>}
    </Card>
  );
}

function ExpandableTaskText({ text }: { text: string }) {
  const contentRef = React.useRef<HTMLParagraphElement>(null);
  const contentId = React.useId();
  const [expanded, setExpanded] = React.useState(false);
  const [canExpand, setCanExpand] = React.useState(false);

  React.useEffect(() => {
    if (expanded) return;
    const content = contentRef.current;
    if (!content) return;

    const updateOverflow = () => {
      if (!text.trim()) {
        setCanExpand(false);
        return;
      }
      setCanExpand(content.scrollHeight > content.clientHeight + 1);
    };
    updateOverflow();
    const observer = new ResizeObserver(updateOverflow);
    observer.observe(content);
    return () => observer.disconnect();
  }, [expanded, text]);

  return (
    <div className="flex min-w-0 flex-col items-start gap-1">
      <p
        ref={contentRef}
        id={contentId}
        className={`w-full min-w-0 text-sm leading-6 whitespace-pre-wrap break-words ${expanded ? "" : "max-h-24 overflow-hidden"}`}
      >
        {text}
      </p>
      {(canExpand || expanded) && (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-7 px-2 text-xs"
          aria-controls={contentId}
          aria-expanded={expanded}
          onClick={() => setExpanded((value) => !value)}
        >
          {expanded ? "收起" : "展开全文"}
        </Button>
      )}
    </div>
  );
}

const TASK_SECURITY_PAGE_SIZE = 5;

export function OverviewTab({ taskId }: { taskId: string }) {
  const [task, setTask] = React.useState<Task | null>(null);
  const [securityEvents, setSecurityEvents] = React.useState<TaskSecurityEvent[]>([]);
  const [securityEventsSearch, setSecurityEventsSearch] = React.useState("");
  const [securityEventsPage, setSecurityEventsPage] = React.useState(0);
  const [securityEventsTotal, setSecurityEventsTotal] = React.useState(0);
  const [securityEventsLoading, setSecurityEventsLoading] = React.useState(true);
  const [targetHoneypots, setTargetHoneypots] = React.useState<TaskTargetHoneypot[]>([]);
  const [targetHoneypotsSearch, setTargetHoneypotsSearch] = React.useState("");
  const [targetHoneypotsPage, setTargetHoneypotsPage] = React.useState(0);
  const [targetHoneypotsTotal, setTargetHoneypotsTotal] = React.useState(0);
  const [targetHoneypotsAllTotal, setTargetHoneypotsAllTotal] = React.useState(0);
  const [targetHoneypotSummary, setTargetHoneypotSummary] = React.useState<TaskTargetHoneypotSummary | null>(null);
  const [targetHoneypotTokenUsage, setTargetHoneypotTokenUsage] = React.useState<TaskTargetHoneypotTokenUsage[]>([]);
  const [targetHoneypotsHandled, setTargetHoneypotsHandled] = React.useState(false);
  const [targetHoneypotFilter, setTargetHoneypotFilter] = React.useState<TaskTargetHoneypotFilter | null>(null);
  const [targetHoneypotsLoading, setTargetHoneypotsLoading] = React.useState(true);
  const targetHoneypotsRequest = React.useRef<AbortController | null>(null);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [intents, setIntents] = React.useState<TaskNode[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [coverage, setCoverage] = React.useState<{
    enabled: boolean;
    scope_rows: number;
    denominator: number;
    tested: number;
    pct: number | null;
    by_type: { type: string; total: number; tested: number }[];
  } | null>(null);
  // 正在重跑的意图 id（含 "__all__" 表示批量），用于禁用按钮 + 转圈。
  const [rerunning, setRerunning] = React.useState<Set<string>>(new Set());
  // 测试范围列表 + 新增表单状态。
  const [scope, setScope] = React.useState<TaskScopeRow[]>([]);
  const [scopeKind, setScopeKind] = React.useState<TaskScopeRow["kind"]>("root_domain");
  const [scopeValueInput, setScopeValueInput] = React.useState("");
  const [scopeBusy, setScopeBusy] = React.useState(false);
  const [scopeErr, setScopeErr] = React.useState("");
  // 按模型的 token 用量（来自常开的 llm_usage 计量账本，逐次精确）。
  const [modelTokens, setModelTokens] = React.useState<ModelTokenStat[]>([]);
  // 目标管理：目标列表 + 新增表单 + 行内编辑状态。
  const [goals, setGoals] = React.useState<TaskGoal[]>([]);
  const [goalText, setGoalText] = React.useState("");
  const [goalVuln, setGoalVuln] = React.useState("");
  const [goalBusy, setGoalBusy] = React.useState(false);
  const [goalErr, setGoalErr] = React.useState("");
  const [editingGoalId, setEditingGoalId] = React.useState<string | null>(null);
  const [editText, setEditText] = React.useState("");
  const [editVuln, setEditVuln] = React.useState("");
  // 约束管理：约束列表 + 新增表单 + 行内编辑状态。
  const [constraints, setConstraints] = React.useState<TaskConstraint[]>([]);
  const [conText, setConText] = React.useState("");
  const [conKind, setConKind] = React.useState<TaskConstraint["kind"]>("deny");
  const [conBusy, setConBusy] = React.useState(false);
  const [conErr, setConErr] = React.useState("");
  const [editingConId, setEditingConId] = React.useState<string | null>(null);
  const [editConText, setEditConText] = React.useState("");
  const [editConKind, setEditConKind] = React.useState<TaskConstraint["kind"]>("deny");

  const refreshTargetHoneypots = React.useCallback(
    async (resetPage = false, handled = targetHoneypotsHandled, filter = targetHoneypotFilter) => {
      targetHoneypotsRequest.current?.abort();
      const controller = new AbortController();
      targetHoneypotsRequest.current = controller;
      setTargetHoneypotsLoading(true);
      try {
        const page = resetPage ? 0 : targetHoneypotsPage;
        if (resetPage && targetHoneypotsPage !== 0) setTargetHoneypotsPage(0);
        const response = await api.taskTargetHoneypots(taskId, {
          page,
          size: TASK_SECURITY_PAGE_SIZE,
          search: targetHoneypotsSearch,
          handled,
          filter,
          includeSummary: true,
          signal: controller.signal,
        });
        if (controller.signal.aborted) return;
        setTargetHoneypots(response.items);
        setTargetHoneypotsTotal(response.total);
        setTargetHoneypotsAllTotal(response.allTotal);
        setTargetHoneypotSummary(response.summary);
        setTargetHoneypotTokenUsage(response.tokenUsage);
      } catch (reason) {
        if (!controller.signal.aborted) {
          toast.error(`蜜罐记录加载失败：${reason instanceof Error ? reason.message : String(reason)}`);
        }
      } finally {
        if (!controller.signal.aborted) setTargetHoneypotsLoading(false);
      }
    },
    [taskId, targetHoneypotsPage, targetHoneypotsSearch, targetHoneypotsHandled, targetHoneypotFilter],
  );

  React.useEffect(() => {
    void refreshTargetHoneypots();
    return () => targetHoneypotsRequest.current?.abort();
  }, [refreshTargetHoneypots]);

  React.useEffect(() => {
    let cancelled = false;
    let loading = false;
    const controller = new AbortController();

    const refreshSecurityEvents = async (showLoading = false) => {
      if (loading) return;
      loading = true;
      if (showLoading) setSecurityEventsLoading(true);
      try {
        const response = await api.taskSecurityEvents(taskId, {
          page: securityEventsPage,
          size: TASK_SECURITY_PAGE_SIZE,
          environmentOnly: true,
          search: securityEventsSearch,
          signal: controller.signal,
        });
        if (cancelled) return;
        setSecurityEvents(response.events);
        setSecurityEventsTotal(response.total);
      } catch (reason) {
        if (cancelled) return;
        if (!showLoading) return; // Background polling retries on the next interval.
        toast.error(`安全事件加载失败：${reason instanceof Error ? reason.message : String(reason)}`);
      } finally {
        loading = false;
        if (!cancelled && showLoading) setSecurityEventsLoading(false);
      }
    };

    void refreshSecurityEvents(true);
    const timer = setInterval(() => void refreshSecurityEvents(), 3000);
    return () => {
      cancelled = true;
      controller.abort();
      clearInterval(timer);
    };
  }, [taskId, securityEventsPage, securityEventsSearch]);

  const loadTokens = React.useCallback(async () => {
    try {
      const resp = await api.tokensByModel(taskId);
      setModelTokens(resp.models);
    } catch {
      // 忽略：无 PG 时接口报错，卡片自然为空
    }
  }, [taskId]);

  const loadScope = React.useCallback(async () => {
    try {
      const resp = await api.taskScope(taskId);
      setScope(resp.scope);
    } catch {
      // 忽略：无 asset store 时接口 503，范围卡片自然为空
    }
  }, [taskId]);

  const loadGoals = React.useCallback(async () => {
    try {
      const resp = await api.taskGoals(taskId);
      setGoals(resp.goals);
    } catch {
      // 忽略：瞬时错误，下次轮询重试
    }
  }, [taskId]);

  const addGoal = async () => {
    const text = goalText.trim();
    if (!text) return;
    setGoalBusy(true);
    setGoalErr("");
    try {
      await api.addGoal(taskId, text, goalVuln.trim() || undefined);
      setGoalText("");
      setGoalVuln("");
      await loadGoals();
    } catch (e) {
      setGoalErr(e instanceof Error ? e.message : "添加失败");
    } finally {
      setGoalBusy(false);
    }
  };

  const startEditGoal = (g: TaskGoal) => {
    setEditingGoalId(g.id);
    setEditText(g.text);
    setEditVuln(g.vulnclass ?? "");
  };

  const cancelEditGoal = () => {
    setEditingGoalId(null);
    setEditText("");
    setEditVuln("");
  };

  const saveEditGoal = async (g: TaskGoal) => {
    const text = editText.trim();
    if (!text) return;
    setGoalBusy(true);
    setGoalErr("");
    try {
      await api.updateGoal(taskId, g.id, text, editVuln.trim() || undefined);
      cancelEditGoal();
      await loadGoals();
    } catch (e) {
      setGoalErr(e instanceof Error ? e.message : "保存失败");
    } finally {
      setGoalBusy(false);
    }
  };

  const removeGoal = async (g: TaskGoal) => {
    setGoals((prev) => prev.filter((x) => x.id !== g.id));
    try {
      await api.deleteGoal(taskId, g.id);
    } catch {
      await loadGoals(); // 删除失败：重新拉取还原
    }
  };

  const loadConstraints = React.useCallback(async () => {
    try {
      const resp = await api.taskConstraints(taskId);
      setConstraints(resp.constraints);
    } catch {
      // 忽略：瞬时错误，下次轮询重试
    }
  }, [taskId]);

  const addConstraint = async () => {
    const text = conText.trim();
    if (!text) return;
    setConBusy(true);
    setConErr("");
    try {
      await api.addConstraint(taskId, text, conKind);
      setConText("");
      await loadConstraints();
    } catch (e) {
      setConErr(e instanceof Error ? e.message : "添加失败");
    } finally {
      setConBusy(false);
    }
  };

  const startEditConstraint = (c: TaskConstraint) => {
    setEditingConId(c.id);
    setEditConText(c.text);
    setEditConKind(c.kind);
  };

  const cancelEditConstraint = () => {
    setEditingConId(null);
    setEditConText("");
    setEditConKind("deny");
  };

  const saveEditConstraint = async (c: TaskConstraint) => {
    const text = editConText.trim();
    if (!text) return;
    setConBusy(true);
    setConErr("");
    try {
      await api.updateConstraint(taskId, c.id, text, editConKind);
      cancelEditConstraint();
      await loadConstraints();
    } catch (e) {
      setConErr(e instanceof Error ? e.message : "保存失败");
    } finally {
      setConBusy(false);
    }
  };

  const removeConstraint = async (c: TaskConstraint) => {
    setConstraints((prev) => prev.filter((x) => x.id !== c.id));
    try {
      await api.deleteConstraint(taskId, c.id);
    } catch {
      await loadConstraints(); // 删除失败：重新拉取还原
    }
  };

  const addScope = async () => {
    const value = scopeValueInput.trim();
    if (!value) return;
    setScopeBusy(true);
    setScopeErr("");
    try {
      await api.addTaskScope(taskId, scopeKind, value);
      setScopeValueInput("");
      await loadScope();
    } catch (e) {
      setScopeErr(e instanceof Error ? e.message : "添加失败");
    } finally {
      setScopeBusy(false);
    }
  };

  const removeScope = async (row: TaskScopeRow) => {
    setScope((prev) => prev.filter((s) => s.id !== row.id));
    try {
      await api.deleteTaskScope(taskId, row.id);
    } catch {
      await loadScope(); // 删除失败：重新拉取还原
    }
  };

  const markRerun = (key: string, on: boolean) =>
    setRerunning((prev) => {
      const next = new Set(prev);
      if (on) next.add(key);
      else next.delete(key);
      return next;
    });

  // 重跑单条：置回 open（乐观更新本地 state，3s 轮询兜底），worker 会重新认领、从头再跑。
  const rerunOne = async (id: string) => {
    markRerun(id, true);
    try {
      await api.rerunIntent(taskId, id);
      setIntents((prev) => prev.map((i) => (i.id === id ? { ...i, state: "open" } : i)));
    } catch {
      // 失败忽略：下次轮询仍显示 blocked，用户可再点
    } finally {
      markRerun(id, false);
    }
  };

  // 批量重跑本任务全部 blocked。
  const rerunAll = async () => {
    markRerun("__all__", true);
    try {
      await api.rerunBlocked(taskId);
      setIntents((prev) => prev.map((i) => (i.state === "blocked" ? { ...i, state: "open" } : i)));
    } catch {
      // ignore
    } finally {
      markRerun("__all__", false);
    }
  };

  React.useEffect(() => {
    let cancelled = false;
    let loading = false;

    const load = async (includeCoverage = false) => {
      if (loading) return;
      loading = true;
      try {
        const [taskResp, statsResp, intentsResp, findingsResp] = await Promise.all([
          api.task(taskId),
          api.stats(taskId),
          api.intents(taskId),
          api.findings(taskId),
        ]);
        if (cancelled) return;
        const activeTask = statsResp.active_task;
        setTask(
          activeTask
            ? {
                ...taskResp,
                in_flight: activeTask.in_flight,
                goals_total: activeTask.goals_total,
                goals_met: activeTask.goals_met,
                engine_mode: statsResp.engine_mode ?? activeTask.engine_mode,
                paused: activeTask.paused,
              }
            : taskResp,
        );
        setStats(statsResp);
        setIntents(intentsResp);
        setFindings(findingsResp);
        if (includeCoverage) {
          // Coverage aggregates can be costly on large task scopes, so they use the
          // slower metadata cadence instead of competing with interactive refreshes.
          api
            .taskCoverage(taskId)
            .then((c) => {
              if (!cancelled) setCoverage(c);
            })
            .catch(() => {
              // A transient coverage failure is retried by the next metadata refresh.
            });
        }
      } catch {
        // transient errors are ignored; the next poll will retry
      } finally {
        loading = false;
      }
    };

    void load(true);
    void loadScope();
    void loadTokens();
    void loadGoals();
    void loadConstraints();
    const timer = setInterval(() => {
      void load();
    }, 3000);
    const metadataTimer = setInterval(() => {
      void load(true);
      void loadTokens();
      void loadGoals();
      void loadConstraints();
    }, 15000);
    return () => {
      cancelled = true;
      clearInterval(timer);
      clearInterval(metadataTimer);
    };
  }, [
    taskId,
    loadScope,
    loadTokens,
    loadGoals,
    loadConstraints,
  ]);

  const running = intents.filter((i) => i.state === "running");
  const open = intents.filter((i) => i.state === "open");
  const blocked = intents.filter((i) => i.state === "blocked");
  const taskFindings = findings.filter((f) => f.task_id === taskId);
  const goalsPct = task?.goals_total ? Math.round(((task.goals_met ?? 0) / task.goals_total) * 100) : 0;
  // token 合计（跨全部模型），用于卡片头部总览。
  const tokenTotals = modelTokens.reduce(
    (acc, m) => {
      acc.input += m.input_tokens;
      acc.output += m.output_tokens;
      acc.cacheRead += m.cache_read_tokens;
      acc.cacheWrite += m.cache_write_tokens;
      acc.calls += m.calls;
      return acc;
    },
    { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, calls: 0 },
  );

  return (
    <div className="flex flex-col gap-4">
      {/* 原始任务描述与目标(创建时填写的),置顶便于随时回看。 */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <TargetIcon className="size-4 text-primary" /> 任务描述与目标
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="flex min-w-0 flex-col gap-1.5">
            <div className="text-xs font-medium text-muted-foreground">描述</div>
            <ExpandableTaskText text={task?.description?.trim() || "—"} />
          </div>
          <div className="flex min-w-0 flex-col gap-1.5">
            <div className="text-xs font-medium text-muted-foreground">目标</div>
            <ExpandableTaskText text={task?.goal?.trim() || "—"} />
          </div>
        </CardContent>
      </Card>
      {((task?.honeypot_avoidance_enabled ?? task?.anti_honeypot_enabled) || securityEventsTotal > 0 || securityEventsSearch) && (
        <TaskSecurityEventsCard
          events={securityEvents}
          search={securityEventsSearch}
          page={securityEventsPage}
          size={TASK_SECURITY_PAGE_SIZE}
          total={securityEventsTotal}
          loading={securityEventsLoading}
          onPageChange={(page) => {
            setSecurityEventsLoading(true);
            setSecurityEventsPage(page);
          }}
          onSearch={(search) => {
            setSecurityEventsLoading(true);
            setSecurityEventsSearch(search);
            setSecurityEventsPage(0);
          }}
        />
      )}
      {((task?.honeypot_avoidance_enabled ?? task?.anti_honeypot_enabled) ||
        targetHoneypotsAllTotal > 0 ||
        targetHoneypotsSearch) && (
        <TaskTargetHoneypotsCard
          taskId={taskId}
          risks={targetHoneypots}
          summary={targetHoneypotSummary}
          tokenUsage={targetHoneypotTokenUsage}
          search={targetHoneypotsSearch}
          enabled={task?.honeypot_avoidance_enabled ?? task?.anti_honeypot_enabled ?? false}
          page={targetHoneypotsPage}
          size={TASK_SECURITY_PAGE_SIZE}
          total={targetHoneypotsTotal}
          showHandled={targetHoneypotsHandled}
          filter={targetHoneypotFilter}
          loading={targetHoneypotsLoading}
          onPageChange={setTargetHoneypotsPage}
          onViewChange={(showHandled) => {
            if (!targetHoneypotFilter && targetHoneypotsHandled === showHandled) return;
            setTargetHoneypotsLoading(true);
            setTargetHoneypotsHandled(showHandled);
            setTargetHoneypotFilter(null);
            setTargetHoneypotsPage(0);
          }}
          onFilterChange={(filter) => {
            setTargetHoneypotsLoading(true);
            setTargetHoneypotFilter(filter);
            setTargetHoneypotsPage(0);
          }}
          onRefresh={(handled) => refreshTargetHoneypots(true, handled, null)}
          onSearch={(search) => {
            setTargetHoneypotsSearch(search);
            setTargetHoneypotsPage(0);
          }}
        />
      )}
      {/* 目标管理：查看/新增/修改/删除本任务的探索目标。新增与修改会通知规划者并复活任务，
          删除仅通知规划者（不复活）。目标 = 最终可交付/可核验的结果，不是攻击步骤或侦察动作。 */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ListChecksIcon className="size-4 text-primary" /> 目标管理
            <span className="text-muted-foreground text-xs font-normal">
              （最终可核验的目标，共 {goals.length} 条；新增/修改会通知规划者并复活任务）
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* 新增表单 */}
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-7 min-w-56 flex-1 text-sm"
              placeholder="新增目标，如『拿到管理员账号的越权访问』"
              value={goalText}
              onChange={(e) => setGoalText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addGoal();
              }}
              disabled={goalBusy}
            />
            <Input
              className="h-7 w-32 text-sm"
              placeholder="漏洞类(可选)"
              value={goalVuln}
              onChange={(e) => setGoalVuln(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addGoal();
              }}
              disabled={goalBusy}
            />
            <Button size="sm" variant="outline" disabled={goalBusy || !goalText.trim()} onClick={() => void addGoal()}>
              <PlusIcon className="size-3.5" /> 添加
            </Button>
            {goalErr && <span className="text-xs text-red-500">{goalErr}</span>}
          </div>
          {/* 目标列表 */}
          {goals.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {goals.map((g) =>
                editingGoalId === g.id ? (
                  <div key={g.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <Input
                      className="h-7 min-w-56 flex-1 text-sm"
                      value={editText}
                      onChange={(e) => setEditText(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void saveEditGoal(g);
                        if (e.key === "Escape") cancelEditGoal();
                      }}
                      disabled={goalBusy}
                      autoFocus
                    />
                    <Input
                      className="h-7 w-32 text-sm"
                      placeholder="漏洞类(可选)"
                      value={editVuln}
                      onChange={(e) => setEditVuln(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void saveEditGoal(g);
                        if (e.key === "Escape") cancelEditGoal();
                      }}
                      disabled={goalBusy}
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy || !editText.trim()}
                      onClick={() => void saveEditGoal(g)}
                    >
                      <CheckIcon className="size-3.5 text-emerald-500" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy}
                      onClick={cancelEditGoal}
                    >
                      <XIcon className="size-3.5" />
                    </Button>
                  </div>
                ) : (
                  <div key={g.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                    <StatusBadge domain="goal" value={g.state} />
                    <span className="min-w-0 flex-1 break-words">{g.text}</span>
                    {g.vulnclass && (
                      <span className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 text-xs">
                        {g.vulnclass}
                      </span>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy}
                      onClick={() => startEditGoal(g)}
                    >
                      <PencilIcon className="size-3.5" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy}
                      onClick={() => void removeGoal(g)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  </div>
                ),
              )}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">暂无目标，添加后规划者会据此派发探索意图并判定达成。</p>
          )}
        </CardContent>
      </Card>
      {/* 操作约束管理：allow=允许 / deny=禁止。约束会在下一轮规划时注入 planner/worker 的系统
          提示以框定探索边界（注入范围可在 系统设置 里按 planner/worker 开关）。改动不即时打断，
          下一轮规划自然读到。 */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldAlertIcon className="size-4 text-amber-500" /> 操作约束
            <span className="text-muted-foreground text-xs font-normal">
              （框定 planner/worker 的探索边界，共 {constraints.length} 条；改动下一轮规划生效）
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* 新增表单 */}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              size="sm"
              value={conKind}
              onChange={(e) => setConKind(e.target.value as TaskConstraint["kind"])}
            >
              <NativeSelectOption value="deny">禁止</NativeSelectOption>
              <NativeSelectOption value="allow">允许</NativeSelectOption>
            </NativeSelect>
            <Input
              className="h-7 min-w-56 flex-1 text-sm"
              placeholder="一条操作约束，如『仅测当前端口，不扫其他端口』"
              value={conText}
              onChange={(e) => setConText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addConstraint();
              }}
              disabled={conBusy}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={conBusy || !conText.trim()}
              onClick={() => void addConstraint()}
            >
              <PlusIcon className="size-3.5" /> 添加
            </Button>
            {conErr && <span className="text-xs text-red-500">{conErr}</span>}
          </div>
          {/* 约束列表 */}
          {constraints.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {constraints.map((c) =>
                editingConId === c.id ? (
                  <div key={c.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <NativeSelect
                      size="sm"
                      value={editConKind}
                      onChange={(e) => setEditConKind(e.target.value as TaskConstraint["kind"])}
                    >
                      <NativeSelectOption value="deny">禁止</NativeSelectOption>
                      <NativeSelectOption value="allow">允许</NativeSelectOption>
                    </NativeSelect>
                    <Input
                      className="h-7 min-w-56 flex-1 text-sm"
                      value={editConText}
                      onChange={(e) => setEditConText(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void saveEditConstraint(c);
                        if (e.key === "Escape") cancelEditConstraint();
                      }}
                      disabled={conBusy}
                      autoFocus
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy || !editConText.trim()}
                      onClick={() => void saveEditConstraint(c)}
                    >
                      <CheckIcon className="size-3.5 text-emerald-500" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={cancelEditConstraint}
                    >
                      <XIcon className="size-3.5" />
                    </Button>
                  </div>
                ) : (
                  <div key={c.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                    <span
                      className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${
                        c.kind === "allow"
                          ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                          : "bg-red-500/15 text-red-600 dark:text-red-400"
                      }`}
                    >
                      {c.kind === "allow" ? "允许" : "禁止"}
                    </span>
                    <span className="min-w-0 flex-1 break-words">{c.text}</span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={() => startEditConstraint(c)}
                    >
                      <PencilIcon className="size-3.5" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={() => void removeConstraint(c)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  </div>
                ),
              )}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">
              暂无操作约束。建任务时会自动从描述/目标抽取；也可在此手动增删改，用来框定「允许/禁止做哪些操作」。
            </p>
          )}
        </CardContent>
      </Card>
      <TaskInterceptRulesCard taskId={taskId} />
      {coverage && coverage.enabled && coverage.scope_rows > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <TargetIcon className="size-4 text-emerald-500" /> 资产测试覆盖度
              <span className="text-muted-foreground text-xs font-normal">（粗估，仅供参考）</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-baseline gap-3">
              <span className="text-2xl font-semibold tabular-nums">
                {coverage.pct != null ? Math.round(coverage.pct * 100) + "%" : "—"}
              </span>
              <span className="text-muted-foreground text-sm">
                已测 {coverage.tested} / 范围内 {coverage.denominator}
              </span>
            </div>
            {coverage.pct != null && <Progress value={Math.round(coverage.pct * 100)} />}
            {coverage.by_type.length > 0 && (
              <div className="flex flex-wrap gap-1.5 text-xs">
                {coverage.by_type.map((b) => (
                  <span key={b.type} className="bg-muted rounded px-1.5 py-0.5">
                    <span className="text-muted-foreground">{b.type}</span>{" "}
                    <span className="tabular-nums font-medium">
                      {b.tested}/{b.total}
                    </span>
                  </span>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}
      {/* LLM Token 用量：按模型分组，数据来自 llm_records（需开启 LLM 录制）。 */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <CoinsIcon className="size-4 text-amber-500" /> LLM Token 用量
            <span className="text-muted-foreground text-xs font-normal">
              （按模型统计{tokenTotals.calls > 0 ? `，共 ${tokenTotals.calls} 次调用` : ""}）
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {modelTokens.length > 0 ? (
            <>
              {/* 合计总览 */}
              <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-sm">
                <span className="tabular-nums">
                  <span className="text-muted-foreground">输入 </span>
                  <span className="font-semibold">{fmtTokens(tokenTotals.input)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">输出 </span>
                  <span className="font-semibold">{fmtTokens(tokenTotals.output)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">缓存读 </span>
                  <span className="font-semibold">{fmtTokens(tokenTotals.cacheRead)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">缓存命中率 </span>
                  <span className="font-semibold text-emerald-500">
                    {cacheHitRate(tokenTotals.cacheRead, tokenTotals.input)}
                  </span>
                </span>
              </div>
              {/* 按模型明细表 */}
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-muted-foreground border-b text-left text-xs">
                      <th className="py-1.5 pr-3 font-medium">模型</th>
                      <th className="py-1.5 pr-3 text-right font-medium">调用</th>
                      <th className="py-1.5 pr-3 text-right font-medium">输入</th>
                      <th className="py-1.5 pr-3 text-right font-medium">输出</th>
                      <th className="py-1.5 pr-3 text-right font-medium">缓存读</th>
                      <th className="py-1.5 text-right font-medium">命中率</th>
                    </tr>
                  </thead>
                  <tbody>
                    {modelTokens.map((m) => (
                      <tr key={m.model} className="border-b last:border-0">
                        <td className="max-w-[16rem] truncate py-1.5 pr-3 font-mono text-xs" title={m.model}>
                          {m.model}
                        </td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{m.calls}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{fmtTokens(m.input_tokens)}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{fmtTokens(m.output_tokens)}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{fmtTokens(m.cache_read_tokens)}</td>
                        <td className="py-1.5 text-right tabular-nums text-emerald-500">
                          {cacheHitRate(m.cache_read_tokens, m.input_tokens)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <p className="text-muted-foreground text-sm">暂无 LLM 用量（任务尚未产生调用，或记录仍在写入）。</p>
          )}
        </CardContent>
      </Card>
      {/* 测试范围：覆盖度分母 + 授权边界，可手动增删。 */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-emerald-500" /> 测试范围
            <span className="text-muted-foreground text-xs font-normal">
              （覆盖度分母 + 授权边界，共 {scope.length} 条）
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* 新增表单 */}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              size="sm"
              value={scopeKind}
              onChange={(e) => setScopeKind(e.target.value as TaskScopeRow["kind"])}
            >
              <NativeSelectOption value="root_domain">根域名</NativeSelectOption>
              <NativeSelectOption value="subdomain">子域名</NativeSelectOption>
              <NativeSelectOption value="ip">IP</NativeSelectOption>
              <NativeSelectOption value="cidr">网段</NativeSelectOption>
              <NativeSelectOption value="icp">ICP</NativeSelectOption>
              <NativeSelectOption value="keyword">关键词</NativeSelectOption>
              <NativeSelectOption value="company">公司</NativeSelectOption>
            </NativeSelect>
            <Input
              className="h-7 w-56 text-sm"
              placeholder={
                scopeKind === "company"
                  ? "公司名或 id"
                  : scopeKind === "ip" || scopeKind === "cidr"
                    ? "如 10.0.0.1 或 10.0.0.0/24"
                    : scopeKind === "icp"
                      ? "如 京ICP备12345678号-1"
                      : scopeKind === "keyword"
                        ? "如 企业名称关键词"
                        : "如 example.com"
              }
              value={scopeValueInput}
              onChange={(e) => setScopeValueInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addScope();
              }}
              disabled={scopeBusy}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={scopeBusy || !scopeValueInput.trim()}
              onClick={() => void addScope()}
            >
              <PlusIcon className="size-3.5" /> 添加
            </Button>
            {scopeErr && <span className="text-xs text-red-500">{scopeErr}</span>}
          </div>
          {/* 范围列表 */}
          {scope.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {scope.map((row) => (
                <div key={row.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 text-xs">
                    {SCOPE_KIND_LABELS[row.kind]}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs">{scopeValue(row)}</span>
                  <span
                    className="max-w-56 shrink-0 truncate text-muted-foreground text-xs"
                    title={scopeSourceTitle(row)}
                  >
                    {scopeSourceLabel(row)}
                  </span>
                  {row.task_id.toString() === taskId ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      onClick={() => void removeScope(row)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  ) : (
                    <span className="text-muted-foreground shrink-0 text-xs">继承</span>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">暂无测试范围，添加后可作为资产覆盖度的分母。</p>
          )}
        </CardContent>
      </Card>
      {/* Heartbeat */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ActivityIcon className="size-4 text-blue-500" /> 心跳
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <div>
            <div className="text-xs text-muted-foreground">引擎态</div>
            <StatusBadge
              domain="engine"
              value={stats?.engine_mode ?? task?.engine_mode ?? "idle"}
              dot
              className="mt-1"
            />
          </div>
          <div>
            <div className="text-xs text-muted-foreground">运行中 Worker</div>
            <div className="mt-1 text-lg font-semibold tabular-nums">{running.length}</div>
          </div>
          <div>
            <div className="text-xs text-muted-foreground">最近活动</div>
            <div className="mt-1 inline-flex items-center gap-1 text-sm">
              <ClockIcon className="size-3.5" />
              {task?.last_activity ? new Date(task.last_activity).toLocaleTimeString("zh-CN") : "—"}
            </div>
          </div>
          <div>
            <div className="text-xs text-muted-foreground">
              目标 {task?.goals_met ?? 0}/{task?.goals_total ?? 0}
            </div>
            <Progress value={goalsPct} className="mt-2" />
          </div>
          {task?.completed_unix && task.completed_unix > 0 ? (
            <div>
              <div className="text-xs text-muted-foreground">完成时间</div>
              <div className="mt-1 inline-flex items-center gap-1 text-sm">
                <ClockIcon className="size-3.5" />
                {new Date(task.completed_unix * 1000).toLocaleString("zh-CN")}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* Work set */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <TargetIcon className="size-4" /> 进行中意图
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {running.slice(0, 6).map((i) => (
              <div key={i.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="intent" value={i.state} />
                <span className="min-w-0 flex-1 truncate">{i.payload}</span>
              </div>
            ))}
            {running.length === 0 && <p className="text-sm text-muted-foreground">暂无进行中意图</p>}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="size-4 text-amber-500" /> 需要关注
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 text-sm">
            <div>
              <div className="text-2xl font-semibold tabular-nums text-red-600">{taskFindings.length}</div>
              <div className="text-xs text-muted-foreground">确认漏洞</div>
            </div>
            <div>
              <div className="text-2xl font-semibold tabular-nums text-blue-600">{running.length}</div>
              <div className="text-xs text-muted-foreground">执行中</div>
            </div>
            <div>
              <div className="text-2xl font-semibold tabular-nums">{open.length}</div>
              <div className="text-xs text-muted-foreground">frontier 待领</div>
            </div>
            <div>
              <div className="text-2xl font-semibold tabular-nums text-red-600">{blocked.length}</div>
              <div className="text-xs text-muted-foreground">被拦意图</div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <BugIcon className="size-4 text-red-500" /> 最近发现
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {taskFindings.slice(0, 6).map((f) => (
              <div key={f.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="severity" value={f.severity} dot />
                <span className="min-w-0 flex-1 truncate">{f.summary}</span>
              </div>
            ))}
            {taskFindings.length === 0 && <p className="text-sm text-muted-foreground">暂无发现</p>}
          </CardContent>
        </Card>
      </div>

      {/* Blocked intents — 出错/被拦(如 LLM 网络问题)的意图，可一键重跑：置回 open，
          worker 会重新认领、从头再跑（已写回图谱的数据保留）；任务若已终态/暂停会自动复活。 */}
      {blocked.length > 0 && (
        <Card className="border-red-500/30">
          <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
            <CardTitle className="flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="size-4 text-red-500" /> 被拦/出错意图
              <span className="text-xs font-normal text-muted-foreground">（共 {blocked.length} 条，可重跑）</span>
            </CardTitle>
            <Button size="sm" variant="outline" disabled={rerunning.has("__all__")} onClick={() => void rerunAll()}>
              <RefreshCwIcon className={`size-3.5 ${rerunning.has("__all__") ? "animate-spin" : ""}`} />
              全部重跑
            </Button>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {blocked.slice(0, 20).map((i) => (
              <div key={i.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="intent" value={i.state} />
                <span className="min-w-0 flex-1 truncate">{i.payload}</span>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 shrink-0 px-2 text-xs"
                  disabled={rerunning.has(i.id)}
                  onClick={() => void rerunOne(i.id)}
                >
                  <RefreshCwIcon className={`size-3 ${rerunning.has(i.id) ? "animate-spin" : ""}`} />
                  重跑
                </Button>
              </div>
            ))}
            {blocked.length > 20 && (
              <p className="text-xs text-muted-foreground">
                仅显示前 20 条，点「全部重跑」处理剩余 {blocked.length - 20} 条。
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {/* Stat cards */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-3">
        <StatCard label="待领意图" value={open.length} icon={ShieldCheckIcon} sub="frontier 开放" />
        <StatCard label="确认发现" value={taskFindings.length} icon={BugIcon} sub="本任务" />
        <StatCard label="意图总数" value={intents.length} icon={AlertTriangleIcon} sub="本任务全部意图" />
      </div>
    </div>
  );
}

const TASK_RULE_KIND_OPTIONS: { value: AssetInterceptKind; label: string; placeholder: string }[] = [
  { value: "exact_domain", label: "域名(全等)", placeholder: "example.gov.cn" },
  { value: "exact_ip", label: "IP(全等)", placeholder: "203.0.113.10" },
  { value: "exact_url", label: "URL(全等)", placeholder: "https://example.com/login" },
  { value: "fuzzy_domain", label: "域名(模糊)", placeholder: ".gov.cn" },
  { value: "fuzzy_ip", label: "IP(模糊)", placeholder: "203.0.113." },
  { value: "fuzzy_url", label: "URL(模糊)", placeholder: "/admin" },
  { value: "cidr", label: "CIDR 网段", placeholder: "192.168.0.0/16" },
];

const TASK_RULE_KIND_LABEL: Record<AssetInterceptKind, string> = Object.fromEntries(
  TASK_RULE_KIND_OPTIONS.map((o) => [o.value, o.label]),
) as Record<AssetInterceptKind, string>;

// TaskInterceptRulesCard 在任务详情总览里管理「任务级资产拦截 / 允许规则」：
// 列表 + 新增 + 行内编辑 + 删除 + 启用开关。规则仅本任务生效，不进全局表。
function TaskInterceptRulesCard({ taskId }: { taskId: string }) {
  const [rules, setRules] = React.useState<AssetInterceptRule[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");
  const [newAction, setNewAction] = React.useState<"block" | "allow">("block");
  const [newKind, setNewKind] = React.useState<AssetInterceptKind>("fuzzy_domain");
  const [newPattern, setNewPattern] = React.useState("");
  const [newNote, setNewNote] = React.useState("");
  const [editId, setEditId] = React.useState<number | null>(null);
  const [editAction, setEditAction] = React.useState<"block" | "allow">("block");
  const [editKind, setEditKind] = React.useState<AssetInterceptKind>("fuzzy_domain");
  const [editPattern, setEditPattern] = React.useState("");
  const [editNote, setEditNote] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      setRules(await api.taskInterceptRules(taskId));
    } catch {
      // 忽略瞬时错误
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function add() {
    if (!newPattern.trim()) return;
    setBusy(true);
    setErr("");
    try {
      await api.createTaskInterceptRule(taskId, {
        action: newAction,
        kind: newKind,
        pattern: newPattern.trim(),
        note: newNote.trim(),
        enabled: true,
      });
      setNewPattern("");
      setNewNote("");
      await load();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function startEdit(r: AssetInterceptRule) {
    setEditId(r.id);
    setEditAction(r.action ?? "block");
    setEditKind(r.kind);
    setEditPattern(r.pattern);
    setEditNote(r.note);
    setErr("");
  }

  async function saveEdit(r: AssetInterceptRule) {
    if (!editPattern.trim()) return;
    setBusy(true);
    setErr("");
    try {
      await api.updateTaskInterceptRule(taskId, r.id, {
        action: editAction,
        kind: editKind,
        pattern: editPattern.trim(),
        note: editNote.trim(),
        enabled: r.enabled,
      });
      setEditId(null);
      await load();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(r: AssetInterceptRule) {
    setRules((prev) => prev.filter((x) => x.id !== r.id));
    try {
      await api.deleteTaskInterceptRule(taskId, r.id);
    } catch {
      await load();
    }
  }

  async function toggle(r: AssetInterceptRule) {
    setRules((prev) => prev.map((x) => (x.id === r.id ? { ...x, enabled: !x.enabled } : x)));
    try {
      await api.toggleTaskInterceptRule(taskId, r.id, !r.enabled);
    } catch {
      await load();
    }
  }

  const placeholder = TASK_RULE_KIND_OPTIONS.find((o) => o.value === newKind)?.placeholder ?? "";

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-sky-500" /> 任务级资产拦截 / 允许
          <span className="text-muted-foreground text-xs font-normal">
            （仅本任务生效，不进全局；先拦截后允许，共 {rules.length} 条）
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {/* 新增表单 */}
        <div className="flex flex-wrap items-center gap-2">
          <NativeSelect size="sm" value={newAction} onChange={(e) => setNewAction(e.target.value as "block" | "allow")}>
            <NativeSelectOption value="block">拦截</NativeSelectOption>
            <NativeSelectOption value="allow">允许</NativeSelectOption>
          </NativeSelect>
          <NativeSelect size="sm" value={newKind} onChange={(e) => setNewKind(e.target.value as AssetInterceptKind)}>
            {TASK_RULE_KIND_OPTIONS.map((o) => (
              <NativeSelectOption key={o.value} value={o.value}>
                {o.label}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <Input
            className="h-7 min-w-56 flex-1 text-sm"
            placeholder={placeholder}
            value={newPattern}
            onChange={(e) => setNewPattern(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void add();
            }}
            disabled={busy}
          />
          <Input
            className="h-7 w-36 text-sm"
            placeholder="备注(可选)"
            value={newNote}
            onChange={(e) => setNewNote(e.target.value)}
            disabled={busy}
          />
          <Button size="sm" variant="outline" disabled={busy || !newPattern.trim()} onClick={() => void add()}>
            <PlusIcon className="size-3.5" /> 添加
          </Button>
          {err && <span className="text-xs text-red-500">{err}</span>}
        </div>
        {/* 规则列表 */}
        {rules.length > 0 ? (
          <div className="flex flex-col gap-1.5">
            {rules.map((r) =>
              editId === r.id ? (
                <div key={r.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                  <NativeSelect
                    size="sm"
                    value={editAction}
                    onChange={(e) => setEditAction(e.target.value as "block" | "allow")}
                  >
                    <NativeSelectOption value="block">拦截</NativeSelectOption>
                    <NativeSelectOption value="allow">允许</NativeSelectOption>
                  </NativeSelect>
                  <NativeSelect
                    size="sm"
                    value={editKind}
                    onChange={(e) => setEditKind(e.target.value as AssetInterceptKind)}
                  >
                    {TASK_RULE_KIND_OPTIONS.map((o) => (
                      <NativeSelectOption key={o.value} value={o.value}>
                        {o.label}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                  <Input
                    className="h-7 min-w-56 flex-1 text-sm"
                    value={editPattern}
                    onChange={(e) => setEditPattern(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void saveEdit(r);
                      if (e.key === "Escape") setEditId(null);
                    }}
                    disabled={busy}
                    autoFocus
                  />
                  <Input
                    className="h-7 w-36 text-sm"
                    placeholder="备注(可选)"
                    value={editNote}
                    onChange={(e) => setEditNote(e.target.value)}
                    disabled={busy}
                  />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy || !editPattern.trim()}
                    onClick={() => void saveEdit(r)}
                  >
                    <CheckIcon className="size-3.5 text-emerald-500" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => setEditId(null)}
                  >
                    <XIcon className="size-3.5" />
                  </Button>
                </div>
              ) : (
                <div key={r.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${
                      r.action === "allow"
                        ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                        : "bg-red-500/15 text-red-600 dark:text-red-400"
                    }`}
                  >
                    {r.action === "allow" ? "允许" : "拦截"}
                  </span>
                  <span className="text-muted-foreground shrink-0 text-xs">{TASK_RULE_KIND_LABEL[r.kind]}</span>
                  <code className="bg-muted min-w-0 flex-1 truncate rounded px-1.5 py-0.5 text-xs">{r.pattern}</code>
                  {r.note && (
                    <span className="text-muted-foreground max-w-[120px] shrink-0 truncate text-xs">{r.note}</span>
                  )}
                  <Switch checked={r.enabled} onCheckedChange={() => void toggle(r)} />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => startEdit(r)}
                  >
                    <PencilIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => void remove(r)}
                  >
                    <Trash2Icon className="size-3.5 text-red-500" />
                  </Button>
                </div>
              ),
            )}
          </div>
        ) : (
          <p className="text-muted-foreground text-sm">
            暂无任务级规则。「拦截」命中即禁止测试；「允许」为白名单——配置后本任务只允许命中允许规则的资产（未配置则不启用白名单）。
          </p>
        )}
      </CardContent>
    </Card>
  );
}

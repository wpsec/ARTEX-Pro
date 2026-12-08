"use client";

import * as React from "react";

import {
  ChevronLeftIcon,
  ChevronRightIcon,
  ClipboardListIcon,
  GlobeIcon,
  KeyRoundIcon,
  LayoutTemplateIcon,
  LinkIcon,
  type LucideIcon,
  NetworkIcon,
  PlusIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { AssetDslSearch } from "@/components/asset-dsl-search";
import { ScopeTextEditor } from "@/components/scope-text-editor";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import { parseCompanyScopeText } from "@/lib/company-scope";
import { taskAssetSourceLabel } from "@/lib/task-assets";
import type { Asset, CyberspaceTaskEvidence, NewAssetType, TaskTargetHoneypot } from "@/lib/types";
import { cn } from "@/lib/utils";

import { CyberspaceCandidates } from "./cyberspace-candidates";
import { CyberspaceEvidenceReview, maxSelectedEvidence } from "./cyberspace-evidence-review";
import { CyberspaceObservationPreview } from "./cyberspace-observation-preview";

const PAGE_SIZES = [25, 50, 100, 200];

const METHOD_COLOR: Record<string, string> = {
  DELETE: "bg-red-100 text-red-700",
  GET: "bg-emerald-100 text-emerald-700",
  HEAD: "bg-purple-100 text-purple-700",
  OPTIONS: "bg-slate-100 text-slate-600",
  PATCH: "bg-orange-100 text-orange-700",
  POST: "bg-blue-100 text-blue-700",
  PUT: "bg-amber-100 text-amber-700",
};

const TABS: { key: NewAssetType; label: string; icon: LucideIcon }[] = [
  { key: "root_domain", label: "根域名", icon: GlobeIcon },
  { key: "ip", label: "IP", icon: NetworkIcon },
  { key: "subdomain", label: "子域名", icon: GlobeIcon },
  { key: "app", label: "应用", icon: SmartphoneIcon },
  { key: "service", label: "服务", icon: LayoutTemplateIcon },
  { key: "endpoint", label: "接口", icon: LinkIcon },
];

function firstText(values: Array<string | undefined>, fallback: string): string {
  return values.find((value) => value?.trim()) ?? fallback;
}

function assetLabel(asset: Asset): string {
  switch (asset.type) {
    case "root_domain":
    case "subdomain":
      return firstText([asset.domain], `#${asset.id}`);
    case "ip":
      return firstText([asset.ip], `#${asset.id}`);
    case "app":
      return firstText([asset.app_name, asset.url], `#${asset.id}`);
    case "service": {
      const host = firstText([asset.ip, asset.domain], "");
      const address = [host, asset.port].filter((value) => value !== undefined && value !== "").join(":");
      return firstText([asset.url, address, asset.service_name], `#${asset.id}`);
    }
    case "endpoint":
      return firstText([[asset.method, asset.url].filter(Boolean).join(" ")], `#${asset.id}`);
  }
}

type HoneypotScheme = "http" | "https" | "tcp";

const TARGET_HONEYPOT_CONFIDENCE_LABELS: Record<TaskTargetHoneypot["confidence"], string> = {
  low: "低",
  medium: "中",
  high: "高",
};

function inferredPortScheme(service?: string): HoneypotScheme {
  const normalized = service?.toLowerCase() ?? "";
  if (normalized.includes("https") || normalized.includes("tls") || normalized.includes("ssl")) return "https";
  if (normalized.includes("http")) return "http";
  return "tcp";
}

function honeypotAssetLabel(asset: Asset): string {
  if (asset.url) {
    try {
      const url = new URL(asset.url);
      if (url.hostname) return url.hostname;
    } catch (reason) {
      if (!(reason instanceof TypeError)) throw reason;
    }
  }
  return firstText([asset.domain, asset.ip, asset.root_domain, asset.app_name, asset.service_name], assetLabel(asset));
}

function endpointForAsset(asset: Asset): { port: number; scheme: HoneypotScheme } | null {
  if (asset.url) {
    let url: URL | null = null;
    try {
      url = new URL(asset.url);
    } catch (reason) {
      if (!(reason instanceof TypeError)) throw reason;
    }
    if (url && (url.protocol === "http:" || url.protocol === "https:")) {
      const scheme = url.protocol.slice(0, -1) as HoneypotScheme;
      const port = Number(url.port || (scheme === "https" ? "443" : "80"));
      if (port >= 1 && port <= 65535) return { port, scheme };
    }
  }
  if (asset.port && asset.port >= 1 && asset.port <= 65535) {
    return { port: asset.port, scheme: inferredPortScheme(asset.service_type ?? asset.service_name) };
  }
  return null;
}

function honeypotLLMAssessmentLabel(risk: TaskTargetHoneypot): string | null {
  const assessment = risk.llm_assessment;
  if (!assessment) return null;
  if (assessment.state === "failed") {
    return assessment.failure_class === "verdict_action_failed" ? "LLM 自动处置失败" : "LLM 研判不可用";
  }
  switch (assessment.assessment) {
    case "confirmed_honeypot":
      if (risk.status === "isolated" && risk.verification_basis === "llm_confirmed") {
        return "LLM：已确认蜜罐并隔离";
      }
      return risk.status === "isolated" ? "LLM：已确认蜜罐，服务端点已隔离" : "LLM：高置信确认，当前未隔离";
    case "inconclusive":
      return "LLM：证据不足";
    case "needs_verification":
      return "LLM：建议独立核验";
    case "suspected":
      return "LLM：倾向可疑";
    case "normal":
      return "LLM：倾向正常";
    default:
      return "LLM：研判中";
  }
}

function honeypotLLMAssessmentDetail(risk: TaskTargetHoneypot): string {
  const assessment = risk.llm_assessment;
  if (!assessment) return "";
  if (assessment.state === "failed") {
    const failures: Record<string, string> = {
      provider_unavailable: "模型服务不可用",
      timeout: "模型响应超时",
      provider_error: "模型调用失败",
      invalid_output: "模型回答未通过格式校验",
      verdict_action_failed: "模型已返回，但隔离或状态更新未成功",
    };
    return `LLM 研判未完成：${failures[assessment.failure_class ?? ""] ?? "未知原因"}`;
  }
  const reason: Record<string, string> = {
    fixed_signals_support_suspicion: "固定线索支持可疑判断",
    fixed_signals_inconclusive: "固定线索不足以判断",
    fixed_signals_conflict: "固定线索之间存在矛盾",
    prioritize_independent_verification: "建议优先安排独立核验",
    confirmed_honeypot_evidence: "证据支持确认蜜罐",
    normal_behavior_explained: "证据可由正常服务行为解释",
    evidence_inconclusive: "现有证据不足以裁定",
  };
  const verification: Record<string, string> = {
    none: "无需额外建议",
    independent_request: "独立请求",
    cross_service_comparison: "跨服务对照",
  };
  return [
    `置信度：${TARGET_HONEYPOT_CONFIDENCE_LABELS[assessment.confidence ?? "low"]}`,
    `原因：${reason[assessment.reason_code ?? ""] ?? "无"}`,
    `建议：${verification[assessment.recommended_verification ?? ""] ?? "无"}`,
    `支持信号：${assessment.supporting_signal_ids.join(", ") || "无"}`,
    `反对信号：${assessment.counter_signal_ids.join(", ") || "无"}`,
  ].join("\n");
}

function honeypotEndpointKey(assetID: number, port: number, scheme: string): string {
  return `${assetID}:${port}:${scheme}`;
}

function MethodBadge({ method }: { method: string }) {
  const normalized = method.toUpperCase();
  return (
    <span
      className={cn(
        "inline-block rounded px-1.5 py-0.5 font-mono font-semibold text-[10px] leading-none",
        METHOD_COLOR[normalized] ?? "bg-muted text-muted-foreground",
      )}
    >
      {normalized || "—"}
    </span>
  );
}

function statusTone(code: number) {
  if (code >= 500) return "text-red-500";
  if (code >= 400) return "text-amber-500";
  if (code >= 300) return "text-blue-500";
  if (code >= 200) return "text-emerald-500";
  return "text-muted-foreground";
}

function fmtBytes(value?: number | null) {
  if (!value || !Number.isFinite(value) || value <= 0) return "—";
  const units = ["B", "KB", "MB"];
  const index = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  return `${index === 0 ? value : (value / 1024 ** index).toFixed(1)} ${units[index]}`;
}

function Chips({ items, mono }: { items: string[]; mono?: boolean }) {
  const clean = items.filter(Boolean);
  if (clean.length === 0) return <span className="text-muted-foreground text-xs">—</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {clean.map((item) => (
        <Badge key={item} variant="outline" className={cn(mono && "font-mono")}>
          {item}
        </Badge>
      ))}
    </div>
  );
}

function SourceCell({ asset }: { asset: Asset }) {
  const source = firstText([asset.task_source], "legacy");
  const summary = firstText([asset.task_source_summary], "由历史任务资产关联迁移，暂无更详细来源说明");
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Badge variant="outline" className="max-w-28 shrink-0 font-normal">
          <span className="truncate">{taskAssetSourceLabel(source)}</span>
        </Badge>
      </TooltipTrigger>
      <TooltipContent side="left" align="start" className="max-w-sm">
        <div className="flex min-w-0 flex-col gap-1">
          <span className="font-medium">{taskAssetSourceLabel(source)}</span>
          <span className="[overflow-wrap:anywhere]">{summary}</span>
          {asset.task_source_node_id ? (
            <span className="font-mono opacity-80">来源节点 #{asset.task_source_node_id}</span>
          ) : null}
        </div>
      </TooltipContent>
    </Tooltip>
  );
}

function AssetCard({
  children,
  cols,
  loaded,
  onPage,
  onSize,
  page,
  size,
  total,
}: {
  children: React.ReactNode;
  cols: string[];
  loaded: boolean;
  onPage: (page: number) => void;
  onSize: (size: number) => void;
  page: number;
  size: number;
  total: number;
}) {
  const rows = React.Children.toArray(children);
  const pageCount = Math.max(1, Math.ceil(total / size));
  const start = total === 0 ? 0 : page * size + 1;
  const end = Math.min(total, page * size + rows.length);
  let tableRows: React.ReactNode;
  if (!loaded) {
    tableRows = (
      <TableRow>
        <TableCell colSpan={cols.length} className="py-14 text-center">
          <Spinner className="mx-auto" />
        </TableCell>
      </TableRow>
    );
  } else if (rows.length > 0) {
    tableRows = rows;
  } else {
    tableRows = (
      <TableRow>
        <TableCell colSpan={cols.length} className="py-10 text-center text-muted-foreground text-sm">
          当前分类暂无测试资产
        </TableCell>
      </TableRow>
    );
  }
  return (
    <Card className="flex min-h-0 flex-1 flex-col py-0">
      <CardContent className="scrollbar-thin scrollbar-track-transparent min-h-0 flex-1 overflow-auto p-0">
        <Table>
          <TableHeader className="sticky top-0 z-10 bg-card">
            <TableRow>
              {cols.map((column) => (
                <TableHead key={column}>{column}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>{tableRows}</TableBody>
        </Table>
      </CardContent>
      {total > 0 ? (
        <CardFooter className="gap-2 px-3 py-1.5 text-muted-foreground text-xs">
          <Select
            value={String(size)}
            onValueChange={(value) => {
              onSize(Number(value));
              onPage(0);
            }}
          >
            <SelectTrigger size="sm" className="w-24">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {PAGE_SIZES.map((value) => (
                  <SelectItem key={value} value={String(value)}>
                    {value} / 页
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          <span className="tabular-nums">
            {start}–{end} / {total}
          </span>
          {pageCount > 1 ? (
            <div className="ml-auto flex items-center gap-2">
              <Button
                variant="outline"
                size="icon-sm"
                disabled={page <= 0}
                onClick={() => onPage(Math.max(0, page - 1))}
                aria-label="上一页"
              >
                <ChevronLeftIcon />
              </Button>
              <span className="tabular-nums">
                {page + 1} / {pageCount}
              </span>
              <Button
                variant="outline"
                size="icon-sm"
                disabled={page + 1 >= pageCount}
                onClick={() => onPage(Math.min(pageCount - 1, page + 1))}
                aria-label="下一页"
              >
                <ChevronRightIcon />
              </Button>
            </div>
          ) : null}
        </CardFooter>
      ) : null}
    </Card>
  );
}

function AddTaskAssetsSheet({
  onAttached,
  onOpenChange,
  open,
  taskId,
}: {
  onAttached: () => void;
  onOpenChange: (open: boolean) => void;
  open: boolean;
  taskId: string;
}) {
  const [scopeText, setScopeText] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const parsedScope = React.useMemo(() => parseCompanyScopeText(scopeText), [scopeText]);

  React.useEffect(() => {
    if (!open) return;
    setScopeText("");
  }, [open]);

  const attach = async () => {
    if (parsedScope.rules.length === 0 || parsedScope.errors.length > 0) return;
    setSaving(true);
    try {
      const result = await api.registerTaskAssetScopes(taskId, parsedScope.rules);
      const assetSummary = result.assets_linked + result.assets_existing;
      toast.success(`已登记 ${result.requested} 条范围，关联 ${assetSummary} 项域名/IP 资产`);
      onAttached();
      onOpenChange(false);
    } catch (reason) {
      toast.error(`新增失败：${String((reason as Error)?.message ?? reason)}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>新增测试资产</SheetTitle>
          <SheetDescription>
            直接填写测试范围。域名和 IP 会创建或复用全局资产；CIDR、ICP 和关键词作为 Agent 范围上下文。
          </SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
          <ScopeTextEditor
            id="task-asset-scope"
            value={scopeText}
            onValueChange={setScopeText}
            parsed={parsedScope}
            label="测试资产与范围"
            description="每行一条，自动识别域名、IP、CIDR、ICP 备案和关键词。"
          />
        </div>
        <SheetFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
            取消
          </Button>
          <Button
            onClick={() => void attach()}
            disabled={saving || parsedScope.rules.length === 0 || parsedScope.errors.length > 0}
          >
            {saving ? <Spinner data-icon="inline-start" /> : <PlusIcon data-icon="inline-start" />}
            登记 {parsedScope.rules.length > 0 ? parsedScope.rules.length : ""} 条
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

export function AssetsTab({ taskId }: { taskId: string }) {
  const [rows, setRows] = React.useState<Asset[]>([]);
  const [total, setTotal] = React.useState(0);
  const [counts, setCounts] = React.useState<Record<string, number>>({});
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState<NewAssetType>("root_domain");
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);
  const [query, setQuery] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [dslError, setDslError] = React.useState("");
  const [refreshKey, setRefreshKey] = React.useState(0);
  const [addOpen, setAddOpen] = React.useState(false);
  const [previewAsset, setPreviewAsset] = React.useState<{ id: number; isIP: boolean; certificate?: boolean } | null>(
    null,
  );
  const [evidenceOpen, setEvidenceOpen] = React.useState(false);
  const [candidatesOpen, setCandidatesOpen] = React.useState(false);
  const [selectedEvidence, setSelectedEvidence] = React.useState<string[]>([]);
  const [removeTarget, setRemoveTarget] = React.useState<Asset | null>(null);
  const [removing, setRemoving] = React.useState(false);
  const [honeypotAvoidanceEnabled, setHoneypotAvoidanceEnabled] = React.useState(false);
  const [targetHoneypots, setTargetHoneypots] = React.useState<TaskTargetHoneypot[]>([]);
  const [riskTarget, setRiskTarget] = React.useState<{ asset: Asset; port: number } | null>(null);
  const [riskScheme, setRiskScheme] = React.useState<HoneypotScheme>("tcp");
  const [riskSignal, setRiskSignal] = React.useState<TaskTargetHoneypot["signal"]>("deception_fingerprint");
  const [riskConfidence, setRiskConfidence] = React.useState<TaskTargetHoneypot["confidence"]>("medium");
  const [riskSaving, setRiskSaving] = React.useState(false);
  const [isolateRisk, setIsolateRisk] = React.useState<TaskTargetHoneypot | null>(null);
  const [isolating, setIsolating] = React.useState(false);
  const [retryingRiskID, setRetryingRiskID] = React.useState<number | null>(null);
  const assetsRequestRef = React.useRef(0);
  const dslMode = query.trim() !== "";
  const targetHoneypotByEndpoint = React.useMemo(
    () => new Map(targetHoneypots.filter((risk) => risk.port != null).map((risk) => [
      honeypotEndpointKey(risk.asset_id, risk.port as number, risk.scheme), risk,
    ])),
    [targetHoneypots],
  );

  React.useEffect(() => {
    setPage(0);
    setRows([]);
    setLoaded(false);
  }, []);

  // Switching type tabs resets the search (DSL fields differ per type; matches
  // the global asset view).
  // biome-ignore lint/correctness/useExhaustiveDependencies: tab changes intentionally reset tab-local controls.
  React.useEffect(() => {
    setQuery("");
    setDslError("");
  }, [tab]);

  // Query / tab / page-size changes restart server pagination.
  // biome-ignore lint/correctness/useExhaustiveDependencies: these controls intentionally reset server pagination.
  React.useEffect(() => setPage(0), [tab, size, query]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is an explicit manual-reload trigger.
  React.useEffect(() => {
    let active = true;
    const dsl = query.trim();
    const request = ++assetsRequestRef.current;
    const load = async () => {
      setLoading(true);
      try {
        // The search always stays within this task's assets: taskAssets and
        // searchTaskAssets both pin task_id server-side.
        const [current, nextCounts] = await Promise.all([
          dsl
            ? api.searchTaskAssets(taskId, dsl, tab, size, page * size)
            : api.taskAssets(taskId, tab, size, page * size),
          api.assetCounts(taskId),
        ]);
        const targetHoneypotResp = await api
          .taskTargetHoneypots(taskId, { assetIds: current.assets.map((asset) => asset.id), size: 100 })
          .catch(() => null);
        if (!active || assetsRequestRef.current !== request) return;
        setRows(current.assets);
        setTotal(current.total);
        setCounts(nextCounts ?? {});
        if (targetHoneypotResp) {
          setHoneypotAvoidanceEnabled(targetHoneypotResp.enabled);
          setTargetHoneypots(targetHoneypotResp.items);
        }
        setDslError("");
      } catch (reason) {
        if (!active || assetsRequestRef.current !== request) return;
        const message = String((reason as Error)?.message ?? reason);
        if (dsl) {
          setDslError(message);
          setRows([]);
          setTotal(0);
        } else {
          toast.error(`加载任务资产失败：${message}`);
        }
      } finally {
        if (active && assetsRequestRef.current === request) {
          setLoading(false);
          setLoaded(true);
        }
      }
    };
    // Debounce DSL keystrokes; plain (re)loads and polling run immediately.
    const debounce = setTimeout(() => void load(), dsl ? 400 : 0);
    const timer = setInterval(() => void load(), 10_000);
    return () => {
      active = false;
      clearTimeout(debounce);
      clearInterval(timer);
    };
  }, [page, query, refreshKey, size, tab, taskId]);

  React.useEffect(() => {
    const maxPage = Math.max(0, Math.ceil(total / size) - 1);
    if (page > maxPage) setPage(maxPage);
  }, [page, size, total]);

  const refresh = React.useCallback(() => {
    setLoaded(false);
    setRefreshKey((current) => current + 1);
  }, []);

  const openRiskSheet = (asset: Asset, port: number, scheme: HoneypotScheme) => {
    setRiskTarget({ asset, port });
    setRiskScheme(scheme);
  };

  const reportTargetHoneypot = async () => {
    if (!riskTarget) return;
    setRiskSaving(true);
    try {
      await api.reportTaskTargetHoneypot(taskId, {
        asset_id: riskTarget.asset.id,
        port: riskTarget.port,
        scheme: riskScheme,
        signal: riskSignal,
        confidence: riskConfidence,
      });
      toast.success(
        riskSignal === "operator_review"
          ? `已确认并规避 ${honeypotAssetLabel(riskTarget.asset)} · ${riskTarget.port}/${riskScheme}`
          : `已登记可疑线索 ${honeypotAssetLabel(riskTarget.asset)} · ${riskTarget.port}/${riskScheme}`,
      );
      setRiskTarget(null);
      refresh();
    } catch (reason) {
      toast.error(`登记失败：${String((reason as Error)?.message ?? reason)}`);
    } finally {
      setRiskSaving(false);
    }
  };

  const isolateTargetHoneypot = async () => {
    if (!isolateRisk) return;
    setIsolating(true);
    try {
      await api.isolateTaskTargetHoneypot(taskId, isolateRisk.id);
      toast.success(`已隔离 ${isolateRisk.asset_label || "目标服务"} · ${isolateRisk.port ?? "?"}/${isolateRisk.scheme}`);
      setIsolateRisk(null);
      refresh();
    } catch (reason) {
      toast.error(`隔离失败：${String((reason as Error)?.message ?? reason)}`);
    } finally {
      setIsolating(false);
    }
  };

  const resolveTargetHoneypot = async (risk: TaskTargetHoneypot) => {
    try {
      await api.resolveTaskTargetHoneypot(taskId, risk.id);
      toast.success(`已解除 ${risk.asset_label ?? "目标服务"} · ${risk.port ?? "?"}/${risk.scheme} 的任务内规避`);
      refresh();
    } catch (reason) {
      toast.error(`解除隔离失败：${String((reason as Error)?.message ?? reason)}`);
    }
  };

  const retryTargetHoneypotLLMAssessment = async (risk: TaskTargetHoneypot) => {
    setRetryingRiskID(risk.id);
    try {
      await api.retryTaskTargetHoneypotLLMAssessment(taskId, risk.id);
      toast.success("已按当前规则重新提交 LLM 研判");
      refresh();
    } catch (reason) {
      toast.error(`重新研判失败：${String((reason as Error)?.message ?? reason)}`);
    } finally {
      setRetryingRiskID(null);
    }
  };

  let reportTargetHoneypotLabel = "登记可疑线索";
  if (riskSaving) {
    reportTargetHoneypotLabel = "登记中";
  } else if (riskSignal === "operator_review") {
    reportTargetHoneypotLabel = "确认并规避此端点";
  }

  const remove = async () => {
    if (!removeTarget) return;
    setRemoving(true);
    try {
      await api.detachTaskAsset(taskId, removeTarget.id);
      toast.success(`已将 ${assetLabel(removeTarget)} 移出当前任务`);
      setRemoveTarget(null);
      refresh();
    } catch (reason) {
      toast.error(`移出失败：${String((reason as Error)?.message ?? reason)}`);
    } finally {
      setRemoving(false);
    }
  };

  const removeButton = (asset: Asset) => (
    <Button
      variant="ghost"
      size="icon-sm"
      onClick={() => setRemoveTarget(asset)}
      aria-label={`将资产 ${assetLabel(asset)} 移出任务`}
      title="移出任务"
    >
      <Trash2Icon />
    </Button>
  );

  const observationActions = (asset: Asset) => (
    <div className="flex w-max items-center">
      <Button
        variant="ghost"
        size="icon-sm"
        onClick={() => setPreviewAsset({ id: asset.id, isIP: asset.type === "ip" })}
        aria-label={`预览${asset.type === "ip" ? " IP" : "域名"} ${assetLabel(asset)} 的核验范围`}
        title={asset.type === "ip" ? "IP 核验预览" : "域名核验预览"}
      >
        <SearchIcon />
      </Button>
      {removeButton(asset)}
    </div>
  );

  function targetHoneypotActions(asset: Asset, port: number, scheme: HoneypotScheme) {
    if (!honeypotAvoidanceEnabled) return null;
    const risk = targetHoneypotByEndpoint.get(honeypotEndpointKey(asset.id, port, scheme));
    const endpointLabel = `${honeypotAssetLabel(asset)} · ${port}/${scheme}`;
    if (!risk || risk.status === "resolved") {
      return (
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={() => openRiskSheet(asset, port, scheme)}
          aria-label={`将服务 ${endpointLabel} 标记为疑似蜜罐`}
          title="标记该服务端点"
        >
          <ShieldAlertIcon className="text-amber-500" />
        </Button>
      );
    }
    if (risk.status === "isolated") {
      return (
        <Button
          variant="ghost"
          size="sm"
          className="gap-1 px-2 text-red-600 hover:text-red-700 dark:text-red-400"
          onClick={() => void resolveTargetHoneypot(risk)}
          title="解除该服务端点的任务内隔离"
        >
          <ShieldCheckIcon className="size-3.5" /> 已隔离
        </Button>
      );
    }
    if (risk.status === "avoided") {
      const automaticallyAvoided = risk.source === "detector" && risk.confidence === "high";
      return (
        <>
          {automaticallyAvoided ? (
            <span
              className="inline-flex h-8 items-center gap-1 px-2 text-red-600 text-sm dark:text-red-400"
              title="该服务端点已自动规避"
            >
              <ShieldCheckIcon className="size-3.5" /> 已自动规避
            </span>
          ) : (
            <Button
              variant="ghost"
              size="sm"
              className="gap-1 px-2 text-amber-700 hover:text-amber-800 dark:text-amber-300"
              onClick={() => setIsolateRisk(risk)}
              title="确认隔离该服务端点"
            >
              <ShieldAlertIcon className="size-3.5" /> 已规避
            </Button>
          )}
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={() => void resolveTargetHoneypot(risk)}
            aria-label={`解除服务 ${endpointLabel} 的自动规避`}
            title="解除自动规避"
          >
            <ShieldCheckIcon className="text-amber-600 dark:text-amber-400" />
          </Button>
        </>
      );
    }
    return (
      <div className="inline-flex items-center gap-1">
        {honeypotLLMAssessmentLabel(risk) && (
          <Tooltip>
            <TooltipTrigger asChild>
              <Badge variant="outline" className="max-w-36 truncate font-normal text-[10px]">
                {honeypotLLMAssessmentLabel(risk)}
              </Badge>
            </TooltipTrigger>
            <TooltipContent className="max-w-sm whitespace-pre-line">{honeypotLLMAssessmentDetail(risk)}</TooltipContent>
          </Tooltip>
        )}
        {risk.llm_assessment_retryable && (
          <Button
            variant="ghost"
            size="sm"
            className="gap-1 px-2 text-muted-foreground"
            disabled={retryingRiskID === risk.id}
            onClick={() => void retryTargetHoneypotLLMAssessment(risk)}
            title="按当前 LLM 研判规则重新提交"
          >
            {retryingRiskID === risk.id ? <Spinner data-icon="inline-start" /> : null}
            重新研判
          </Button>
        )}
        <Button
          variant="ghost"
          size="sm"
          className="gap-1 px-2 text-amber-700 hover:text-amber-800 dark:text-amber-300"
          onClick={() => setIsolateRisk(risk)}
          title="确认隔离该服务端点"
        >
          <ShieldAlertIcon className="size-3.5" /> 待复核
        </Button>
      </div>
    );
  }

  function assetHoneypotActions(asset: Asset) {
    const endpoint = endpointForAsset(asset);
    return endpoint ? targetHoneypotActions(asset, endpoint.port, endpoint.scheme) : null;
  }

  function addEvidence(item: CyberspaceTaskEvidence) {
    setSelectedEvidence((ids) =>
      ids.includes(item.id) || ids.length >= maxSelectedEvidence ? ids : [...ids, item.id],
    );
  }

  const commonCardProps = { loaded, onPage: setPage, onSize: setSize, page, size, total };
  const totalAll = TABS.reduce((sum, item) => sum + (counts[item.key] ?? 0), 0);

  const searchBox = (
    <AssetDslSearch
      query={query}
      onChange={setQuery}
      loading={loading}
      error={dslError}
      count={dslMode ? total : undefined}
    />
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="font-medium text-sm">测试资产</h2>
          <p className="text-muted-foreground text-xs">当前任务共关联 {totalAll} 项资产</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => setCandidatesOpen(true)}>
            搜索候选
          </Button>
          <Button size="sm" variant="outline" onClick={() => setEvidenceOpen(true)}>
            <ClipboardListIcon data-icon="inline-start" />
            证据研判
          </Button>
          <Button size="sm" onClick={() => setAddOpen(true)}>
            <PlusIcon data-icon="inline-start" />
            新增测试资产
          </Button>
        </div>
      </div>

      <Tabs
        value={tab}
        onValueChange={(value) => setTab(value as NewAssetType)}
        className="flex min-h-0 flex-1 flex-col gap-2"
      >
        <div className="overflow-x-auto overflow-y-hidden">
          <TabsList className="w-max">
            {TABS.map((item) => (
              <TabsTrigger key={item.key} value={item.key}>
                <item.icon data-icon="inline-start" />
                {item.label}
                <span className="text-muted-foreground tabular-nums">{counts[item.key] ?? 0}</span>
              </TabsTrigger>
            ))}
          </TabsList>
        </div>

        {searchBox}

        <TabsContent value="root_domain" className="mt-0 flex min-h-0 flex-1 flex-col">
          <AssetCard cols={["域名", "ICP 备案", "来源", "操作"]} {...commonCardProps}>
            {rows.map((asset) => (
              <TableRow key={asset.id}>
                <TableCell className="font-medium font-mono text-xs">{asset.domain}</TableCell>
                <TableCell className="text-xs">{asset.icp || "—"}</TableCell>
                <TableCell>
                  <SourceCell asset={asset} />
                </TableCell>
                <TableCell className="w-20">{observationActions(asset)}</TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        <TabsContent value="ip" className="mt-0 flex min-h-0 flex-1 flex-col">
          <AssetCard cols={["IP", "C段", "绑定域名", "开放端口", "来源", "操作"]} {...commonCardProps}>
            {rows.map((asset) => (
              <TableRow key={asset.id}>
                <TableCell className="font-medium font-mono text-xs">{asset.ip}</TableCell>
                <TableCell className="font-mono text-xs">{asset.c_segment || "—"}</TableCell>
                <TableCell>
                  <Chips items={asset.bound_domains ?? []} mono />
                </TableCell>
                <TableCell>
                  <div className="flex flex-wrap gap-1">
                    {(asset.open_ports ?? []).map((item) => {
                      const scheme = inferredPortScheme(item.service);
                      const otherSchemes = targetHoneypots.filter(
                        (risk) => risk.asset_id === asset.id && risk.port === item.port && risk.scheme !== "unknown" && risk.scheme !== scheme && risk.status !== "resolved",
                      );
                      return (
                        <div key={`${item.port}-${item.service ?? ""}`} className="inline-flex items-center rounded-md border px-1">
                          <span className="px-1 font-mono text-xs">
                            {item.service ? `${item.port}/${item.service}` : item.port}
                          </span>
                          {otherSchemes.map((risk) => targetHoneypotActions(asset, item.port, risk.scheme as HoneypotScheme))}
                          {targetHoneypotActions(asset, item.port, scheme)}
                        </div>
                      );
                    })}
                    {(asset.open_ports ?? []).length === 0 && <span className="text-muted-foreground text-xs">—</span>}
                  </div>
                </TableCell>
                <TableCell>
                  <SourceCell asset={asset} />
                </TableCell>
                <TableCell className="w-20">{observationActions(asset)}</TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        <TabsContent value="subdomain" className="mt-0 flex min-h-0 flex-1 flex-col">
          <AssetCard cols={["域名", "根域名", "解析类型", "解析值", "来源", "操作"]} {...commonCardProps}>
            {rows.map((asset) => (
              <TableRow key={asset.id}>
                <TableCell className="font-medium font-mono text-xs">{asset.domain}</TableCell>
                <TableCell className="font-mono text-xs">{asset.root_domain || "—"}</TableCell>
                <TableCell className="text-xs">{asset.record_type || "—"}</TableCell>
                <TableCell className="max-w-xs truncate font-mono text-xs">
                  {(Array.isArray(asset.record_value) ? asset.record_value.join(", ") : asset.record_value) || "—"}
                </TableCell>
                <TableCell>
                  <SourceCell asset={asset} />
                </TableCell>
                <TableCell className="w-20">{observationActions(asset)}</TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        <TabsContent value="app" className="mt-0 flex min-h-0 flex-1 flex-col">
          <AssetCard cols={["应用", "地址", "分类", "标题", "指纹", "来源", "操作"]} {...commonCardProps}>
            {rows.map((asset) => (
              <TableRow key={asset.id}>
                <TableCell className="max-w-48 truncate font-medium text-xs">{asset.app_name || "—"}</TableCell>
                <TableCell className="max-w-xs truncate font-mono text-xs" title={asset.url}>
                  {asset.url || "—"}
                </TableCell>
                <TableCell className="text-xs">{asset.category || "—"}</TableCell>
                <TableCell className="max-w-48 truncate text-xs">{asset.page_title || "—"}</TableCell>
                <TableCell>
                  <Chips items={asset.technologies ?? []} />
                </TableCell>
                <TableCell>
                  <SourceCell asset={asset} />
                </TableCell>
                <TableCell className="w-28">
                  <div className="flex w-max items-center">
                    {assetHoneypotActions(asset)}
                    {removeButton(asset)}
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        <TabsContent value="service" className="mt-0 flex min-h-0 flex-1 flex-col">
          <AssetCard
            cols={["地址 / 服务", "状态码", "标题", "响应长度", "指纹", "认证", "来源", "操作"]}
            {...commonCardProps}
          >
            {rows.map((asset) => {
              const isHttp = asset.service_type === "http";
              const address = isHttp
                ? asset.url || ""
                : asset.service_name || [asset.ip || asset.domain, asset.port].filter(Boolean).join(":");
              return (
                <TableRow key={asset.id}>
                  <TableCell className="max-w-xs truncate font-mono text-xs" title={address}>
                    {address || "—"}
                  </TableCell>
                  <TableCell>
                    {asset.status_code != null ? (
                      <span
                        className={cn("font-mono font-semibold text-xs tabular-nums", statusTone(asset.status_code))}
                      >
                        {asset.status_code}
                      </span>
                    ) : (
                      "—"
                    )}
                  </TableCell>
                  <TableCell className="max-w-48 truncate text-xs">{asset.page_title || "—"}</TableCell>
                  <TableCell className="text-xs tabular-nums">{fmtBytes(asset.content_length)}</TableCell>
                  <TableCell>
                    <Chips items={asset.technologies ?? []} />
                  </TableCell>
                  <TableCell>
                    {(asset.auth ?? []).length === 0 ? (
                      <span className="text-muted-foreground text-xs">—</span>
                    ) : (
                      (asset.auth ?? []).map((authItem) => {
                        const item = authItem as Record<string, string>;
                        return (
                          <span
                            key={`${asset.id}-${item.type ?? ""}-${item.username ?? ""}-${JSON.stringify(item)}`}
                            className="inline-flex items-center gap-1 text-[11px]"
                          >
                            <KeyRoundIcon className="size-3 text-muted-foreground" />
                            <span className="font-mono">{item.type || item.username || "认证"}</span>
                          </span>
                        );
                      })
                    )}
                  </TableCell>
                  <TableCell>
                    <SourceCell asset={asset} />
                  </TableCell>
                  <TableCell className="w-28">
                    <div className="flex w-max items-center">
                      {assetHoneypotActions(asset)}
                      {removeButton(asset)}
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </AssetCard>
        </TabsContent>

        <TabsContent value="endpoint" className="mt-0 flex min-h-0 flex-1 flex-col">
          <AssetCard cols={["方法", "完整地址", "参数", "来源", "操作"]} {...commonCardProps}>
            {rows.map((asset) => (
              <TableRow key={asset.id}>
                <TableCell className="w-16">
                  <MethodBadge method={asset.method || ""} />
                </TableCell>
                <TableCell className="max-w-sm truncate font-mono text-xs" title={asset.url}>
                  {asset.url || "—"}
                </TableCell>
                <TableCell>
                  <Chips
                    items={(asset.params ?? []).map((param) => {
                      const item = param as Record<string, string>;
                      return item.name ? `${item.name}(${item.location || item.in || "?"})` : "?";
                    })}
                    mono
                  />
                </TableCell>
                <TableCell>
                  <SourceCell asset={asset} />
                </TableCell>
                <TableCell className="w-28">
                  <div className="flex w-max items-center">
                    {assetHoneypotActions(asset)}
                    {removeButton(asset)}
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>
      </Tabs>

      <Sheet open={Boolean(riskTarget)} onOpenChange={(open) => !open && !riskSaving && setRiskTarget(null)}>
        <SheetContent className="w-full sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>登记疑似蜜罐服务端点</SheetTitle>
            <SheetDescription className="[overflow-wrap:anywhere]">
              {riskTarget
                ? `为“${honeypotAssetLabel(riskTarget.asset)} · ${riskTarget.port}/${riskScheme}”登记线索。普通线索只标记为可疑；选择“操作员复核”才会规避该服务端点。`
                : "登记固定分类线索。"}
            </SheetDescription>
          </SheetHeader>
          <div className="flex flex-1 flex-col gap-5 px-4">
            <div className="flex flex-col gap-2 font-medium text-sm">
              <span>服务协议</span>
              <Select value={riskScheme} onValueChange={(value) => setRiskScheme(value as HoneypotScheme)}>
                <SelectTrigger aria-label="服务协议">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="http">HTTP</SelectItem>
                  <SelectItem value="https">HTTPS</SelectItem>
                  <SelectItem value="tcp">TCP</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-2 font-medium text-sm">
              <span>信号类别</span>
              <Select
                value={riskSignal}
                onValueChange={(value) => setRiskSignal(value as TaskTargetHoneypot["signal"])}
              >
                <SelectTrigger aria-label="信号类别">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="operator_review">操作员复核</SelectItem>
                  <SelectItem value="deception_fingerprint">诱饵指纹</SelectItem>
                  <SelectItem value="interaction_trap">交互陷阱</SelectItem>
                  <SelectItem value="malicious_file_delivery">恶意文件投递</SelectItem>
                  <SelectItem value="inconsistent_service">服务行为不一致</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-2 font-medium text-sm">
              <span>置信度</span>
              <Select
                value={riskConfidence}
                onValueChange={(value) => setRiskConfidence(value as TaskTargetHoneypot["confidence"])}
              >
                <SelectTrigger aria-label="置信度">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="low">低</SelectItem>
                  <SelectItem value="medium">中</SelectItem>
                  <SelectItem value="high">高</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <p className="text-muted-foreground text-xs">
              端口：{riskTarget?.port ?? "—"}。非 HTTP 服务的展示协议来自已记录的服务指纹；执行拦截仍使用 TCP 传输层规则。
            </p>
          </div>
          <SheetFooter>
            <Button variant="outline" onClick={() => setRiskTarget(null)} disabled={riskSaving}>
              取消
            </Button>
            <Button onClick={() => void reportTargetHoneypot()} disabled={riskSaving || !riskTarget}>
              {riskSaving ? <Spinner data-icon="inline-start" /> : <ShieldAlertIcon data-icon="inline-start" />}
              {reportTargetHoneypotLabel}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <AddTaskAssetsSheet onAttached={refresh} onOpenChange={setAddOpen} open={addOpen} taskId={taskId} />
      {previewAsset && (
        <CyberspaceObservationPreview
          key={`${taskId}:${previewAsset.id}`}
          assetId={previewAsset.id}
          initialCertificateMode={previewAsset.certificate}
          isIP={previewAsset.isIP}
          onClose={() => setPreviewAsset(null)}
          onEvidenceAdded={addEvidence}
          onOpenEvidence={() => {
            setPreviewAsset(null);
            setEvidenceOpen(true);
          }}
          taskId={taskId}
        />
      )}
      {candidatesOpen && (
        <CyberspaceCandidates key={taskId} taskId={taskId} onClose={() => setCandidatesOpen(false)} />
      )}
      {evidenceOpen && (
        <CyberspaceEvidenceReview
          taskId={taskId}
          selectedIDs={selectedEvidence}
          onSelectionChange={setSelectedEvidence}
          onClose={() => setEvidenceOpen(false)}
          onOpenAsset={(item) => {
            setEvidenceOpen(false);
            setPreviewAsset({
              id: item.asset_id,
              isIP: item.kind !== "domain",
              certificate: item.kind === "certificate",
            });
          }}
        />
      )}

      <AlertDialog open={Boolean(removeTarget)} onOpenChange={(open) => !open && !removing && setRemoveTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>移出当前任务？</AlertDialogTitle>
            <AlertDialogDescription className="[overflow-wrap:anywhere]">
              {removeTarget ? `将“${assetLabel(removeTarget)}”从当前任务的测试资产中移出。` : ""}
              全局资产、关联流量和历史黑板锚点会继续保留。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={removing}>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={removing}
              onClick={(event) => {
                event.preventDefault();
                void remove();
              }}
            >
              {removing ? <Spinner data-icon="inline-start" /> : <Trash2Icon data-icon="inline-start" />}
              {removing ? "移出中" : "确认移出"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={Boolean(isolateRisk)} onOpenChange={(open) => !open && !isolating && setIsolateRisk(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>确认隔离疑似蜜罐服务端点？</AlertDialogTitle>
            <AlertDialogDescription>
              确认后只会拦截该服务端点，不会停止整条 Intent，也不会影响该主机的其他端口和当前任务中的其他目标。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={isolating}>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={isolating}
              onClick={(event) => {
                event.preventDefault();
                void isolateTargetHoneypot();
              }}
            >
              {isolating ? <Spinner data-icon="inline-start" /> : <ShieldAlertIcon data-icon="inline-start" />}
              {isolating ? "隔离中" : "确认隔离"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

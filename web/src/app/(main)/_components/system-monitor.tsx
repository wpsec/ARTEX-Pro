import { BoxIcon, CpuIcon, HardDriveIcon, MemoryStickIcon } from "lucide-react";
import * as React from "react";

import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import type { SystemMonitorSample } from "@/lib/types";

function formatBytes(bytes: number) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(4, Math.floor(Math.log10(Math.max(1, bytes)) / 3));
  return { value: (bytes / 1000 ** index).toFixed(index === 0 ? 0 : 1), unit: units[index] };
}

function capacity(used: number, total: number) {
  const occupied = formatBytes(used);
  const limit = formatBytes(total);
  const occupiedUnit = occupied.unit === limit.unit ? "" : ` ${occupied.unit}`;
  return `${occupied.value}${occupiedUnit} / ${limit.value} ${limit.unit}`;
}

export function SystemMonitor() {
  const [sample, setSample] = React.useState<SystemMonitorSample | null>(null);
  const [refreshFailed, setRefreshFailed] = React.useState(false);

  React.useEffect(() => {
    let mounted = true;
    let pending: AbortController | null = null;
    const load = async () => {
      if (pending) return;
      const request = new AbortController();
      pending = request;
      const timeout = window.setTimeout(() => request.abort(), 8000);
      try {
        const next = await api.systemMonitor(request.signal);
        if (mounted) {
          setSample(next);
          setRefreshFailed(false);
        }
      } catch {
        if (mounted) setRefreshFailed(true);
      } finally {
        window.clearTimeout(timeout);
        pending = null;
      }
    };
    void load();
    const timer = window.setInterval(load, 5000);
    return () => {
      mounted = false;
      window.clearInterval(timer);
      pending?.abort();
    };
  }, []);

  const cpu = sample?.cpu_percent;
  const memory = sample?.memory;
  const workspace = sample?.workspace;
  const sandboxes = sample?.sandbox_count;
  const metrics = [
    { label: "CPU", value: cpu == null ? "—" : `${cpu.toFixed(0)}%`, hint: "运行环境的 CPU 使用率", Icon: CpuIcon },
    {
      label: "内存",
      value: memory ? capacity(memory.used, memory.total) : "—",
      hint: "ARTEX 运行环境的内存已用量与总量",
      Icon: MemoryStickIcon,
    },
    {
      label: "工作区磁盘",
      value: workspace ? capacity(workspace.used, workspace.total) : "—",
      hint: "所有任务共用的工作区所在文件系统，显示已用量与总容量",
      Icon: HardDriveIcon,
    },
    { label: "沙箱", value: sandboxes ?? "—", hint: "当前实例所有任务的活动沙箱总数", Icon: BoxIcon },
  ];

  const values = metrics.map(({ label, value, hint, Icon }) => (
    <Tooltip key={label}>
      <TooltipTrigger asChild>
        <span className="inline-flex items-center gap-1 whitespace-nowrap text-muted-foreground">
          <Icon className="size-3.5" aria-hidden="true" />
          {label} <span className="font-medium text-foreground tabular-nums">{value}</span>
        </span>
      </TooltipTrigger>
      <TooltipContent>{hint}</TooltipContent>
    </Tooltip>
  ));
  let status = "";
  if (refreshFailed) status = sample ? "更新延迟" : "采样暂不可用";
  else if (!sample) status = "采集中";
  const sampleStatus = status && <span className="whitespace-nowrap text-muted-foreground">{status}</span>;

  return (
    <>
      <fieldset className="hidden items-center gap-3 text-xs min-[1450px]:flex">
        <legend className="sr-only">系统监控</legend>
        {values}
        {sampleStatus}
      </fieldset>
      <Popover>
        <PopoverTrigger asChild>
          <Button type="button" variant="ghost" size="icon-sm" aria-label="系统监控" className="min-[1450px]:hidden">
            <CpuIcon aria-hidden="true" />
          </Button>
        </PopoverTrigger>
        <PopoverContent align="end" aria-label="系统监控" className="grid w-auto gap-3 text-xs min-[1450px]:hidden">
          {values}
          {sampleStatus}
        </PopoverContent>
      </Popover>
    </>
  );
}

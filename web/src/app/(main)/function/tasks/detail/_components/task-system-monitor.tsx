import { BoxIcon, CpuIcon, HardDriveIcon, MemoryStickIcon } from "lucide-react";
import * as React from "react";

import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import type { SystemMonitorSample } from "@/lib/types";
import { cn } from "@/lib/utils";

function gibibytes(bytes: number) {
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

export function TaskSystemMonitor({ className }: { className?: string }) {
  const [sample, setSample] = React.useState<SystemMonitorSample | null>(null);

  React.useEffect(() => {
    let mounted = true;
    let pending = false;
    const load = async () => {
      if (pending) return;
      pending = true;
      try {
        const next = await api.systemMonitor();
        if (mounted) setSample(next);
      } catch {
        if (mounted) setSample(null);
      } finally {
        pending = false;
      }
    };
    void load();
    const timer = window.setInterval(load, 5000);
    return () => {
      mounted = false;
      window.clearInterval(timer);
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
      value: memory ? gibibytes(memory.used) : "—",
      hint: memory ? `运行环境内存 ${gibibytes(memory.used)} / ${gibibytes(memory.total)}` : "运行环境内存暂不可用",
      Icon: MemoryStickIcon,
    },
    {
      label: "工作区",
      value: workspace && workspace.total > 0 ? `${Math.round((workspace.used * 100) / workspace.total)}%` : "—",
      hint: workspace
        ? `工作区所在磁盘已用 ${gibibytes(workspace.used)} / ${gibibytes(workspace.total)}`
        : "工作区存储暂不可用",
      Icon: HardDriveIcon,
    },
    { label: "沙箱", value: sandboxes ?? "—", hint: "系统当前活动的任务级沙箱数量", Icon: BoxIcon },
  ];

  return (
    <fieldset className={cn("flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-xs", className)}>
      <legend className="sr-only">系统监控</legend>
      {metrics.map(({ label, value, hint, Icon }) => (
        <Tooltip key={label}>
          <TooltipTrigger asChild>
            <span className="inline-flex items-center gap-1 whitespace-nowrap text-muted-foreground">
              <Icon className="size-3.5" aria-hidden="true" />
              {label} <span className="font-medium text-foreground tabular-nums">{value}</span>
            </span>
          </TooltipTrigger>
          <TooltipContent>{hint}</TooltipContent>
        </Tooltip>
      ))}
    </fieldset>
  );
}

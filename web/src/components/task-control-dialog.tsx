import type { ReactElement } from "react";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";

export function TaskControlDialog({
  trigger,
  onConfirm,
  action,
  count = 1,
}: {
  trigger: ReactElement;
  onConfirm: () => void;
  action: "pause" | "stop";
  count?: number;
}) {
  const stopping = action === "stop";
  let title = stopping ? "停止任务？" : "暂停任务？";
  if (!stopping && count > 1) title = `暂停 ${count} 个任务？`;
  const description = stopping
    ? "停止会结束任务、取消正在进行的会话和未完成的报告，并释放关联沙箱。已保存的结果仍可查看，任务停止后无法恢复。"
    : "暂停会中断正在进行的主 Agent 会话和 Worker 执行。暂停后仍可查看历史记录和发起只读问答，继续任务后才能恢复执行。";
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>取消</AlertDialogCancel>
          <AlertDialogAction onClick={onConfirm} variant={stopping ? "destructive" : "default"}>
            {stopping ? "确认停止" : "确认暂停"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

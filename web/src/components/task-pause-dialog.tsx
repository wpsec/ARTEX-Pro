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

export function TaskPauseDialog({
  trigger,
  onConfirm,
  count = 1,
}: {
  trigger: ReactElement;
  onConfirm: () => void;
  count?: number;
}) {
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{count === 1 ? "暂停任务？" : `暂停 ${count} 个任务？`}</AlertDialogTitle>
          <AlertDialogDescription>
            暂停会中断正在进行的主 Agent 会话和 Worker 执行。暂停后仍可查看历史记录和发起只读问答，继续任务后才能恢复执行。
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>取消</AlertDialogCancel>
          <AlertDialogAction onClick={onConfirm}>确认暂停</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

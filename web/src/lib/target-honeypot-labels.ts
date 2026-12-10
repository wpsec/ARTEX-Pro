import type { TaskTargetHoneypot } from "./types";

export const TARGET_HONEYPOT_SIGNAL_LABELS: Record<TaskTargetHoneypot["signal"], string> = {
  operator_review: "操作员复核",
  deception_fingerprint: "诱饵指纹",
  interaction_trap: "交互陷阱",
  malicious_file_delivery: "恶意文件投递",
  inconsistent_service: "服务行为不一致",
  corroborated_behavior: "独立行为证据已收敛",
  service_observation: "普通服务观察",
};

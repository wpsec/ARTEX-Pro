import { expect, test } from "@playwright/test";

import { authCookieName } from "../src/lib/auth-cookie";
import { randomUUID } from "node:crypto";

test.beforeEach(async ({ context, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");

  const token = randomUUID();
  await context.addCookies([{ name: authCookieName(new URL(baseURL).port), value: token, url: baseURL }]);
  await context.addInitScript((value) => localStorage.setItem("artex_token", value), token);
});

test("task overview archives isolation and false-positive actions with a recovery path", async ({ page }) => {
  const writes: string[] = [];
  const requestedViews: string[] = [];
  const requestedFilters: string[] = [];
  const securityEventSizes: Array<string | null> = [];
  const honeypotSizes: Array<string | null> = [];
  const requestedSummaries: Array<string | null> = [];
  const fillerRisks = Array.from({ length: 5 }, (_, index) => ({
    id: 300 + index,
    task_id: 42,
    asset_id: 100 + index,
    asset_label: `填充服务${index}`,
    port: 8000 + index,
    scheme: "http" as const,
    source: "detector" as const,
    signal: "interaction_trap" as const,
    confidence: "medium" as const,
    status: "avoided" as const,
    verified: true,
    created_at: "2026-12-07T00:00:00Z",
    updated_at: "2026-12-07T00:00:00Z",
  }));
  let risk = {
    id: 201,
    task_id: 42,
    asset_id: 88,
    asset_label: "合成服务",
    port: 9443,
    scheme: "http" as const,
    source: "operator" as const,
    signal: "operator_review" as const,
    confidence: "high" as const,
    status: "suspected" as "suspected" | "isolated" | "resolved",
    verified: false,
    created_at: "2026-12-07T00:00:00Z",
    updated_at: "2026-12-07T00:00:00Z",
  };

  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    let response: unknown = {};

    if (url.pathname === "/api/tasks/42") {
      response = {
        id: "42",
        name: "合成任务",
        description: "蜜罐线索 UI 功能测试",
        goal: "验证隔离、误报处置及恢复流程",
        status: "done",
        created_at: "2026-12-07T00:00:00Z",
        paused: false,
        queued: false,
        honeypot_avoidance_enabled: true,
      };
    } else if (url.pathname === "/api/stats") {
      response = {};
    } else if (url.pathname === "/api/exploration/intents" || url.pathname === "/api/exploration/findings") {
      response = [];
    } else if (url.pathname === "/api/tasks/42/security-events") {
      const size = url.searchParams.get("size");
      securityEventSizes.push(size);
      response = { events: [], page: 0, size: Number(size), total: 0 };
    } else if (url.pathname === "/api/tasks/42/target-honeypots" && request.method() === "GET") {
      const view = url.searchParams.get("view");
      const filter = url.searchParams.get("filter");
      if (filter) requestedFilters.push(filter);
      else requestedViews.push(view ?? "missing");
      const handled = risk.status === "isolated" || risk.status === "resolved";
      const pageIndex = Number(url.searchParams.get("page") ?? "0");
      const requestedSize = url.searchParams.get("size");
      honeypotSizes.push(requestedSize);
      requestedSummaries.push(url.searchParams.get("include_summary"));
      const size = Number(requestedSize ?? "25");
      let viewItems = [...fillerRisks, risk];
      if (view === "active" && handled) viewItems = fillerRisks;
      if (view === "handled") viewItems = handled ? [risk] : [];
      if (filter === "suspicious") viewItems = !handled ? [risk] : [];
      response = {
        enabled: true,
        honeypot_avoidance_enabled: true,
        items: viewItems.slice(pageIndex * size, (pageIndex + 1) * size).map((item) =>
          item.id === risk.id && item.status === "suspected" && writes.length === 0
            ? { ...item, review_audit: { verdict: "inconclusive", verification_intent_id: 19, reviewed_at: "2026-12-07T00:00:01Z" } }
            : item,
        ),
        page: pageIndex,
        size,
        total: viewItems.length,
        total_all: fillerRisks.length + 1,
        endpoint_summary: {
          observed: 6,
          candidates: 0,
          suspicious: handled ? 0 : 1,
          pending: 0,
          inconclusive: !handled && writes.length === 0 ? 1 : 0,
          confirmed: 5,
          avoided: 5,
          isolated: Number(risk.status === "isolated"),
          resolved: Number(risk.status === "resolved"),
          unmapped_records: 0,
        },
        token_usage: [{ group: "verification", input_tokens: 20, output_tokens: 4, cache_read_tokens: 8, cache_write_tokens: 0 }],
      };
    } else if (url.pathname === "/api/tasks/42/target-honeypots/201/isolate" && request.method() === "POST") {
      writes.push("isolate");
      risk = { ...risk, status: "isolated", verified: true, updated_at: "2026-12-07T00:01:00Z" };
      response = { risk, blocked_intents: [], stopping_intents: [] };
    } else if (url.pathname === "/api/tasks/42/target-honeypots/201/restore" && request.method() === "POST") {
      writes.push("restore");
      risk = { ...risk, status: "suspected", verified: false, updated_at: "2026-12-07T00:02:00Z" };
      response = risk;
    } else if (url.pathname === "/api/tasks/42/target-honeypots/201/resolve" && request.method() === "POST") {
      writes.push("resolve");
      risk = { ...risk, status: "resolved", updated_at: "2026-12-07T00:03:00Z" };
      response = risk;
    } else if (url.pathname === "/api/tasks/42/coverage") {
      response = { enabled: false, scope_rows: 0, denominator: 0, tested: 0, pct: null, by_type: [] };
    } else if (url.pathname === "/api/tasks/42/scope") {
      response = { scope: [] };
    } else if (url.pathname === "/api/llm/records/by-model") {
      response = { models: [] };
    } else if (url.pathname === "/api/tasks/42/goals") {
      response = { goals: [] };
    } else if (url.pathname === "/api/tasks/42/constraints") {
      response = { constraints: [] };
    } else if (url.pathname === "/api/tasks/42/intercept-rules") {
      response = { rules: [] };
    }

    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(response),
    });
  });

  await page.goto("/function/tasks/detail?id=42");
  await page.getByRole("tab", { name: "总览" }).click();
  await expect(page.getByText("蜜罐识别与规避", { exact: false })).toBeVisible();
  await expect(page.getByText("第 1/2 页，共 6 条")).toBeVisible();
  await expect(page.getByRole("button", { name: "疑似蜜罐 1", exact: true })).toBeVisible();
  await expect(page.getByText("核验子 Agent", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: /合成服务:9443/ })).toBeHidden();

  const suspiciousFilter = page.getByRole("button", { name: "疑似蜜罐 1", exact: true });
  await suspiciousFilter.click();
  await expect(suspiciousFilter).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("link", { name: /合成服务:9443/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /填充服务0/ })).toBeHidden();
  await suspiciousFilter.click();
  await expect(suspiciousFilter).toHaveAttribute("aria-pressed", "false");
  await expect(page.getByText("第 1/2 页，共 6 条")).toBeVisible();
  expect(requestedFilters).toContain("suspicious");

  await page.getByRole("button", { name: "下一页", exact: true }).click();
  await expect(page.getByRole("link", { name: /合成服务:9443/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "疑似蜜罐 1", exact: true })).toBeVisible();
  await expect(page.getByText("疑似蜜罐 · 证据不足", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "核验意图 #19" })).toBeVisible();

  await page.getByRole("button", { name: "确认隔离端点" }).click();
  const isolateDialog = page.getByRole("alertdialog");
  await expect(isolateDialog.getByText("确认隔离该服务端点？")).toBeVisible();
  await isolateDialog.getByRole("button", { name: "确认隔离", exact: true }).click();
  await expect(page.getByRole("button", { name: "已处置记录", pressed: true })).toBeVisible();
  await expect(page.getByRole("link", { name: /合成服务:9443/ })).toBeVisible();
  expect(writes).toEqual(["isolate"]);

  await expect(page.getByText("已证实并隔离", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "撤销隔离", exact: true }).click();
  const restoreDialog = page.getByRole("alertdialog");
  await expect(restoreDialog.getByText("撤销隔离并恢复复核？")).toBeVisible();
  await restoreDialog.getByRole("button", { name: "撤销隔离", exact: true }).click();
  await expect(page.getByRole("button", { name: "当前线索", pressed: true })).toBeVisible();
  await page.getByRole("button", { name: "下一页", exact: true }).click();
  await expect(page.getByRole("link", { name: /合成服务:9443/ })).toBeVisible();
  expect(writes).toEqual(["isolate", "restore"]);

  await page.getByRole("button", { name: "标记为非蜜罐", exact: true }).click();
  const resolveDialog = page.getByRole("alertdialog");
  await expect(resolveDialog.getByText("确认标记为非蜜罐？")).toBeVisible();
  await resolveDialog.getByRole("button", { name: "确认标记为非蜜罐", exact: true }).click();
  await expect(page.getByRole("button", { name: "已处置记录", pressed: true })).toBeVisible();
  await expect(page.getByRole("link", { name: /合成服务:9443/ })).toBeVisible();
  await expect(page.getByText("已解除", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "恢复待复核", exact: true }).click();
  const reviewDialog = page.getByRole("alertdialog");
  await expect(reviewDialog.getByText("恢复为待复核？")).toBeVisible();
  await reviewDialog.getByRole("button", { name: "恢复待复核", exact: true }).click();
  await expect(page.getByRole("button", { name: "当前线索", pressed: true })).toBeVisible();
  await page.getByRole("button", { name: "下一页", exact: true }).click();
  await expect(page.getByRole("link", { name: /合成服务:9443/ })).toBeVisible();
  expect(writes).toEqual(["isolate", "restore", "resolve", "restore"]);
  expect(requestedViews).toContain("active");
  expect(requestedViews).toContain("handled");
  expect(requestedViews).not.toContain("missing");
  expect(new Set(securityEventSizes)).toEqual(new Set(["5"]));
  expect(new Set(honeypotSizes)).toEqual(new Set(["5"]));
  expect(new Set(requestedSummaries)).toEqual(new Set(["1"]));
});

test("overview evidence links still navigate after returning from a session", async ({ page }) => {
  await page.route("**/api/**", async (route) => {
    const url = new URL(route.request().url());
    let response: unknown = {};
    if (url.pathname === "/api/tasks/42") {
      response = {
        id: "42",
        name: "蜜罐复测",
        description: "复测任务",
        goal: "查看会话证据",
        status: "done",
        created_at: "2026-12-12T00:00:00Z",
        honeypot_avoidance_enabled: true,
      };
    } else if (url.pathname === "/api/tasks/42/security-events") {
      response = { events: [], page: 0, size: 5, total: 0 };
    } else if (url.pathname === "/api/tasks/42/target-honeypots") {
      response = {
        enabled: true,
        honeypot_avoidance_enabled: true,
        items: [
          {
            id: 201,
            task_id: 42,
            asset_id: 88,
            asset_label: "合成服务",
            port: 9443,
            scheme: "http",
            source: "worker",
            signal: "service_observation",
            confidence: "low",
            status: "suspected",
            verified: false,
            intent_id: 19,
            created_at: "2026-12-12T00:00:00Z",
            updated_at: "2026-12-12T00:00:00Z",
          },
        ],
        page: 0,
        size: 5,
        total: 1,
        total_all: 1,
        endpoint_summary: { observed: 1, candidates: 1, suspicious: 1 },
        token_usage: [],
      };
    } else if (url.pathname === "/api/tasks/42/coverage") {
      response = { enabled: false, scope_rows: 0, denominator: 0, tested: 0, pct: null, by_type: [] };
    } else if (url.pathname === "/api/tasks/42/scope") {
      response = { scope: [] };
    } else if (url.pathname === "/api/tasks/42/goals") {
      response = { goals: [] };
    } else if (url.pathname === "/api/tasks/42/constraints") {
      response = { constraints: [] };
    } else if (url.pathname === "/api/tasks/42/intercept-rules") {
      response = { rules: [] };
    } else if (url.pathname === "/api/llm/records/by-model") {
      response = { models: [] };
    } else if (url.pathname === "/api/exploration/intents" || url.pathname === "/api/exploration/findings") {
      response = [];
    } else if (url.pathname === "/api/stats") {
      response = {};
    }
    await route.fulfill({ json: response });
  });

  await page.goto("/function/tasks/detail?id=42&tab=overview");
  const evidenceLink = page.getByRole("link", { name: "查看关联意图 #19" });
  await expect(evidenceLink).toBeVisible();
  await evidenceLink.click();
  await expect(page).toHaveURL(/tab=sessions&intent=19/);
  await expect(page.getByRole("tab", { name: "会话" })).toHaveAttribute("data-state", "active");

  await page.getByRole("tab", { name: "总览" }).click();
  await expect(page).toHaveURL(/tab=overview/);
  await page.getByRole("link", { name: "查看关联意图 #19" }).click();
  await expect(page).toHaveURL(/tab=sessions&intent=19/);
  await expect(page.getByRole("tab", { name: "会话" })).toHaveAttribute("data-state", "active");
});

test("task details only offer Stop and release while the task has a Runner", async ({ page }) => {
  let runnerActive = false;
  let runnerReleased = false;
  const actions: string[] = [];
  await page.route("**/api/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/tasks/42/control") {
      actions.push(route.request().postDataJSON().action);
      runnerActive = false;
      runnerReleased = true;
    }
    const task = {
      id: "42",
      name: "已暂停的合成任务",
      status: runnerReleased ? "stopped" : "paused",
      paused: !runnerReleased,
      honeypot_avoidance_enabled: true,
      runner_active: runnerActive,
      runner_released: runnerReleased,
    };
    await route.fulfill({
      json: ["/api/tasks/42", "/api/tasks/42/control"].includes(path) ? task : {},
    });
  });

  await page.goto("/function/tasks/detail?id=42");
  await expect(page.getByRole("button", { name: "恢复", exact: true })).toBeVisible();
  const stop = page.getByRole("button", { name: "停止并释放", exact: true });
  await expect(stop).toBeHidden();

  runnerActive = true;
  await page.reload();
  await expect(stop).toBeVisible();
  await stop.click();
  const confirmation = page.getByRole("alertdialog", { name: "停止任务？" });
  await expect(confirmation).toBeVisible();
  expect(actions).toEqual([]);
  await confirmation.getByRole("button", { name: "确认停止", exact: true }).click();
  await expect(stop).toBeHidden();
  await expect(page.getByText("执行环境已释放", { exact: true })).toBeVisible();
  await expect(page.getByText("已停止", { exact: true })).toBeVisible();
  expect(actions).toEqual(["stop"]);
});

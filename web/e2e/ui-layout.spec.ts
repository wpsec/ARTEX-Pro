import { expect, test } from "@playwright/test";

import { authCookieName } from "../src/lib/auth-cookie";
import { randomUUID } from "node:crypto";

const longSkillName = `regression-skill-${"long-name-".repeat(16)}`;
const task = {
  id: "73",
  name: "CI layout task",
  description: "Task action layout regression",
  goal: "Check fixed operation column layout",
  status: "running",
  created_at: new Date().toISOString(),
  created_unix: Math.floor(Date.now() / 1000),
  goals_total: 0,
  goals_met: 0,
  findings: { critical: 0, high: 0, medium: 0, low: 0 },
  in_flight: 0,
};

test.beforeEach(async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");
  const token = randomUUID();
  const name = authCookieName(new URL(baseURL).port);
  await context.addCookies([{ name, value: token, url: baseURL }]);
  await context.addInitScript((value) => {
    localStorage.setItem("artex_token", value);
  }, token);

  await page.route("**/api/**", async (route) => {
    const { pathname } = new URL(route.request().url());
    let response: Record<string, unknown> = {};

    if (pathname === "/api/skills") {
      response = {
        skills: [
          {
            name: longSkillName,
            description: "Layout regression fixture",
            files: [],
            calls: 0,
            tasks: 0,
            usage_agents: [],
            mcps: [],
          },
        ],
      };
    } else if (pathname === "/api/skills/missing") {
      response = { missing: [] };
    } else if (pathname === "/api/tasks") {
      response = { tasks: [task], active: task.id };
    } else if (pathname === "/api/task-categories") {
      response = { categories: [] };
    } else if (pathname === "/api/agents") {
      response = { agents: [] };
    } else if (pathname === "/api/mcp/servers") {
      response = { servers: [] };
    }

    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(response),
    });
  });
});

test("layout preferences use Chinese labels and retain their selection", async ({ page }) => {
  await page.goto("/function/tasks");
  const preferencesButton = page.getByRole("button", { name: "界面偏好" });
  await preferencesButton.click();
  const preferences = page.getByRole("dialog").filter({ hasText: "自定义主题、字体和页面布局。" });
  await expect(preferences.getByRole("radio")).toHaveText([
    "浅色",
    "深色",
    "跟随系统",
    "居中",
    "全宽",
    "固定在顶部",
    "随页面滚动",
    "内嵌",
    "标准",
    "悬浮",
    "仅保留图标",
    "完全收起",
  ]);
  await preferences.getByRole("radio", { name: "居中" }).click();
  await page.reload();
  await preferencesButton.click();
  await expect(preferences.getByRole("radio", { name: "居中" })).toBeChecked();
});

test("task list removes the active star and stops a paused task", async ({ page }) => {
  let status = "paused";
  const actions: string[] = [];
  await page.route("**/api/tasks", (route) =>
    route.fulfill({ json: { tasks: [{ ...task, status, honeypot_avoidance_enabled: true }], active: task.id } }),
  );
  await page.route(`**/api/tasks/${task.id}/control`, async (route) => {
    actions.push(route.request().postDataJSON().action);
    status = "stopped";
    await route.fulfill({ json: { id: task.id, status, paused: false, queued: false } });
  });

  await page.goto("/function/tasks");
  const row = page.getByRole("row").filter({ hasText: task.name });
  await expect(row.locator(".lucide-star")).toHaveCount(0);
  const protection = row.getByRole("img", { name: "已启用沙箱隔离与蜜罐识别" });
  await expect(protection).toBeVisible();
  await protection.hover();
  await expect(page.getByRole("tooltip")).toContainText("已启用沙箱隔离与蜜罐识别");
  await row.getByRole("button", { name: `停止任务 #${task.id}` }).click();
  await expect(row.getByText("已停止", { exact: true })).toBeVisible();
  await expect(row.getByRole("button", { name: `停止任务 #${task.id}` })).toHaveCount(0);
  expect(actions).toEqual(["stop"]);
});

test("a storage failure has a visible manual archive retry", async ({ page }) => {
  let state = "archive_failed";
  let attempts = 0;
  await page.route("**/api/task-archives?*", (route) => route.fulfill({
    json: { items: [{
      id: 1, task_id: Number(task.id), task_name: task.name, task_description: task.description,
      state, phase: state === "archive_failed" ? "failed" : "queued", progress: 0,
      error: state === "archive_failed" ? "归档存储空间不足。释放磁盘空间后点击重试。" : "",
      original_status: "paused", original_size: 0, compressed_size: 0,
      data_counts: {}, warnings: [], source_task_ids: [], requested_at: task.created_at, updated_at: task.created_at,
    }], total: 1 },
  }));
  await page.route(`**/api/tasks/${task.id}/archive`, async (route) => {
    attempts++;
    state = "archive_queued";
    await route.fulfill({ json: { id: 1, task_id: Number(task.id), state } });
  });
  await page.goto("/function/tasks");
  await page.getByRole("tab", { name: "已归档", exact: true }).click();
  await expect(page.getByText("归档存储空间不足。释放磁盘空间后点击重试。", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "重试归档", exact: true }).click();
  await expect(page.getByText("等待归档", { exact: true }).last()).toBeVisible();
  expect(attempts).toBe(1);
});

test("asset tree shows the complete service address and marks unknown protocols", async ({ page }) => {
  const count = { self: 1, total: 1, critical: 0, high: 0, medium: 0, low: 0 };
  await page.route("**/api/exploration/findings/asset-tree?*", (route) => route.fulfill({
    json: { finding_total: 2, nodes: [
      { key: "a:1", kind: "ip", label: "192.0.2.10", ...count },
      { key: "a:2", parent: "a:1", kind: "service", label: "redis://192.0.2.10:6380", ...count },
      { key: "a:3", parent: "a:1", kind: "service", label: "192.0.2.10:5432", unknown_protocol: true, ...count },
    ] },
  }));
  await page.route(/\/api\/exploration\/findings\?/, (route) => route.fulfill({ json: { items: [], total: 0, page: 1, page_size: 20 } }));
  await page.route("**/api/exploration/findings/stats", (route) => route.fulfill({
    json: { total: 2, pending: 0, critical: 0, high: 0, medium: 0, low: 2, vulnclasses: [], tasks: [] },
  }));
  await page.goto("/function/findings");
  await page.getByRole("tab", { name: "按资产" }).click();
  await expect(page.getByText("redis://192.0.2.10:6380", { exact: true })).toBeVisible();
  await expect(page.getByText("192.0.2.10:5432（协议未知）", { exact: true })).toBeVisible();
});

test("long unused Skill names wrap inside the overview column", async ({ page }) => {
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));

  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto("/system/skills");

  const skillTag = page.getByRole("button", { name: longSkillName, exact: true }).last();
  await expect(skillTag).toBeVisible();

  const bounds = await skillTag.boundingBox();
  if (!bounds) throw new Error("Skill tag has no bounding box");
  expect(bounds.height).toBeGreaterThan(24);

  const textLayout = await skillTag
    .locator("span")
    .last()
    .evaluate((element) => ({
      overflowWrap: getComputedStyle(element).overflowWrap,
      scrollWidth: element.scrollWidth,
      clientWidth: element.clientWidth,
    }));
  expect(textLayout.overflowWrap).toBe("anywhere");
  expect(textLayout.scrollWidth).toBeLessThanOrEqual(textLayout.clientWidth + 1);
  expect(pageErrors).toEqual([]);
});

test("task operation controls remain within the sticky action column", async ({ page }) => {
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));

  await page.setViewportSize({ width: 734, height: 900 });
  await page.goto("/function/tasks");

  const row = page.getByRole("row", { name: /CI layout task/ });
  await expect(row).toBeVisible();
  const actionCell = row.getByRole("cell").last();
  const actionLinks = actionCell.locator("a, button");
  const tableContainer = row.locator('xpath=ancestor::div[@data-slot="table-container"]');
  await expect(tableContainer).toBeVisible();
  await expect(actionLinks).toHaveCount(7);
  await expect(actionCell.getByRole("button", { name: "暂停任务" })).toBeVisible();
  await expect(actionCell.getByRole("button", { name: `停止任务 #${task.id}` })).toBeVisible();

  const beforeScroll = await actionCell.boundingBox();
  if (!beforeScroll) throw new Error("Task action cell has no bounding box before scrolling");

  const scroll = await tableContainer.evaluate((element) => {
    const container = element as HTMLElement;
    const before = container.scrollLeft;
    container.scrollLeft = container.scrollWidth;
    return {
      before,
      after: container.scrollLeft,
      scrollWidth: container.scrollWidth,
      clientWidth: container.clientWidth,
    };
  });
  expect(scroll.scrollWidth).toBeGreaterThan(scroll.clientWidth);
  expect(scroll.after).toBeGreaterThan(scroll.before);

  await actionCell.hover();
  const hoverBackgroundAlpha = await actionCell.evaluate((cell) => {
    const canvas = document.createElement("canvas");
    const context = canvas.getContext("2d");
    if (!context) throw new Error("Canvas 2D context is unavailable");
    context.fillStyle = getComputedStyle(cell).backgroundColor;
    context.fillRect(0, 0, 1, 1);
    return context.getImageData(0, 0, 1, 1).data[3];
  });
  expect(hoverBackgroundAlpha).toBe(255);

  const afterScroll = await actionCell.boundingBox();
  if (!afterScroll) throw new Error("Task action cell has no bounding box after scrolling");
  expect(Math.abs(afterScroll.x + afterScroll.width - (beforeScroll.x + beforeScroll.width))).toBeLessThanOrEqual(1);

  const layout = await actionCell.evaluate((cell) => {
    const cellBounds = cell.getBoundingClientRect();
    const actions = Array.from(cell.querySelectorAll("a, button"), (action) => {
      const bounds = action.getBoundingClientRect();
      return { left: bounds.left, right: bounds.right };
    });
    return { cellLeft: cellBounds.left, cellRight: cellBounds.right, viewportWidth: innerWidth, actions };
  });

  for (const action of layout.actions) {
    expect(action.left).toBeGreaterThanOrEqual(layout.cellLeft - 1);
    expect(action.right).toBeLessThanOrEqual(layout.cellRight + 1);
    expect(action.left).toBeGreaterThanOrEqual(0);
    expect(action.right).toBeLessThanOrEqual(layout.viewportWidth + 1);
  }
  expect(pageErrors).toEqual([]);
});

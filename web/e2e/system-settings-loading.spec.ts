import { expect, test } from "@playwright/test";

import { authCookieName } from "../src/lib/auth-cookie";
import { randomUUID } from "node:crypto";

test.beforeEach(async ({ context, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");

  const token = randomUUID();
  await context.addCookies([{ name: authCookieName(new URL(baseURL).port), value: token, url: baseURL }]);
  await context.addInitScript((value) => localStorage.setItem("artex_token", value), token);
});

test("系统配置等待接口响应时不显示默认开关值", async ({ page }) => {
  let settingsRequests = 0;
  await page.route("**/api/**", async (route) => {
    const { pathname } = new URL(route.request().url());
    if (pathname === "/api/settings") {
      settingsRequests += 1;
      await new Promise((resolve) => setTimeout(resolve, 400));
      await route.fulfill({
        json: {
          traffic_capture: true,
          agent_traffic_binding: false,
          web_search_enabled: false,
          web_search_backend: "ddgs",
          brave_key_set: false,
          tavily_key_set: false,
          global_proxy: "",
          web_search_proxy: "",
          python_interpreter: "/usr/bin/python3",
          workers: 3,
          constraints_inject_planner: true,
          constraints_inject_worker: true,
          noa_compaction: false,
          honeypot_avoidance_enabled: false,
          honeypot_avoidance_runner_available: false,
        },
      });
      return;
    }
    if (pathname === "/api/intercept/pending") {
      await route.fulfill({ json: [] });
      return;
    }
    await route.fulfill({ json: {} });
  });

  await page.goto("/system/settings");
  await expect(page.getByRole("status", { name: "正在读取系统配置" })).toBeVisible();
  await expect(page.getByText("已关闭 · 不记录、不注入代理", { exact: true })).toBeHidden();
  await expect(page.getByText("已开启 · 正在记录流量并注入代理", { exact: true })).toBeVisible();
  expect(settingsRequests).toBe(1);
});

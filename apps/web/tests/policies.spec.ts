import { test, expect, chooseOption } from "./center";
import { join } from "node:path";
import { mkdirSync, writeFileSync } from "node:fs";

test("policy overview, graph and responsive keyboard controls", async ({ center, page }, info) => {
  const screenshots = info.outputDir;
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问策略").click();
  await expect(page.locator(".policy")).toHaveCount(5);
  await expect(page.locator(".expanded")).toContainText("研发文件共享");
  await expect(page.locator(".expanded")).toContainText("5 分钟");
  await expect(page.locator(".scene")).toContainText("研发组");
  await page.screenshot({ path: join(screenshots, "MeshTern-Policies.png"), fullPage: true });
  await page.getByRole("button", { name: "关系图", exact: true }).click();
  await page.screenshot({ path: join(screenshots, "MeshTern-Graph.png"), fullPage: true });
  await page.getByRole("button", { name: "设计组", exact: true }).press("Enter");
  await expect(page.locator(".edge[opacity='1']")).toHaveCount(1);
  await page.getByRole("button", { name: "设计素材", exact: true }).press("Enter");
  await expect(page.locator(".expanded")).toContainText("上海 NAS");
  await page.getByRole("searchbox").fill("GitLab");
  await expect(page.locator(".policy")).toHaveCount(1);
  await page.getByRole("searchbox").clear();
  await page.getByRole("button", { name: "筛选" }).click();
  await chooseOption(page, "状态", "已停用");
  await expect(page.locator(".policy")).toHaveCount(0);
  await page.getByRole("button", { name: "重置" }).click();
  await page.getByRole("button", { name: "筛选" }).click();
  await page.locator(".summary").filter({ hasText: "研发文件共享" }).click();
  for (const width of [1280, 820, 390, 320]) {
    await page.setViewportSize({ width, height: 840 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
    expect(await page.locator("nav button").evaluateAll(items =>
      items.filter(item => item.scrollWidth > item.clientWidth + 1).map(item => item.textContent))).toEqual([]);
    if (width === 390) await page.screenshot({ path: join(screenshots, "MeshTern-Mobile.png"), fullPage: true });
  }
  await page.getByRole("button", { name: "English" }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("heading", { name: "Access policies" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});

test("zoom keeps English and Chinese navigation, paths and policy actions distinct", async ({ center, page }, info) => {
  const screenshots = info.outputDir;
  mkdirSync(screenshots, { recursive: true });
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问策略").click();
  const browser = await page.context().newCDPSession(page);
  for (const language of ["zh", "en"]) {
    if (language === "en") {
      await page.getByRole("button", { name: "English" }).click();
      await page.keyboard.press("Escape");
    }
    for (const scale of [1, 1.25, 1.5, 2]) {
      const width = Math.round(1366 / scale);
      await browser.send("Emulation.setDeviceMetricsOverride", {
        width, height: Math.round(768 / scale), deviceScaleFactor: scale, mobile: false,
      });
      await expect(page.locator(".expanded")).toContainText("研发文件共享");
      expect(await page.evaluate(() => [innerWidth, devicePixelRatio])).toEqual([width, scale]);
      const issues = await page.evaluate(() => {
        const errors: string[] = [];
        if (document.querySelector(".expanded header")!.getBoundingClientRect().bottom > innerHeight)
          errors.push("first policy below fold");
        if (document.documentElement.scrollWidth > window.innerWidth) errors.push("page overflow");
        for (const selector of ["nav button", ".toolbar > *", ".expanded header button", ".caption"]) {
          const items = Array.from(document.querySelectorAll<HTMLElement>(selector));
          const boxes = items.map(item => item.getBoundingClientRect());
          for (const [i, box] of boxes.entries()) {
            if (box.left < 0 || box.right > innerWidth || box.width === 0 || items[i].scrollWidth > box.width + 1)
              errors.push("overflow " + items[i].textContent);
            if (boxes.slice(i + 1).some(b => box.left < b.right && box.right > b.left && box.top < b.bottom && box.bottom > b.top))
              errors.push("overlap " + items[i].textContent);
          }
        }
        return errors;
      });
      expect(issues, language + " at scale " + scale).toEqual([]);
      const height = await page.evaluate(() => document.documentElement.scrollHeight);
      const shot = await browser.send("Page.captureScreenshot", {
        format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width, height, scale: 1 },
      });
      writeFileSync(join(screenshots, "MeshTern-" + language + scale * 100 + ".png"), Buffer.from(shot.data, "base64"));
    }
    await browser.send("Emulation.clearDeviceMetricsOverride");
    await page.setViewportSize({ width: 390, height: 840 });
    await page.getByRole("button", { name: language === "zh" ? "关系图" : "Graph", exact: true }).click();
    await expect(page.locator(".graph-links")).toBeVisible();
    await page.getByRole("button", { name: "设计组", exact: true }).click();
    await expect(page.locator(".graph-links article:not(.dim)")).toHaveCount(1);
    await page.getByRole("button", { name: /设计素材/ }).click();
    await expect(page.locator(".expanded")).toContainText("上海 NAS");
    await page.locator(".summary").filter({ hasText: "研发文件共享" }).click();
  }
});

test("T33 group administrators can preview and submit only delegated batches", async ({ center, page }) => {
  await center.seed();
  await center.scoped("POST", "/accounts", {
    role: "group_admin", scope: [center.network, "研发组"], login: "组长", password: center.password,
  });
  await center.signIn(page, "组长");
  await page.getByRole("navigation").getByText("访问策略").click();
  await page.getByRole("button", { name: "批量管理" }).click();
  await expect(page.getByRole("checkbox", { name: "设计素材" })).toBeDisabled();
  await page.getByRole("checkbox", { name: "全选" }).check();
  await expect(page.locator(".policy [role=checkbox][aria-checked=true]")).toHaveCount(2);
  await page.getByRole("button", { name: "停用", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("收回 2");
  await expect(page.getByRole("dialog")).toContainText("北京 NAS");
  expect((await center.inventory()).rules.every(rule => !rule.disabled)).toBe(true);
  await page.getByRole("button", { name: "确认提交" }).click();
  await expect(page.getByRole("dialog")).toContainText("下发结果");
  await expect(page.getByRole("dialog")).toContainText("等待设备确认");
  await page.getByRole("dialog").getByRole("searchbox").fill("GitLab");
  await expect(page.getByRole("dialog").getByRole("article")).toHaveCount(1);
  await page.keyboard.press("Escape");
  const data = await center.inventory();
  expect(data.rules.filter(rule => rule.disabled).map(rule => rule.id)).toEqual(["研发文件共享", "代码托管"]);
  const path = "/tenants/" + center.tenant + "/policy/";
  const changes = [{ action: "remove_rule", rule_id: "设计素材" }];
  const token = await center.token("组长");
  for (const route of ["preview", "changes"]) {
    const response = await center.api.post(center.base + path + route, {
      headers: { Authorization: "Bearer " + token, "If-Match": String(data.policy_rev), "Idempotency-Key": crypto.randomUUID() },
      data: { changes },
    });
    expect(response.status()).toBe(403);
  }
  expect((await center.inventory()).policy_rev).toBe(data.policy_rev);
});

test("T33 auditor sees policy details and audit events without edit actions", async ({ center, page }) => {
  await center.seed();
  await center.scoped("POST", "/accounts", { role: "auditor", login: "审计员", password: center.password });
  await center.signIn(page, "审计员");
  await page.getByRole("navigation").getByText("访问策略").click();
  await expect(page.getByRole("button", { name: /编辑策略|批量管理|新建策略/ })).toHaveCount(0);
  await page.getByRole("button", { name: "更多操作 研发文件共享" }).click();
  await page.getByRole("button", { name: "查看详情" }).click();
  await expect(page.getByLabel("策略名称")).toBeDisabled();
  await page.keyboard.press("Escape");
  await page.getByRole("navigation").getByRole("button", { name: "审计" }).click();
  await expect(page.getByText("policy.changed").first()).toBeVisible();
  const token = await center.token("审计员");
  const response = await center.api.post(center.base + "/tenants/" + center.tenant + "/policy/preview", {
    headers: { Authorization: "Bearer " + token },
    data: { changes: [{ action: "remove_rule", rule_id: "研发文件共享" }] },
  });
  expect(response.status()).toBe(403);
});

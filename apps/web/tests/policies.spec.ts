import { test, expect, chooseOption } from "./center";
import type { Change, Rule } from "@/lib/api";
import { join } from "node:path";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

test("policy overview, graph and responsive keyboard controls", async ({ center, page }, info) => {
  const screenshots = info.outputDir;
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await expect(page.locator("[data-slot=policy]")).toHaveCount(5);
  await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("研发文件共享");
  await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("5 分钟");
  await expect(page.locator("[data-slot=scene]")).toContainText("研发组");
  await page.screenshot({ path: join(screenshots, "MeshTern-Policies.png"), fullPage: true });
  await page.getByRole("button", { name: "关系图", exact: true }).click();
  await page.screenshot({ path: join(screenshots, "MeshTern-Graph.png"), fullPage: true });
  await page.getByRole("button", { name: "设计组", exact: true }).press("Enter");
  await expect(page.locator("[data-slot=edge][opacity='1']")).toHaveCount(1);
  await page.getByRole("button", { name: "设计素材", exact: true }).press("Enter");
  await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("上海 NAS");
  await page.getByRole("searchbox").fill("GitLab");
  await expect(page.locator("[data-slot=policy]")).toHaveCount(1);
  await page.getByRole("searchbox").clear();
  await page.getByRole("button", { name: "筛选" }).click();
  await chooseOption(page, "状态", "已停用");
  await expect(page.locator("[data-slot=policy]")).toHaveCount(0);
  await page.getByRole("button", { name: "重置" }).click();
  await page.getByRole("button", { name: "筛选" }).click();
  await page.locator("[data-slot=summary]").filter({ hasText: "研发文件共享" }).click();
  for (const width of [1280, 820, 390, 320]) {
    await page.setViewportSize({ width, height: 840 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
    expect(await page.locator("nav button").evaluateAll(items =>
      items.filter(item => item.scrollWidth > item.clientWidth + 1).map(item => item.textContent))).toEqual([]);
    if (width === 390) await page.screenshot({ path: join(screenshots, "MeshTern-Mobile.png"), fullPage: true });
  }
  await page.getByRole("button", { name: "English" }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("heading", { name: "Access control" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});

test("zoom keeps English and Chinese navigation, paths and policy actions distinct", async ({ center, page }, info) => {
  const screenshots = info.outputDir;
  mkdirSync(screenshots, { recursive: true });
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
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
      await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("研发文件共享");
      expect(await page.evaluate(() => [innerWidth, devicePixelRatio])).toEqual([width, scale]);
      const issues = await page.evaluate(() => {
        const errors: string[] = [];
        if (document.querySelector("[data-slot=policy][data-state=expanded] tr:first-child")!.getBoundingClientRect().bottom > innerHeight)
          errors.push("first policy below fold");
        if (document.documentElement.scrollWidth > window.innerWidth) errors.push("page overflow");
        for (const selector of ["nav button", "[data-slot=toolbar] > *", "[data-slot=policy][data-state=expanded] tr:first-child button", "[data-slot=caption]"]) {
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
    await expect(page.locator("[data-slot=graph-links]")).toBeVisible();
    await page.getByRole("button", { name: "设计组", exact: true }).click();
    await expect(page.locator("[data-slot=graph-links] article:not([data-dimmed=true])")).toHaveCount(1);
    await page.getByRole("button", { name: /设计素材/ }).click();
    await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("上海 NAS");
    await page.locator("[data-slot=summary]").filter({ hasText: "研发文件共享" }).click();
  }
});

test("T33 group administrators can directly submit only delegated batches", async ({ center, page }) => {
  await center.seed(true);
  await center.scoped("POST", "/accounts", {
    role: "group_admin", scope: [center.network, "研发组"], login: "组长", password: center.password,
  });
  await center.signIn(page, "组长");
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  await page.getByRole("button", { name: "字段参考" }).click();
  await expect(page.getByRole("button", { name: "插入示例规则" })).toHaveCount(0);
  await page.getByRole("tab", { name: "可视化规则" }).click();
  await page.getByRole("button", { name: "批量管理" }).click();
  await expect(page.getByText("设计素材")).toHaveCount(0);
  await page.getByRole("checkbox", { name: "全选" }).check();
  await expect(page.locator("[data-slot=policy] [role=checkbox][aria-checked=true]")).toHaveCount(2);
  await page.getByRole("button", { name: "停用", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByRole("button", { name: "查看同步" }).click();
  await expect(page.getByRole("dialog", { name: "同步状态" })).toContainText("同步中");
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
  await page.getByRole("navigation").getByText("访问控制").click();
  await expect(page.getByRole("button", { name: /编辑策略|批量管理|新建策略/ })).toHaveCount(0);
  await page.getByRole("button", { name: "更多操作 研发文件共享" }).click();
  await page.getByRole("menuitem", { name: "查看详情" }).click();
  await expect(page.getByLabel("策略名称")).toBeDisabled();
  await page.keyboard.press("Escape");
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  await expect(page.getByRole("textbox", { name: "JSON 策略" })).not.toBeEditable();
  await expect(page.getByRole("button", { name: "格式化" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "导入 JSON" })).toHaveCount(0);
  await page.getByRole("button", { name: "字段参考" }).click();
  await expect(page.getByRole("button", { name: "插入示例规则" })).toHaveCount(0);
  await page.getByRole("navigation").getByRole("button", { name: "审计日志", exact: true }).click();
  await expect(page.getByText("policy.changed").first()).toBeVisible();
  const token = await center.token("审计员");
  const response = await center.api.post(center.base + "/tenants/" + center.tenant + "/policy/preview", {
    headers: { Authorization: "Bearer " + token },
    data: { changes: [{ action: "remove_rule", rule_id: "研发文件共享" }] },
  });
  expect(response.status()).toBe(403);
});

test("JSON workbench diagnoses, formats and navigates a shared draft", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  const card = page.locator("[data-slot=policy-json]");
  const editor = card.getByRole("textbox", { name: "JSON 策略" });
  const numbers = card.locator("[data-slot=line-numbers] > div");
  const button = (name: string) => card.getByRole("button", { name, exact: true });
  const original = await editor.inputValue();
  const initial: { rules: Rule[] } = JSON.parse(original);
  await expect(numbers).toHaveCount(original.split("\n").length);
  await expect(numbers.first()).toHaveText("1");
  await expect(card).toContainText("5 条规则 · rev #");
  for (const label of ["格式化", "复制", "导入 JSON", "导出 JSON", "规则大纲", "字段参考"]) {
    await expect(button(label)).toBeVisible();
  }
  const input = card.locator('input[type="file"]');
  await expect(input).toHaveClass("sr-only");
  await input.setInputFiles({
    name: "oversized.json", mimeType: "application/json", buffer: Buffer.alloc(2 * 1024 * 1024 + 1, " "),
  });
  await expect(page.getByText("请选择不超过 2 MiB 的 JSON 文件。")).toBeVisible();
  await expect(editor).toHaveValue(original);
  await expect(card.locator("[style], style")).toHaveCount(0);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await button("复制").click();
  await expect(button("已复制")).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(original);

  const error = card.getByRole("alert");
  await editor.fill('{\n  "rules": [\n    }\n  ]\n}');
  await expect(error).toContainText("第 3 行 · 第 5 列");
  await expect(numbers.nth(2)).toHaveClass(/text-danger/);
  await expect(button("格式化")).toBeDisabled();
  await expect(button("导出 JSON")).toBeDisabled();
  await editor.fill('{"rules":[],"other":true}');
  await expect(error).toContainText("顶层对象");
  const rule = JSON.stringify(initial.rules[0]);
  await editor.fill('{"rules":[\n' + rule + ',\n' + rule + '\n]}');
  await expect(error).toContainText("第 3 行 · 第 2 条规则 · 研发文件共享");
  await expect(error).toContainText("不能重复");
  await editor.fill(JSON.stringify({ rules: [{ ...initial.rules[0], services: [] }] }, null, 2));
  await expect(error).toContainText("研发文件共享");
  await expect(error).toContainText("services 必须是非空数组");

  await editor.fill(JSON.stringify(initial));
  await button("格式化").click();
  await expect(editor).toHaveValue(original);
  await card.getByRole("button", { name: /代码托管/ }).press("Enter");
  const selected = () => editor.evaluate((el: HTMLTextAreaElement) => el.value.slice(el.selectionStart, el.selectionEnd));
  await expect(editor).toBeFocused();
  expect(await selected()).toContain('"id": "代码托管"');
  await expect.poll(() => editor.evaluate(el => el.scrollTop)).toBeGreaterThan(0);
  await expect.poll(() => card.evaluate(el => el.querySelector("textarea")!.scrollTop -
    el.querySelector("[data-slot=line-numbers]")!.scrollTop)).toBe(0);
  await button("字段参考").click();
  await expect(card.getByText("lease_seconds", { exact: true })).toBeVisible();
  await button("插入示例规则").click();
  await expect.poll(selected).toContain('"id": "example-rule-1"');
  expect(JSON.parse(await editor.inputValue()).rules.at(-1)).toMatchObject({
    id: "example-rule-1", disabled: true, network: center.network, target: { kind: "mesh" },
    services: [{ protocol: "tcp", port: 443, last: null }],
  });
  await expect(button("保存并生效")).toBeEnabled();
  await expect(card).toContainText("+1 / ~0 / -0");
  await expect(card.locator("[style], style")).toHaveCount(0);
  await button("放弃草稿").click();
  await expect(editor).toHaveValue(original);
  await expect(button("保存并生效")).toHaveCount(0);

  const dataTransfer = await page.evaluateHandle(() => {
    const transfer = new DataTransfer();
    transfer.items.add(new File(['{"rules":[]}'], "empty.json", { type: "application/json" }));
    return transfer;
  });
  await editor.dispatchEvent("dragover", { dataTransfer });
  await editor.dispatchEvent("drop", { dataTransfer });
  await expect(editor).toHaveValue('{"rules":[]}');
  await expect(card.getByText("已删除", { exact: true })).toHaveCount(5);
  for (const width of [320, 390, 768, 1024, 1279, 1280, 1440, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
    expect(await card.evaluate(el => el.scrollWidth - el.clientWidth)).toBe(0);
  }
  await button("放弃草稿").click();
  await expect(editor).toHaveValue(original);
});

test("visual and JSON drafts confirm only deletions and commit the exact batch", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await expect(page.getByRole("tab")).toHaveText(["可视化规则", "JSON 策略", "连通性测试"]);
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  const json = page.getByRole("textbox", { name: "JSON 策略" });
  const initial: { rules: Rule[] } = JSON.parse(await json.inputValue());
  for (const rule of initial.rules) {
    if (rule.target.kind !== "device") continue;
    delete rule.target.name;
    delete rule.target.mapped;
  }
  await json.fill(JSON.stringify(initial));
  await expect(page.getByRole("button", { name: "保存并生效" })).toBeDisabled();
  initial.rules[0].disabled = true;
  await json.fill(JSON.stringify(initial));
  await page.getByRole("tab", { name: "可视化规则" }).click();
  await page.getByRole("button", { name: "新建策略" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("策略名称").fill("存储访问");
  await chooseOption(dialog, "目标", "按标签");
  await dialog.getByLabel("身份标签").fill("tag:nas");
  await dialog.getByLabel("双向互访").check();
  await dialog.getByRole("button", { name: "保存到草稿" }).click();
  await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("tag:nas");
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  const document: { rules: Rule[] } = JSON.parse(await json.inputValue());
  expect(document.rules[0]).toMatchObject({ id: "存储访问", target: { kind: "tag", tag: "tag:nas" }, bidirectional: true });
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "导出 JSON" }).click();
  expect(JSON.parse(readFileSync(await (await download).path(), "utf8"))).toEqual(document);
  await json.fill("{");
  await expect(page.getByRole("alert")).toContainText("JSON");
  await expect(page.getByRole("button", { name: "保存并生效" })).toBeDisabled();
  await json.fill(JSON.stringify({ rules: [document.rules[0], document.rules[0]] }));
  await expect(page.getByRole("alert")).toContainText("不能重复");
  document.rules[0].services[0].port = 8443;
  document.rules[0].starts = Date.UTC(2035, 0, 1, 12, 0, 13, 456);
  document.rules[0].expires = document.rules[0].starts + 25000;
  document.rules[1].disabled = true;
  const removed = document.rules.pop()!;
  await page.getByLabel("导入 JSON").setInputFiles({
    name: "policy.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(document)),
  });
  await expect(json).toHaveValue(JSON.stringify(document));
  await page.getByRole("tab", { name: "可视化规则" }).click();
  await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("TCP 8443");
  await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("双向互访");
  await page.locator("[data-slot=policy][data-state=expanded]").getByRole("button", { name: "编辑策略" }).click();
  await dialog.getByLabel("端口或类型", { exact: true }).fill("9443");
  await dialog.getByRole("button", { name: "保存到草稿" }).click();
  document.rules[0].services[0].port = 9443;
  const preview = page.waitForRequest(req => req.url().endsWith("/policy/preview"));
  await page.getByRole("button", { name: "保存并生效" }).click();
  await expect(dialog).toContainText(removed.id);
  await expect(dialog).toContainText("对应访问将立即断开");
  expect((await center.inventory()).rules.map(rule => rule.id)).not.toContain("存储访问");
  const submit = page.waitForRequest(req => req.url().endsWith("/policy/changes"));
  await dialog.getByRole("button", { name: "确认删除" }).click();
  const batch: Change[] = (await preview).postDataJSON().changes;
  expect(batch).toHaveLength(3);
  expect(batch).toContainEqual({ action: "put_rule", rule: document.rules[0] });
  expect(batch).toContainEqual({ action: "remove_rule", rule_id: removed.id });
  const request = await submit;
  expect(request.postDataJSON().changes).toEqual(batch);
  expect(request.headers()["if-match"]).toBe(`"${request.postDataJSON().base_policy_rev}"`);
  expect(request.headers()["idempotency-key"]).toBeTruthy();
  await expect(page.getByText("规则已生效")).toBeVisible();
  await expect(dialog).toHaveCount(0);
  const after = await center.inventory();
  expect(after.rules.find(rule => rule.id === "存储访问")).toMatchObject({ ...document.rules[0] });
  expect(after.rules.find(rule => rule.id === document.rules[1].id)?.disabled).toBe(true);
  expect(after.rules.some(rule => rule.id === removed.id)).toBe(false);
  expect(after.resources).toHaveLength(0);
});

test("connectivity test queries a concrete device target and the applied revision", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("tab", { name: "连通性测试" }).click();
  await page.getByRole("combobox", { name: "来源设备" }).click();
  await page.getByRole("option", { name: /笔记本 · 100\./ }).click();
  await page.getByRole("combobox", { name: "访问目标" }).click();
  await page.getByRole("option", { name: /GitLab · 研发网络/ }).click();
  const explain = page.waitForRequest(req => req.url().includes("/access/explain?"));
  await page.getByRole("button", { name: "查询" }).click();
  const inventory = await center.inventory();
  const target = inventory.devices.find(device => device.name === "GitLab")!;
  expect(new URL((await explain).url()).searchParams.get("resource")).toBe(`device:${center.network}:${target.id}`);
  const result = page.getByRole("status");
  await expect(result).toContainText("已授权");
  await expect(result).toContainText("代码托管");
  await expect(result).toContainText("策略版本 " + inventory.policy_rev);
  await page.getByLabel("端口或类型").fill("8443");
  await expect(result).toHaveCount(0);
  await page.getByRole("button", { name: "查询" }).click();
  await expect(result).toContainText("未授权");
});

test("safe visual edits submit exactly the silent preview, deletion needs confirmation", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  const dialog = page.getByRole("dialog");
  const apply = async () => {
    const preview = page.waitForRequest(req => req.url().endsWith("/policy/preview"));
    const submit = page.waitForRequest(req => req.url().endsWith("/policy/changes"));
    await dialog.getByRole("button", { name: "保存并生效" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.getByText("规则已生效")).toBeVisible();
    const request = await submit;
    expect(request.postDataJSON().changes).toEqual((await preview).postDataJSON().changes);
    expect(request.headers()["if-match"]).toBe(`"${request.postDataJSON().base_policy_rev}"`);
    expect(request.headers()["idempotency-key"]).toBeTruthy();
    await page.getByRole("button", { name: "关闭通知" }).click();
  };
  await page.getByRole("button", { name: "新建策略" }).click();
  await expect(dialog.getByRole("button", { name: "全部设备" })).toHaveAttribute("aria-pressed", "true");
  await chooseOption(dialog, "目标", "按标签");
  const name = await dialog.getByLabel("策略名称").inputValue();
  expect(name).toContain("TCP 443");
  await dialog.getByLabel("身份标签").fill("tag:storage");
  await apply();
  const row = page.locator("[data-slot=policy]").filter({ hasText: name });
  await row.getByRole("button", { name: /更多操作/ }).click();
  await expect(page.getByRole("menuitem", { name: "编辑策略" })).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("menuitem", { name: "停用策略" })).toBeFocused();
  await expect(page.getByRole("menuitem", { name: "预览影响" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(row.getByRole("button", { name: /更多操作/ })).toBeFocused();
  await row.getByRole("button", { name: /更多操作/ }).click();
  await page.getByRole("menuitem", { name: "编辑策略" }).click();
  await dialog.getByLabel("端口或类型").fill("8443");
  await apply();
  await expect(row).toContainText("TCP 8443");
  await row.getByRole("button", { name: /更多操作/ }).click();
  await page.getByRole("menuitem", { name: "删除策略" }).click();
  await expect(dialog).toContainText(name);
  await expect(dialog).toContainText("对应访问将立即断开");
  await expect(dialog.getByRole("searchbox")).toHaveCount(0);
  expect((await center.inventory()).rules.some(rule => rule.id === name)).toBe(true);
  await dialog.getByRole("button", { name: "确认删除" }).click();
  await expect(page.getByText("规则已生效")).toBeVisible();
  await expect(dialog).toHaveCount(0);
  await expect(row).toHaveCount(0);
});

test("leaving Policies asks before discarding invalid or modified JSON", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  const json = page.getByRole("textbox", { name: "JSON 策略" });
  const original = await json.inputValue();
  await json.fill("{");
  const devices = page.getByRole("navigation").getByText("设备");
  page.once("dialog", prompt => prompt.dismiss());
  await devices.click();
  await expect(json).toHaveValue("{");
  await expect(page).toHaveURL(/#\/policies$/);
  const draft: { rules: Rule[] } = JSON.parse(original);
  draft.rules.pop();
  await json.fill(JSON.stringify(draft));
  page.once("dialog", prompt => prompt.dismiss());
  await page.goBack();
  await expect(page).toHaveURL(/#\/policies$/);
  await expect(json).toHaveValue(JSON.stringify(draft));
  page.once("dialog", prompt => prompt.accept());
  await page.goBack();
  await expect(page).toHaveURL(/#\/devices$/);
  await page.goForward();
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  await expect(json).toHaveValue(original);
});

test("a writer without deploy permission has read-only policy and resource controls", async ({ center, page }) => {
  await center.seed();
  const role = await center.scoped<{ id: string }>("POST", "/roles", {
    name: "策略编辑", permissions: ["devices:read", "networks:read", "policies:read", "policies:write", "resources:read", "resources:write"],
  });
  await center.scoped("POST", "/accounts", { login: "编辑员", password: center.password, role_id: role.id });
  await center.signIn(page, "编辑员");
  await page.getByRole("navigation").getByText("访问控制").click();
  await expect(page.getByText(/没有发布权限/)).toBeVisible();
  await expect(page.getByRole("button", { name: "新建策略" })).toHaveCount(0);
  await expect(page.getByRole("switch").first()).toBeDisabled();
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  await expect(page.getByRole("textbox", { name: "JSON 策略" })).not.toBeEditable();
  await page.getByRole("navigation").getByText("DNS").click();
  await expect(page.getByText(/没有发布权限/)).toBeVisible();
  await expect(page.getByRole("button", { name: "添加域名服务器" })).toHaveCount(0);
});

test("direct apply keeps relay limits in Mbps and GiB through apply and reopen", async ({ center, page }) => {
  await center.seed();
  const relay = await center.enroll(center.principal, "专用中继");
  await center.scoped("PUT", `/devices/${relay.device}/posture`, { tags: ["relay"] });
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("button", { name: "新建策略" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("策略名称").fill("中继测试");
  await chooseOption(dialog, "目标", "按标签");
  await dialog.getByLabel("身份标签").fill("tag:storage");
  await dialog.getByText("高级选项（租约时长、每周生效时段、指定中继路径）").click();
  await dialog.getByLabel("指定中继路径").check();
  await dialog.getByRole("combobox", { name: "添加中转边缘节点" }).click();
  await dialog.getByRole("option", { name: /专用中继 · 100\./ }).click();
  await dialog.getByLabel("中继速率 (Mbps)").fill("2.5");
  await dialog.getByLabel("流量配额 (GiB)").fill("1.25");
  await dialog.getByRole("button", { name: "保存并生效" }).click();
  await expect(page.getByText("规则已生效")).toBeVisible();
  expect((await center.inventory()).rules.find(rule => rule.id === "中继测试")?.via)
    .toMatchObject({ bytes_per_second: 312500, quota_bytes: 1342177280 });
  await page.getByRole("button", { name: "更多操作 中继测试" }).click();
  await page.getByRole("menuitem", { name: "编辑策略" }).click();
  await expect(dialog.getByLabel("中继速率 (Mbps)")).toHaveValue("2.5");
  await expect(dialog.getByLabel("流量配额 (GiB)")).toHaveValue("1.25");
});

test("a refreshed policy revision cannot silently rebase the current JSON draft", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  const json = page.getByRole("textbox", { name: "JSON 策略" });
  const draft: { rules: Rule[] } = JSON.parse(await json.inputValue());
  const rule = draft.rules.find(item => item.id === "研发文件共享")!;
  rule.disabled = !rule.disabled;
  await json.fill(JSON.stringify(draft));
  const save = page.getByRole("button", { name: "保存并生效" });
  await expect(save).toBeEnabled();
  await center.change([{ action: "remove_rule", rule_id: rule.id }]);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(save).toBeDisabled();
  await expect(json).toHaveValue(JSON.stringify(draft));
  await page.getByRole("button", { name: "放弃草稿" }).click();
  expect(JSON.parse(await json.inputValue()).rules.map((item: Rule) => item.id)).not.toContain(rule.id);
});

test("a stale silent preview stops and requires fresh consent", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("button", { name: "新建策略" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("策略名称").fill("并发修改");
  await chooseOption(dialog, "目标", "按标签");
  await dialog.getByLabel("身份标签").fill("tag:storage");
  await page.route("**/policy/changes", async route => {
    await center.change([{ action: "remove_rule", rule_id: "设计素材" }]);
    await route.continue();
  }, { times: 1 });
  await dialog.getByRole("button", { name: "保存并生效" }).click();
  await expect(dialog.getByRole("alert")).toContainText("核对后重试");
  await expect(dialog.getByLabel("策略名称")).toHaveValue("并发修改");
  expect((await center.inventory()).rules.some(rule => rule.id === "并发修改")).toBe(false);
  await dialog.getByRole("button", { name: "保存并生效" }).click();
  await expect(page.getByText("规则已生效")).toBeVisible();
  await expect(dialog).toHaveCount(0);
  await expect(page.locator("[data-slot=policy]").filter({ hasText: "并发修改" })).toHaveCount(1);
});

test("the inline policy switch directly disables and reactivates access", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  const toggle = page.getByRole("switch", { name: /研发文件共享/ });
  const modal = page.getByRole("dialog");
  await toggle.click();
  await expect(modal).toHaveCount(0);
  await expect(toggle).not.toBeChecked();
  await page.getByRole("button", { name: "已停用", exact: true }).click();
  await expect(page.locator("[data-slot=policy]")).toHaveCount(1);
  await toggle.click();
  await expect(page.locator("[data-slot=policy]")).toHaveCount(0);
  await expect(modal).toHaveCount(0);
  await page.getByRole("button", { name: "已启用", exact: true }).click();
  await expect(toggle).toBeChecked();
});

test("device sources exclude a target or its sole gateway and cannot silently widen to all devices", async ({ center, page }) => {
  await center.seed();
  const gateway = await center.enroll(center.principal, "ponwrt");
  await center.scoped("PUT", `/devices/${gateway.device}/posture`, { subnet_router: true });
  await center.change([{ action: "put_resource", resource: {
    id: "home", name: "家里内网", kind: "subnet", network: center.network,
    executors: [gateway.device], backend: "192.168.5.0/24", mapped: "192.168.5.0/24",
  } }]);
  const linux = (await center.inventory()).devices.find(device => device.id === gateway.device)?.os === "linux";
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("button", { name: "新建策略" }).click();
  const editor = page.getByRole("dialog");
  await expect(editor.locator("section h3")).toHaveText(["① 谁可以访问（来源）", "② 访问目标", "③ 允许的协议与端口"]);
  await editor.getByLabel("策略名称").fill("定向访问");
  await editor.getByRole("button", { name: "指定设备" }).click();
  const source = (name: string) => editor.getByRole("checkbox", { name: new RegExp(name) });
  await source("GitLab").check();
  await source("ponwrt").check();
  await editor.getByRole("combobox", { name: "目标", exact: true }).click();
  await editor.getByRole("option", { name: /GitLab · 研发网络/ }).click();
  await expect(source("GitLab")).toHaveCount(0);
  await expect(editor.getByText("已自动排除目标节点 GitLab")).toBeVisible();
  await editor.getByRole("combobox", { name: "目标", exact: true }).click();
  await editor.getByRole("option", { name: /家里内网/ }).click();
  const include = editor.getByRole("checkbox", { name: "允许访问网关本机" });
  if (linux) await expect(include).toBeChecked();
  if (!linux) await expect(include).toHaveCount(0);
  await expect(source("ponwrt")).toHaveCount(0);
  await expect(source("GitLab")).not.toBeChecked();
  await expect(editor.getByText("已自动排除目标节点 ponwrt")).toBeVisible();
  await editor.getByRole("button", { name: "保存并生效" }).click();
  await expect(editor.getByRole("alert")).toContainText("至少选择一台来源设备");
  await source("GitLab").check();
  await editor.getByLabel("范围终点").fill("445");
  await editor.getByRole("button", { name: "保存并生效" }).click();
  await expect(editor).toHaveCount(0);
  const data = await center.inventory();
  const saved = data.rules.find(rule => rule.id === "定向访问")!;
  expect(saved.subjects.devices).toEqual([data.devices.find(device => device.name === "GitLab")!.id]);
  expect(saved.services).toEqual([{ protocol: "tcp", port: 443, last: 445 }]);
  expect(saved.target).toStrictEqual({ kind: "subnet", id: "home", ...(linux && { include_gateway: true }) });
  const row = page.locator("[data-slot=policy]").filter({ hasText: "定向访问" });
  if (linux) await expect(row).toContainText("含网关本机 LAN 地址");
  await row.getByRole("button", { name: "编辑策略" }).click();
  await expect(editor.getByRole("button", { name: "指定设备" })).toHaveAttribute("aria-pressed", "true");
  await expect(source("GitLab")).toBeChecked();
  if (!linux) return;
  await expect(include).toBeChecked();
  await include.press("Space");
  const update = page.waitForRequest("**/policy/changes");
  await editor.getByRole("button", { name: "保存并生效" }).click();
  await expect(editor).toHaveCount(0);
  expect((await update).postDataJSON().changes[0].rule.target).toStrictEqual({ kind: "subnet", id: "home", include_gateway: false });
  await expect(row).not.toContainText("含网关本机 LAN 地址");
});

test("editing a legacy subnet preserves its missing flag until explicit opt-in", async ({ center, page }) => {
  await center.seed();
  const router = (await center.inventory()).devices.find(device => device.name === "北京 NAS")!;
  await center.scoped("PUT", `/devices/${router.id}/posture`, { subnet_router: true });
  const target = { kind: "subnet", id: "legacy-lan" };
  const prefix = "172.21.9.0/24";
  await center.change([
    { action: "put_resource", resource: { ...target, name: "旧子网", network: center.network,
      executors: [router.id], backend: prefix, mapped: prefix } },
    { action: "put_rule", rule: { id: "旧规则", target, network: center.network,
      subjects: { any_groups: ["研发组"] }, services: [{ protocol: "tcp", port: 80 }] } },
  ]);
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  const row = page.locator("[data-slot=policy]").filter({ hasText: "旧规则" });
  const editor = page.getByRole("dialog");
  await row.getByRole("button", { name: "编辑策略" }).click();
  const include = editor.getByRole("checkbox", { name: "允许访问网关本机" });
  if (router.os === "linux") await expect(include).not.toBeChecked();
  await editor.getByLabel("端口或类型").fill("8080");
  const update = page.waitForRequest("**/policy/changes");
  await editor.getByRole("button", { name: "保存并生效" }).click();
  await expect(editor).toHaveCount(0);
  expect((await update).postDataJSON().changes[0].rule.target).toStrictEqual(target);
  if (router.os !== "linux") return;
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  const json = page.getByRole("textbox", { name: "JSON 策略" });
  const draft: { rules: Rule[] } = JSON.parse(await json.inputValue());
  expect(draft.rules.find(rule => rule.id === "旧规则")?.target).toStrictEqual(target);
  await json.fill(JSON.stringify(draft));
  await page.getByRole("tab", { name: "可视化规则" }).click();
  await row.getByRole("button", { name: "编辑策略" }).click();
  await include.check();
  await editor.getByRole("button", { name: "保存到草稿" }).click();
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  const after: { rules: Rule[] } = JSON.parse(await json.inputValue());
  expect(after.rules.find(rule => rule.id === "旧规则")?.target).toStrictEqual({ ...target, include_gateway: true });
});

test("JSON changes stop on conflict and save directly after correction", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("tab", { name: "JSON 策略" }).click();
  const json = page.getByRole("textbox", { name: "JSON 策略" });
  const draft: { rules: Rule[] } = JSON.parse(await json.inputValue());
  draft.rules[0].disabled = true;
  await json.fill(JSON.stringify(draft));
  const data = await center.inventory();
  await page.route("**/policy/preview", route => route.fulfill({
    json: { conflicts: [data.devices[0].id], base_policy_rev: data.policy_rev },
  }), { times: 1 });
  const save = page.getByRole("button", { name: "保存并生效" });
  await save.click();
  await expect(page.getByText(/出口规则冲突/)).toContainText(data.devices[0].name);
  expect((await center.inventory()).policy_rev).toBe(data.policy_rev);
  await save.click();
  await expect(page.getByText("规则已生效")).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect((await center.inventory()).rules.find(rule => rule.id === draft.rules[0].id)?.disabled).toBe(true);
});

test("bulk policy deletion confirms only selected rules and cancellation leaves them active", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.getByRole("button", { name: "批量管理" }).click();
  for (const name of ["研发文件共享", "设计素材"]) await page.getByRole("checkbox", { name }).check();
  const remove = page.getByRole("button", { name: "删除", exact: true });
  await remove.click();
  const dialog = page.getByRole("dialog", { name: "删除策略" });
  await expect(dialog).toContainText("研发文件共享, 设计素材");
  await expect(dialog).not.toContainText("代码托管");
  await dialog.getByRole("button", { name: "取消" }).click();
  expect((await center.inventory()).rules).toHaveLength(5);
  await remove.click();
  await dialog.getByRole("button", { name: "确认删除" }).click();
  await expect(dialog).toHaveCount(0);
  expect((await center.inventory()).rules.map(rule => rule.id)).toEqual(["代码托管", "服务器维护", "财务报销"]);
});

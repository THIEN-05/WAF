import { expect, test } from "@playwright/test";

test("signup, add site and show analytics log fields as text", async ({ page }) => {
  const tenant = "11111111-1111-4111-8111-111111111111";
  const site = "22222222-2222-4222-8222-222222222222";
  await page.route("**/v1/auth/refresh", route => route.fulfill({ status: 401, contentType: "application/problem+json", body: JSON.stringify({ title: "Session expired" }) }));
  await page.route("**/v1/auth/register", route => route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({ status: "pending_verification" }) }));
  await page.route("**/v1/auth/login", route => route.fulfill({ status: 200, contentType: "application/json", headers: { "set-cookie": "refresh_token=refresh-test; HttpOnly; Secure; SameSite=Lax; Path=/v1/auth" }, body: JSON.stringify({ access_token: "in-memory-test-token", tenant_id: tenant, role: "owner", csrf_token: "csrf-test" }) }));
  await page.route(`**/v1/tenants/${tenant}/sites`, async route => {
    if (route.request().method() === "POST") return route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({ id: site, name: "Demo site", status: "pending_dns" }) });
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ sites: [{ id: site, name: "Demo site", status: "pending_dns" }] }) });
  });
  await page.route(`**/v1/tenants/${tenant}/sites/${site}/domains`, route => route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({ hostname: "demo.example.test", verification_token: "test-token", txt_name: "_waf-verify.demo.example.test", txt_value: "test-token" }) }));
  await page.route(`**/v1/tenants/${tenant}/sites/${site}/origins`, route => route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({ id: "origin-test" }) }));
  await page.route(`**/v1/sites/${site}/analytics/**`, route => {
    const path = new URL(route.request().url()).pathname;
    const rows = path.endsWith("/top") ? [{ rule_id: "sample-rule", hits: 3, sample_path: "'\"><img src=x onerror=alert(1)>" }] : [{ requests: 123, blocked: 3, challenged: 1, cache_hits: 18, minute: "2026-01-01 00:00:00" }];
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ rows }) });
  });

  const registerResponse = await page.goto("/register");
  expect(registerResponse?.headers()["content-security-policy"]).toContain("script-src 'self' 'nonce-");
  expect(registerResponse?.headers()["content-security-policy"]).not.toContain("unsafe-eval");
  expect(registerResponse?.headers()["content-security-policy"]).not.toContain("script-src 'self' 'unsafe-inline'");
  await page.getByLabel("Email").fill("owner@example.test");
  await page.getByLabel("Mật khẩu").fill("correct-horse-battery");
  await page.getByRole("button", { name: "Tạo tài khoản" }).click();
  await expect(page.getByRole("status")).toContainText("hướng dẫn xác minh");
  await page.goto("/login");
  await page.getByLabel("Email").fill("owner@example.test");
  await page.getByLabel("Mật khẩu").fill("correct-horse-battery");
  await page.getByRole("button", { name: "Đăng nhập" }).click();
  expect(await page.evaluate(() => `${localStorage.getItem("access_token") ?? ""}${sessionStorage.getItem("access_token") ?? ""}${document.cookie}`)).not.toContain("in-memory-test-token");
  expect(await page.evaluate(() => document.cookie)).not.toContain("refresh_token");
  expect((await page.context().cookies()).some(cookie => cookie.name === "refresh_token" && cookie.httpOnly)).toBe(true);
  await expect(page.getByRole("heading", { name: "Tổng quan" })).toBeVisible();
  await page.getByRole("link", { name: /Thêm website/ }).first().click();
  await page.getByLabel("Tên website").fill("Demo site");
  await page.getByLabel("Tên miền").fill("demo.example.test");
  await page.getByLabel("Địa chỉ máy chủ gốc").fill("https://origin.example.test");
  await page.getByRole("button", { name: "Tiếp tục" }).click();
  await page.getByRole("button", { name: "Tiếp tục" }).click();
  await page.getByRole("button", { name: "Tiếp tục" }).click();
  await page.getByRole("button", { name: "Tạo website" }).click();
  await expect(page.getByRole("status")).toContainText("_waf-verify.demo.example.test");
  await page.getByRole("link", { name: "Mở website" }).click();
  await expect(page).toHaveURL(new RegExp(`/dashboard/sites/${site}$`));
  await page.getByRole("link", { name: "Tổng quan", exact: true }).click();
  await expect(page.getByText("sample-rule")).toBeVisible();
  const escapedLogValue = page.locator("td code").filter({ hasText: "onerror=alert(1)" });
  await expect(escapedLogValue).toBeVisible();
  await expect(escapedLogValue).toContainText("<img src=x onerror=alert(1)>");
  await expect(page.locator('img[src="x"]')).toHaveCount(0);
});


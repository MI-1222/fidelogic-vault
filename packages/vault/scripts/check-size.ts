/**
 * JS のサイズゲートの実行。違反があれば終了コード 1 で終わる。
 *
 * 使い方: `node scripts/check-size.ts [パッケージのディレクトリ]`。
 * 省略した場合は、このスクリプトのあるパッケージを調べる。対象の `dist/` は、事前に組み立てておく
 * (`npm run size` は、組み立ててから調べる)。
 * `GITHUB_STEP_SUMMARY` がある場合は、結果の表を追記する。
 */
import { appendFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { measureSize } from "./size.ts";

const packageDir = process.argv[2] ?? fileURLToPath(new URL("..", import.meta.url));
const { bundles, totalWireBytes, maxWireBytes, addons, maxAddonWireBytes, violations } =
  await measureSize(packageDir);

for (const { entryPoint, minifiedBytes, wireBytes } of bundles) {
  console.log(`${entryPoint}: minify ${minifiedBytes} B, Brotli ${wireBytes} B`);
}
console.log(`合計 (Brotli): ${totalWireBytes} B (上限 ${maxWireBytes} B)`);
for (const { entryPoint, minifiedBytes, wireBytes } of addons) {
  console.log(
    `補助 ${entryPoint}: minify ${minifiedBytes} B, Brotli ${wireBytes} B (上限 ${maxAddonWireBytes} B)`,
  );
}

const summary = process.env["GITHUB_STEP_SUMMARY"];
if (summary) {
  const rows = [
    "### JavaScript Size Gate Results",
    "",
    "| Entry | Minified | Wire (Brotli) | Wire Limit | Status |",
    "| :--- | :--- | :--- | :--- | :--- |",
    ...bundles.map(
      (bundle) =>
        `| ${bundle.entryPoint} | ${bundle.minifiedBytes} bytes | ${bundle.wireBytes} bytes | - | - |`,
    ),
    `| **合計** | - | ${totalWireBytes} bytes | <= ${maxWireBytes} bytes | ${violations.length === 0 ? "PASS" : "FAIL"} |`,
    ...addons.map(
      (addon) =>
        `| ${addon.entryPoint} (補助。合計に含めない) | ${addon.minifiedBytes} bytes | ${addon.wireBytes} bytes | <= ${maxAddonWireBytes} bytes | ${addon.wireBytes <= maxAddonWireBytes ? "PASS" : "FAIL"} |`,
    ),
    "",
    "",
  ];
  await appendFile(summary, rows.join("\n"));
}

if (violations.length === 0) {
  console.log("JS のサイズと依存の検査に成功。");
} else {
  for (const violation of violations) {
    console.error(`[${violation.kind}] ${violation.message}`);
  }
  process.exitCode = 1;
}

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const mobileRoot = path.resolve(__dirname, "..");

test("mobile folder structure and all 14 required screens exist", () => {
  const requiredDirs = [
    "src/api",
    "src/components",
    "src/navigation",
    "src/screens",
    "src/services",
    "src/hooks",
    "src/theme",
    "src/utils",
    "assets",
  ];
  for (const dir of requiredDirs) {
    assert.equal(
      fs.existsSync(path.join(mobileRoot, dir)),
      true,
      `Missing directory: ${dir}`
    );
  }

  const requiredScreens = [
    "SplashScreen.jsx",
    "LoginScreen.jsx",
    "DashboardScreen.jsx",
    "InvestigationsListScreen.jsx",
    "InvestigationDetailScreen.jsx",
    "EvidenceLedgerScreen.jsx",
    "OsintLookupScreen.jsx",
    "CorrelationFindingsScreen.jsx",
    "InvestigationGraphScreen.jsx",
    "ApkAnalysisScreen.jsx",
    "ReportsScreen.jsx",
    "ReportPreviewScreen.jsx",
    "CopilotScreen.jsx",
    "ProfileSettingsScreen.jsx",
  ];
  for (const screen of requiredScreens) {
    assert.equal(
      fs.existsSync(path.join(mobileRoot, "src/screens", screen)),
      true,
      `Missing screen: ${screen}`
    );
  }
});

test("security audit: SecureStore for auth tokens, no hardcoded localhost default, minimal Android permissions", () => {
  const storageSrc = fs.readFileSync(
    path.join(mobileRoot, "src/utils/storage.js"),
    "utf8"
  );
  assert.match(storageSrc, /expo-secure-store/);
  assert.match(storageSrc, /SecureStore\.setItemAsync\s*\(\s*ACCESS_TOKEN_KEY/);
  assert.doesNotMatch(storageSrc, /AsyncStorage\.setItem\s*\(\s*ACCESS_TOKEN_KEY/);

  const appJson = JSON.parse(
    fs.readFileSync(path.join(mobileRoot, "app.json"), "utf8")
  );
  assert.equal(appJson.expo.android.package, "com.tracesutra.companion");
  assert.deepEqual(appJson.expo.android.permissions, ["android.permission.INTERNET"]);
  assert.equal(appJson.expo.extra.defaultEmulatorApiUrl, "http://10.0.2.2:8000/api");

  const configSrc = fs.readFileSync(
    path.join(mobileRoot, "src/utils/config.js"),
    "utf8"
  );
  assert.match(configSrc, /10\.0\.2\.2:8000\/api/);
  assert.match(configSrc, /isLocalhostAddress/);
});

test("formatters behave deterministically", async () => {
  const { formatUtcShort, truncateHash, formatBytes } = await import(
    "../src/utils/formatters.js"
  );
  assert.equal(formatUtcShort("2026-12-18T01:00:00Z"), "2026-12-18 01:00:00 UTC");
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(2048), "2.0 KB");
  assert.equal(truncateHash("a".repeat(64), 8, 6), "aaaaaaaa...aaaaaa");
});

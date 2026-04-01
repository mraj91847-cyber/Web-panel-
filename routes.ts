import type { Express, Request, Response } from "express";
import { createServer, type Server } from "http";
import multer from "multer";
import path from "path";
import fs from "fs";
import { execSync } from "child_process";
import AdmZip from "adm-zip";

const upload = multer({
  dest: "/tmp/apk_uploads/",
  limits: { fileSize: 200 * 1024 * 1024 },
});

const WORKSPACE = "/tmp/apk_processing";

const SESSION_ID_REGEX = /^[a-z0-9]{8,20}$/;

function validateSessionId(sessionId: string): boolean {
  return SESSION_ID_REGEX.test(sessionId);
}

function ensureDir(dir: string) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function xorDecrypt(encoded: string, key: string): string {
  const bytes = Buffer.from(encoded, "base64");
  for (let i = 0, j = 0; i < bytes.length; i++, j++) {
    if (j >= key.length) j = 0;
    bytes[i] = bytes[i] ^ key.charCodeAt(j);
  }
  return bytes.toString("utf-8");
}

function findAllEncryptedStrings(dir: string): Array<{ file: string; encrypted: string; decrypted: string; line: number }> {
  const results: Array<{ file: string; encrypted: string; decrypted: string; line: number }> = [];
  try {
    const grepOutput = execSync(
      `grep -rn "StringFogImpl;->decrypt" "${dir}" --include="*.smali" || true`,
      { maxBuffer: 50 * 1024 * 1024, encoding: "utf-8" }
    );

    const lines = grepOutput.split("\n").filter(Boolean);

    for (const line of lines) {
      const match = line.match(/^(.+?):(\d+):/);
      if (!match) continue;

      const filePath = match[1];
      const lineNum = parseInt(match[2]);

      try {
        const fileContent = fs.readFileSync(filePath, "utf-8").split("\n");
        for (let i = Math.max(0, lineNum - 5); i < lineNum; i++) {
          const constMatch = fileContent[i]?.match(/const-string\s+\w+,\s+"([^"]+)"/);
          if (constMatch) {
            const encrypted = constMatch[1];
            try {
              const decrypted = xorDecrypt(encrypted, "UTF-8");
              if (decrypted && decrypted.length > 0 && /^[\x20-\x7E\s]+$/.test(decrypted)) {
                results.push({
                  file: filePath.replace(dir + "/", ""),
                  encrypted,
                  decrypted,
                  line: i + 1,
                });
              }
            } catch (e) {
            }
          }
        }
      } catch (e) {
      }
    }
  } catch (e) {
    console.error("Error scanning for encrypted strings:", e);
  }
  return results;
}

function findPlaintextStrings(dir: string, packageName: string): Array<{ file: string; value: string; line: number; context: string }> {
  const results: Array<{ file: string; value: string; line: number; context: string }> = [];
  const packagePath = packageName.replace(/\./g, "/");

  try {
    const grepOutput = execSync(
      `grep -rn 'const-string' "${dir}" --include="*.smali" | grep -i "/${packagePath}/" || true`,
      { maxBuffer: 50 * 1024 * 1024, encoding: "utf-8" }
    );

    const lines = grepOutput.split("\n").filter(Boolean);
    const seen = new Set<string>();

    for (const line of lines) {
      const match = line.match(/^(.+?):(\d+):.*const-string\s+\w+,\s+"([^"]+)"/);
      if (!match) continue;

      const [, filePath, lineNum, value] = match;
      if (seen.has(value)) continue;

      if (value.length < 2 || value.length > 200) continue;
      if (/^(C\d|CC\(|L[a-z]|android\.|androidx\.|kotlin\.|java\.|com\.google\.(firebase\.components|android\.gms))/.test(value)) continue;
      if (/^\$this\$|^SMAP\n|^\d+@|^lambda-|^invoke-|^get[A-Z]|^set[A-Z]/.test(value)) continue;
      if (value.startsWith("C") && value.includes("@") && value.includes("L")) continue;
      if (/^(Filled|Outlined|Rounded|Sharp|TwoTone|AutoMirrored)\./i.test(value)) continue;
      if (/^(CC|N)\(/.test(value)) continue;
      if (/^\d+@\d+L\d+/.test(value)) continue;
      if (/\.kt#[a-z0-9]+$/.test(value)) continue;
      if (/^backStackEntry$|^composable$|^\$this\$/.test(value)) continue;

      seen.add(value);
      const relFile = filePath.replace(dir + "/", "");

      let context = "app string";
      if (/password|pass|pwd|secret|token|key|credential|auth/i.test(value)) context = "sensitive";
      else if (/firebase|database|admin|user|login|verify/i.test(value)) context = "auth-related";
      else if (/error|fail|invalid|wrong|incorrect|success|welcome/i.test(value)) context = "message";
      else if (/http|url|api|endpoint|\.com|\.app/i.test(value)) context = "network";

      results.push({ file: relFile, value, line: parseInt(lineNum), context });
    }
  } catch (e) {
    console.error("Error scanning plaintext strings:", e);
  }
  return results;
}

function parseBinaryManifest(manifestPath: string) {
  const buf = fs.readFileSync(manifestPath);
  const allStrings: string[] = [];
  for (let i = 0; i < buf.length - 1; i++) {
    if (buf[i] >= 0x20 && buf[i] <= 0x7E && buf[i + 1] === 0x00) {
      let str = '';
      let j = i;
      while (j < buf.length - 1 && buf[j] >= 0x20 && buf[j] <= 0x7E && buf[j + 1] === 0x00) {
        str += String.fromCharCode(buf[j]);
        j += 2;
      }
      if (str.length >= 3) allStrings.push(str);
      i = j;
    }
  }

  const packageName = allStrings.find(s => /^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/.test(s) && !s.includes('android') && !s.includes('google') && !s.includes('firebase') && !s.includes('androidx')) || "unknown";

  const activities = allStrings.filter(s =>
    s.includes('Activity') && s.includes('.') && !s.includes('android.') && !s.includes('google.')
  );

  const launcherActivity = activities.find(a => a.toLowerCase().includes('main')) ||
    activities.find(a => a.startsWith(packageName)) ||
    activities[0] || null;

  const permissions = allStrings.filter(s => s.startsWith('android.permission.'));

  return {
    packageName,
    launcherActivity,
    activities,
    permissions,
    services: [] as string[],
    receivers: [] as string[],
    providers: [] as string[],
    rawContent: allStrings.join('\n'),
    isBinaryManifest: true,
  };
}

function analyzeManifest(manifestPath: string, fallbackApkPath?: string) {
  const rawBytes = fs.readFileSync(manifestPath);
  const isBinary = rawBytes[0] !== 0x3C;

  if (isBinary) {
    return parseBinaryManifest(manifestPath);
  }

  const content = rawBytes.toString("utf-8");

  let launcherMatch: RegExpMatchArray | null = null;
  const actBlockRegex = /<activity\b[^>]*?[^\/]>([\s\S]*?)<\/activity>/g;
  let actBlock;
  while ((actBlock = actBlockRegex.exec(content)) !== null) {
    if (actBlock[1].includes("android.intent.action.MAIN") && actBlock[1].includes("android.intent.category.LAUNCHER")) {
      const nameMatch = actBlock[0].match(/android:name="([^"]+)"/);
      if (nameMatch) {
        launcherMatch = nameMatch;
        break;
      }
    }
  }

  const activities: string[] = [];
  const activityRegex = /<activity[^>]*android:name="([^"]+)"/g;
  let m;
  while ((m = activityRegex.exec(content)) !== null) {
    activities.push(m[1]);
  }

  const permissions: string[] = [];
  const permRegex = /<uses-permission[^>]*android:name="([^"]+)"/g;
  while ((m = permRegex.exec(content)) !== null) {
    permissions.push(m[1]);
  }

  const services: string[] = [];
  const svcRegex = /<service[^>]*android:name="([^"]+)"/g;
  while ((m = svcRegex.exec(content)) !== null) {
    services.push(m[1]);
  }

  const receivers: string[] = [];
  const rcvRegex = /<receiver[^>]*android:name="([^"]+)"/g;
  while ((m = rcvRegex.exec(content)) !== null) {
    receivers.push(m[1]);
  }

  const providers: string[] = [];
  const provRegex = /<provider[^>]*android:name="([^"]+)"/g;
  while ((m = provRegex.exec(content)) !== null) {
    providers.push(m[1]);
  }

  return {
    packageName: content.match(/package="([^"]+)"/)?.[1] || "unknown",
    launcherActivity: launcherMatch?.[1] || null,
    activities,
    permissions,
    services,
    receivers,
    providers,
    rawContent: content,
    isBinaryManifest: false,
  };
}

function searchForCredentials(decompiledDir: string): Array<{ type: string; value: string; location: string; context: string }> {
  const creds: Array<{ type: string; value: string; location: string; context: string }> = [];

  const stringsXmlPath = path.join(decompiledDir, "res/values/strings.xml");
  if (fs.existsSync(stringsXmlPath)) {
    const stringsContent = fs.readFileSync(stringsXmlPath, "utf-8");

    const patterns: [string, string, string][] = [
      ["google_api_key", "Google API Key", "Firebase/Google Services"],
      ["firebase_database_url", "Firebase Database URL", "Realtime Database"],
      ["google_storage_bucket", "Firebase Storage Bucket", "Cloud Storage"],
      ["google_app_id", "Google App ID", "Firebase App"],
      ["gcm_defaultSenderId", "GCM Sender ID", "Cloud Messaging"],
      ["google_crash_reporting_api_key", "Crash Reporting API Key", "Crashlytics"],
      ["project_id", "Firebase Project ID", "Firebase Project"],
    ];

    for (const [name, type, context] of patterns) {
      const match = stringsContent.match(new RegExp(`<string name="${name}">([^<]+)</string>`));
      if (match) {
        creds.push({ type, value: match[1], location: "res/values/strings.xml", context });
      }
    }
  }

  try {
    const smaliCreds = execSync(
      `grep -rn 'const-string' "${decompiledDir}" --include="*.smali" | grep -iE "(api.key|secret_key|auth_token|bearer|authorization)" | head -20 || true`,
      { maxBuffer: 10 * 1024 * 1024, encoding: "utf-8" }
    );
    for (const line of smaliCreds.split("\n").filter(Boolean)) {
      const match = line.match(/const-string\s+\w+,\s+"([^"]+)"/);
      if (match && match[1].length > 10) {
        const val = match[1];
        if (/^(Filled|Outlined|Rounded|Sharp|TwoTone|AutoMirrored)\./i.test(val)) continue;
        if (/^(androidx|android|com\.google|kotlin|java)\./i.test(val)) continue;
        if (/GeneratingTokens|MaterialIcons/i.test(val)) continue;
        creds.push({
          type: "Hardcoded Token/Key",
          value: val,
          location: line.split(":")[0]?.replace(decompiledDir + "/", "") || "smali",
          context: "Found in smali code",
        });
      }
    }
  } catch (e) {
    console.error("Error scanning smali credentials:", e);
  }

  return creds;
}

interface LoginFlowResult {
  type: string;
  loginDialogClass: string | null;
  loginActivityClass: string | null;
  mainActivityClass: string | null;
  firebasePath: string | null;
  firebaseDbRef: string | null;
  sharedPrefsName: string | null;
  loginCheckKey: string | null;
  loginCheckValue: string | null;
  passwordStorageKey: string | null;
  hardcodedPassword: string | null;
  hardcodedCredentials: Array<{ key: string; value: string; location: string }>;
  flowDescription: string[];
  patchTargets: Array<{ file: string; type: string; description: string }>;
}

function findMainContentActivity(manifest: any): string | null {
  const launcher = manifest.launcherActivity || "";
  const launcherBase = launcher.split(".").pop()?.toLowerCase() || "";
  const isLauncherGate = launcherBase.includes("pass") || launcherBase.includes("login") || launcherBase.includes("splash") || launcherBase.includes("auth");

  if (isLauncherGate) {
    for (const act of manifest.activities) {
      if (!act) continue;
      const base = act.split(".").pop()?.toLowerCase() || "";
      if (base === "mainactivity") return act;
    }
    for (const act of manifest.activities) {
      if (!act) continue;
      const base = act.split(".").pop()?.toLowerCase() || "";
      if (base.includes("main") || base.includes("home") || base.includes("dashboard")) return act;
    }
  }
  return launcher || null;
}

function analyzeLoginFlow(decompiledDir: string, manifest: any, encryptedStrings: any[]): LoginFlowResult {
  const result: LoginFlowResult = {
    type: "unknown",
    loginDialogClass: null,
    loginActivityClass: null,
    mainActivityClass: findMainContentActivity(manifest),
    firebasePath: null,
    firebaseDbRef: null,
    sharedPrefsName: null,
    loginCheckKey: null,
    loginCheckValue: null,
    passwordStorageKey: null,
    hardcodedPassword: null,
    hardcodedCredentials: [],
    flowDescription: [],
    patchTargets: [],
  };

  const packageName = manifest.packageName;
  const packagePath = packageName.replace(/\./g, "/");

  const launcherAct = manifest.launcherActivity || "";
  const launcherBaseName = launcherAct.split(".").pop()?.toLowerCase() || "";
  const isLauncherGate = launcherBaseName.includes("pass") || launcherBaseName.includes("splash") || launcherBaseName.includes("login") || launcherBaseName.includes("auth");

  if (isLauncherGate) {
    result.loginActivityClass = launcherAct;
  } else {
    for (const act of manifest.activities) {
      if (!act) continue;
      const baseName = act.split(".").pop()?.toLowerCase() || "";
      if (baseName.includes("login") || baseName.includes("auth") || baseName.includes("signin") || baseName.includes("pass")) {
        if (!result.loginActivityClass) result.loginActivityClass = act;
      }
    }
  }

  try {
    const loginFiles = execSync(
      `find "${decompiledDir}" -path "*/${packagePath}/*" -name "*.smali" | xargs grep -l -i "login\\|password\\|auth\\|credential" 2>/dev/null || true`,
      { maxBuffer: 10 * 1024 * 1024, encoding: "utf-8" }
    ).split("\n").filter(Boolean);

    const loginDialogFiles: string[] = [];
    const loginSmaliFiles: string[] = [];

    for (const f of loginFiles) {
      const basename = path.basename(f);
      if (basename.toLowerCase().includes("login") && basename.toLowerCase().includes("dialog")) {
        loginDialogFiles.push(f);
      }
      loginSmaliFiles.push(f);
    }

    if (result.loginActivityClass) {
      const gateBase = result.loginActivityClass.split(".").pop() || "";
      const gateFiles = execSync(
        `find "${decompiledDir}" -name "${gateBase}.smali" -type f 2>/dev/null || true`,
        { maxBuffer: 10 * 1024 * 1024, encoding: "utf-8" }
      ).trim().split("\n").filter(Boolean);
      for (const gf of gateFiles) {
        if (!loginSmaliFiles.includes(gf)) loginSmaliFiles.push(gf);
      }
    }

    if (loginDialogFiles.length > 0) {
      result.loginDialogClass = path.basename(loginDialogFiles[0], ".smali");
    }

    for (const smaliFile of loginSmaliFiles) {
      try {
        const content = fs.readFileSync(smaliFile, "utf-8");
        const relFile = smaliFile.replace(decompiledDir + "/", "");

        const sharedPrefMatch = content.match(/const-string\s+\w+,\s+"([^"]+)"[\s\S]{0,500}SharedPreferences/);
        if (sharedPrefMatch) {
          result.sharedPrefsName = sharedPrefMatch[1];
        }

        const prefsKeyMatches = content.matchAll(/const-string\s+\w+,\s+"(verify|isLoggedIn|is_logged|logged_in|auth_status|login_status|isAuthenticated)"/gi);
        for (const km of prefsKeyMatches) {
          result.loginCheckKey = km[1];
        }

        const prefsValueMatches = content.matchAll(/const-string\s+\w+,\s+"(ture|true|yes|1|authenticated)"/gi);
        for (const vm of prefsValueMatches) {
          result.loginCheckValue = vm[1];
        }

        const firebaseRefMatch = content.match(/const-string\s+\w+,\s+"(admin|users|setting|config|auth|password|guard|token|RR)"[\s\S]{0,200}getReference/);
        if (firebaseRefMatch) {
          result.firebaseDbRef = firebaseRefMatch[1];
        }

        const firebaseChildMatches = content.matchAll(/const-string\s+\w+,\s+"([^"]+)"[\s\S]{0,100}->child\(/g);
        for (const fc of firebaseChildMatches) {
          const childVal = fc[1];
          if (childVal === "password" || childVal === "setting" || childVal === "admin") {
            if (!result.firebasePath) result.firebasePath = "";
            result.firebasePath += `/${childVal}`;
          }
        }

        const passwordStrings = content.matchAll(/const-string\s+(\w+),\s+"([^"]+)"/g);
        const allStringsInFile: Array<{ reg: string; value: string; lineIdx: number }> = [];
        const contentLines = content.split("\n");

        for (let i = 0; i < contentLines.length; i++) {
          const csm = contentLines[i].match(/const-string\s+(\w+),\s+"([^"]+)"/);
          if (csm) {
            allStringsInFile.push({ reg: csm[1], value: csm[2], lineIdx: i });
          }
        }

        for (let si = 0; si < allStringsInFile.length; si++) {
          const s = allStringsInFile[si];
          if (/wrong.?password|incorrect.?password|invalid.?credential|invalid.?password/i.test(s.value)) {
            for (let ni = Math.max(0, si - 10); ni < si; ni++) {
              const nearby = allStringsInFile[ni];
              if (nearby && nearby.value &&
                !/(wrong|incorrect|invalid|password|error|enter|field|empty|admin|login|welcome|hacker|setting|child|snapshot|db|firebase|success|fail|delete|save|cancel|yes|no|ok|please|wait)/i.test(nearby.value) &&
                !/^(C\d|CC\(|L[a-z]|\$|it$|v\d|p\d)/.test(nearby.value) &&
                nearby.value.length >= 3 && nearby.value.length <= 40 &&
                /[a-zA-Z0-9]/.test(nearby.value)
              ) {
                result.hardcodedPassword = nearby.value;
                result.hardcodedCredentials.push({
                  key: "password",
                  value: nearby.value,
                  location: relFile + ":" + (nearby.lineIdx + 1),
                });
              }
            }
          }
        }

        if (content.includes("showLoginDialog") || content.includes("LoginDialog") || content.includes("AdminLoginDialog")) {
          result.patchTargets.push({
            file: relFile,
            type: "login_dialog_call",
            description: "Login dialog invocation",
          });
        }

        if (content.includes("if-nez") && (content.includes("showLoginDialog") || content.includes("LoginDialog"))) {
          result.patchTargets.push({
            file: relFile,
            type: "login_branch",
            description: "Conditional login check branch",
          });
        }

        const sharedPrefPut = content.match(/const-string\s+\w+,\s+"(AD_PAS|admin_pass|saved_password|auth_password)"/i);
        if (sharedPrefPut) {
          result.passwordStorageKey = sharedPrefPut[1];
        }
      } catch (e) {
      }
    }

    if (encryptedStrings.length > 0) {
      const decryptedMap: Record<string, string> = {};
      for (const s of encryptedStrings) {
        decryptedMap[s.encrypted] = s.decrypted;
      }

      for (const s of encryptedStrings) {
        if (s.file.includes("MainActivity$5") || s.file.includes("MainActivity$6") || s.file.includes("MainActivity$4")) {
          const nearby = encryptedStrings.filter(
            (other) => other.file === s.file && Math.abs(other.line - s.line) < 30
          );
          for (const n of nearby) {
            if (n.decrypted &&
              !/(Password|password|Wrong|Incorrect|true|false|Data|Cancel|OK|key|verify|ture|keys|data|Save|error|sms|id)/i.test(n.decrypted) &&
              /^[a-zA-Z0-9@#$%^&*!_\-+=]+$/.test(n.decrypted) &&
              n.decrypted.length >= 4 && n.decrypted.length <= 30
            ) {
              if (!result.hardcodedPassword) {
                result.hardcodedPassword = n.decrypted;
                result.hardcodedCredentials.push({
                  key: "password (encrypted)",
                  value: n.decrypted,
                  location: n.file + ":" + n.line,
                });
              }
              break;
            }
          }
          if (result.hardcodedPassword) break;
        }
      }

      if (!result.sharedPrefsName && decryptedMap["PjE/Xg=="]) result.sharedPrefsName = decryptedMap["PjE/Xg=="];
      if (!result.loginCheckKey && decryptedMap["IzE0RF4s"]) result.loginCheckKey = decryptedMap["IzE0RF4s"];
      if (!result.loginCheckValue && decryptedMap["ISE0SA=="]) result.loginCheckValue = decryptedMap["ISE0SA=="];
      if (!result.passwordStorageKey && decryptedMap["FBAZfXkG"]) result.passwordStorageKey = decryptedMap["FBAZfXkG"];
      if (!result.firebasePath && decryptedMap["BwY="]) result.firebasePath = "/" + decryptedMap["BwY="];
    }

  } catch (e) {
    console.error("Error analyzing login flow:", e);
  }

  let hasNativeLoginValidator = false;
  let hasTamperDetector = false;
  let hasAlertLogin = false;
  let hasCentralAuthConfig = false;
  try {
    const nativeFiles = execSync(
      `find "${decompiledDir}" -path "*/${packagePath}/*" \\( -name "NativeLoginValidator.smali" -o -name "TamperDetector.smali" -o -name "CentralAuthConfig.smali" \\) 2>/dev/null || true`,
      { encoding: "utf-8", maxBuffer: 10 * 1024 * 1024 }
    ).trim().split("\n").filter(Boolean);
    for (const nf of nativeFiles) {
      const bn = path.basename(nf);
      if (bn === "NativeLoginValidator.smali") hasNativeLoginValidator = true;
      if (bn === "TamperDetector.smali") hasTamperDetector = true;
      if (bn === "CentralAuthConfig.smali") hasCentralAuthConfig = true;
    }
    const mainSmali = findMainActivitySmali(decompiledDir, packageName);
    if (mainSmali && fs.existsSync(mainSmali)) {
      const mainContent = fs.readFileSync(mainSmali, "utf-8");
      if (mainContent.includes("_AlertLogin")) hasAlertLogin = true;
    }
  } catch (e) {}

  if (hasAlertLogin && (hasNativeLoginValidator || hasCentralAuthConfig || hasTamperDetector)) {
    result.type = "native_firebase_auth";
  } else if (result.loginDialogClass && result.firebasePath) {
    result.type = "firebase_dialog";
  } else if (result.loginActivityClass && result.firebaseDbRef) {
    result.type = "firebase_guard";
  } else if (result.loginActivityClass) {
    result.type = "login_activity";
  } else if (result.sharedPrefsName && result.loginCheckKey) {
    result.type = "shared_prefs";
  } else if (result.patchTargets.length > 0) {
    result.type = "detected";
  }

  const flow: string[] = [];
  const mainAct = result.mainActivityClass || "MainActivity";
  flow.push(`1. App starts at ${mainAct}`);

  if (result.type === "native_firebase_auth") {
    flow.push(`2. TamperDetector.checkTampering() verifies APK integrity`);
    flow.push(`3. expired() checks SharedPrefs "expDate" for license expiry`);
    flow.push(`4. _AlertLogin() shows Firebase email/password login dialog`);
    flow.push(`5. NativeLoginValidator validates via native library (libmihrk_login.so)`);
    flow.push(`6. CentralAuthConfig provides Firebase credentials from native code`);
    flow.push(`7. On success: sets "isLoggedIn"=true, stores expDate, dismisses dialog`);
  } else if (result.loginDialogClass) {
    flow.push(`2. Login dialog: ${result.loginDialogClass}`);
  }
  if (result.loginActivityClass) {
    flow.push(`2. Separate login activity: ${result.loginActivityClass}`);
  }

  if (result.sharedPrefsName) {
    flow.push(`${flow.length + 1}. Checks SharedPreferences("${result.sharedPrefsName}")`);
    if (result.loginCheckKey) {
      flow.push(`${flow.length + 1}. Key "${result.loginCheckKey}" compared to "${result.loginCheckValue || "true"}"`);
    }
    flow.push(`${flow.length + 1}. If not authenticated → shows login screen/dialog`);
  }

  if (result.firebaseDbRef) {
    flow.push(`${flow.length + 1}. Token/password checked against Firebase RTDB "/${result.firebaseDbRef}"`);
  }
  if (result.firebasePath && result.firebasePath !== `/${result.firebaseDbRef}`) {
    flow.push(`${flow.length + 1}. Password verified against Firebase RTDB path "${result.firebasePath}"`);
  }

  if (result.passwordStorageKey) {
    flow.push(`${flow.length + 1}. Password stored in SharedPreferences key "${result.passwordStorageKey}"`);
  }

  if (result.hardcodedPassword) {
    flow.push(`${flow.length + 1}. HARDCODED PASSWORD FOUND: "${result.hardcodedPassword}"`);
  }

  if (result.patchTargets.length > 0) {
    flow.push(`${flow.length + 1}. ${result.patchTargets.length} patch target(s) identified for login bypass`);
  }

  result.flowDescription = flow;
  return result;
}

function findMainActivitySmali(decompiledDir: string, packageName: string): string | null {
  const packagePath = packageName.replace(/\./g, "/");
  try {
    let found = execSync(
      `find "${decompiledDir}" -path "*/${packagePath}/MainActivity.smali" -type f 2>/dev/null | head -1`,
      { encoding: "utf-8" }
    ).trim();
    if (!found) {
      const pkgBase = packagePath.replace(/\/[^/]+$/, "");
      found = execSync(
        `find "${decompiledDir}" -path "*/${pkgBase}/*/MainActivity.smali" -type f 2>/dev/null | head -1`,
        { encoding: "utf-8" }
      ).trim();
    }
    if (!found) {
      found = execSync(
        `find "${decompiledDir}" -name "MainActivity.smali" -type f 2>/dev/null | head -1`,
        { encoding: "utf-8" }
      ).trim();
    }
    return found || null;
  } catch { return null; }
}

function genericSmaliPatch(decompiledDir: string, packageName: string, loginFlow: LoginFlowResult): { success: boolean; details: string[] } {
  const details: string[] = [];
  const packagePath = packageName.replace(/\./g, "/");
  const packageSmali = packageName.replace(/\./g, "/");

  const mainSmaliPath = findMainActivitySmali(decompiledDir, packageName);
  if (!mainSmaliPath) {
    details.push("WARNING: MainActivity.smali not found at expected path");

    try {
      const allMainActs = execSync(
        `find "${decompiledDir}" -name "MainActivity.smali" -type f 2>/dev/null`,
        { encoding: "utf-8" }
      ).trim().split("\n").filter(Boolean);

      if (allMainActs.length > 0) {
        details.push(`Found MainActivity.smali at: ${allMainActs[0].replace(decompiledDir + "/", "")}`);
      } else {
        details.push("No MainActivity.smali found in entire APK");
        return { success: false, details };
      }
    } catch {
      return { success: false, details };
    }
  }

  const actualMainPath = mainSmaliPath || "";
  if (!fs.existsSync(actualMainPath)) {
    return { success: false, details: ["MainActivity.smali file not accessible"] };
  }

  let content = fs.readFileSync(actualMainPath, "utf-8");
  let patched = false;

  if (loginFlow.type === "native_firebase_auth") {
    const alertLoginPattern = /\.method public _AlertLogin\(\)V[\s\S]*?\.end method/;
    if (alertLoginPattern.test(content)) {
      content = content.replace(alertLoginPattern,
        `.method public _AlertLogin()V\n    .locals 0\n    return-void\n.end method`
      );
      details.push("Neutralized _AlertLogin() → return-void (login dialog bypassed)");
      patched = true;
    }

    const expiredPattern = /\.method private expired\(\)V[\s\S]*?\.end method/;
    if (expiredPattern.test(content)) {
      content = content.replace(expiredPattern,
        `.method private expired()V\n    .locals 0\n    return-void\n.end method`
      );
      details.push("Neutralized expired() → return-void (expiry check bypassed)");
      patched = true;
    }

    const showPasswordDialogPattern = /\.method private showPasswordDialog\(Ljava\/lang\/String;Ljava\/lang\/String;Ljava\/lang\/Runnable;\)V[\s\S]*?\.end method/;
    if (showPasswordDialogPattern.test(content)) {
      content = content.replace(showPasswordDialogPattern,
        `.method private showPasswordDialog(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Runnable;)V\n    .locals 0\n    invoke-interface {p3}, Ljava/lang/Runnable;->run()V\n    return-void\n.end method`
      );
      details.push("Neutralized showPasswordDialog() → auto-run callback (password prompt bypassed)");
      patched = true;
    }

    try {
      const tamperDetectorFiles = execSync(
        `find "${decompiledDir}" -name "TamperDetector.smali" -type f 2>/dev/null || true`,
        { encoding: "utf-8" }
      ).trim().split("\n").filter(Boolean);
      for (const tdf of tamperDetectorFiles) {
        if (!fs.existsSync(tdf)) continue;
        let tdContent = fs.readFileSync(tdf, "utf-8");
        const checkTamperingPattern = /\.method public static checkTampering\(Landroid\/content\/Context;\)V[\s\S]*?\.end method/;
        if (checkTamperingPattern.test(tdContent)) {
          tdContent = tdContent.replace(checkTamperingPattern,
            `.method public static checkTampering(Landroid/content/Context;)V\n    .locals 0\n    return-void\n.end method`
          );
          fs.writeFileSync(tdf, tdContent, "utf-8");
          details.push("Neutralized TamperDetector.checkTampering() → return-void (tamper check bypassed)");
          patched = true;
        }
      }
    } catch (e) {
      details.push(`TamperDetector patch error: ${(e as Error).message}`);
    }

    try {
      const nativeValidatorFiles = execSync(
        `find "${decompiledDir}" -name "NativeLoginValidator.smali" -type f 2>/dev/null || true`,
        { encoding: "utf-8" }
      ).trim().split("\n").filter(Boolean);
      for (const nvf of nativeValidatorFiles) {
        if (!fs.existsSync(nvf)) continue;
        let nvContent = fs.readFileSync(nvf, "utf-8");
        const validatePasswordPattern = /\.method public static validatePassword\(Ljava\/lang\/String;Ljava\/lang\/String;\)Z[\s\S]*?\.end method/;
        if (validatePasswordPattern.test(nvContent)) {
          nvContent = nvContent.replace(validatePasswordPattern,
            `.method public static validatePassword(Ljava/lang/String;Ljava/lang/String;)Z\n    .locals 1\n    const/4 v0, 0x1\n    return v0\n.end method`
          );
          fs.writeFileSync(nvf, nvContent, "utf-8");
          details.push("Patched NativeLoginValidator.validatePassword() → always returns true");
          patched = true;
        }
      }
    } catch (e) {
      details.push(`NativeLoginValidator patch error: ${(e as Error).message}`);
    }

    fs.writeFileSync(actualMainPath, content, "utf-8");
    details.push(`Patches applied to ${path.basename(actualMainPath)}`);
    return { success: patched, details };
  }

  const showLoginDialogPattern = new RegExp(
    `invoke-virtual\\s+\\{p0\\},\\s+L${packageSmali}/MainActivity;->showLoginDialog\\(\\)V`,
    "g"
  );
  if (showLoginDialogPattern.test(content)) {
    content = content.replace(showLoginDialogPattern,
      `# PATCHED: Login dialog call removed (Flow Optimization)\n    # invoke-virtual {p0}, L${packageSmali}/MainActivity;->showLoginDialog()V`
    );
    details.push("Commented out showLoginDialog() call");
    patched = true;
  }

  const loginBranchPatterns = [
    /if-nez\s+v\d+,\s+:cond_\d+[\s\S]{0,500}showLoginDialog/,
    /if-eqz\s+v\d+,\s+:cond_\d+[\s\S]{0,500}showLoginDialog/,
    /if-nez\s+v\d+,\s+:cond_\d+[\s\S]{0,500}LoginDialog/,
    /if-eqz\s+v\d+,\s+:cond_\d+[\s\S]{0,500}LoginDialog/,
  ];

  for (const pattern of loginBranchPatterns) {
    const match = content.match(pattern);
    if (match) {
      const branchMatch = match[0].match(/(if-(?:nez|eqz)\s+v\d+,\s+:cond_\d+)/);
      if (branchMatch) {
        const condLabel = branchMatch[0].match(/:cond_\d+/)?.[0] || ":cond_0";
        content = content.replace(branchMatch[1],
          `goto ${condLabel}  # PATCHED: Always skip login check`
        );
        details.push(`Patched login branch: ${branchMatch[1]} → goto ${condLabel}`);
        patched = true;
        break;
      }
    }
  }

  const showLockPattern = /\.method public _show_lock\(\)V[\s\S]*?\.end method/;
  if (showLockPattern.test(content)) {
    content = content.replace(showLockPattern,
      `.method public _show_lock()V\n    .locals 0\n    # PATCHED: _show_lock bypassed (Flow Optimization)\n    return-void\n.end method`
    );
    details.push("Neutralized _show_lock() method in MainActivity");
    patched = true;
  }

  const showAdminDialogPattern = /\.method public showAdminDialog\(\)V[\s\S]*?\.end method/;
  if (showAdminDialogPattern.test(content)) {
    content = content.replace(showAdminDialogPattern,
      `.method public showAdminDialog()V\n    .locals 0\n    # PATCHED: showAdminDialog bypassed (Flow Optimization)\n    return-void\n.end method`
    );
    details.push("Neutralized showAdminDialog() method in MainActivity");
    patched = true;
  }

  if (!patched) {
    const adminLoginDialogPattern = new RegExp(
      `invoke-\\w+\\s+\\{[^}]*\\},\\s+L${packageSmali}/[^;]*AdminLoginDialog[^;]*;->[^(]+\\([^)]*\\)V`,
      "g"
    );
    if (adminLoginDialogPattern.test(content)) {
      content = content.replace(adminLoginDialogPattern, (match) => {
        return `# PATCHED: AdminLoginDialog call bypassed\n    # ${match}`;
      });
      details.push("Commented out AdminLoginDialog invocation in MainActivity");
      patched = true;
    }
  }

  if (!patched) {
    const anyLoginInvoke = content.match(
      /invoke-(?:virtual|static|direct)\s+\{[^}]*\},\s+[^;]*(?:login|Login|AdminLogin)[^;]*;->[^(]+\([^)]*\)V/g
    );
    if (anyLoginInvoke) {
      for (const inv of anyLoginInvoke) {
        content = content.replace(inv, `# PATCHED: Login call bypassed\n    # ${inv}`);
        details.push(`Commented out: ${inv.substring(0, 80)}...`);
        patched = true;
      }
    }
  }

  const mainSmaliDir = actualMainPath ? path.dirname(actualMainPath) : "";
  try {
    const innerClassCmd = mainSmaliDir
      ? `find "${mainSmaliDir}" -name "MainActivity\\$*.smali" -type f 2>/dev/null || true`
      : `find "${decompiledDir}" -name "MainActivity\\$*.smali" -type f 2>/dev/null || true`;
    const innerClasses = execSync(
      innerClassCmd,
      { encoding: "utf-8", maxBuffer: 10 * 1024 * 1024 }
    ).trim().split("\n").filter(Boolean);

    for (const icFile of innerClasses) {
      if (!fs.existsSync(icFile)) continue;
      let icContent = fs.readFileSync(icFile, "utf-8");
      const icName = path.basename(icFile);
      const icBefore = icContent;

      if (icContent.includes("_show_lock") || icContent.includes("showAdminDialog")) {
        const lockBranch = icContent.match(/(if-(?:nez|eqz)\s+v\d+,\s+:cond_\d+)[\s\S]{0,500}_show_lock/);
        if (lockBranch) {
          const condLabel = lockBranch[1].match(/:cond_\d+/)?.[0] || ":cond_0";
          icContent = icContent.replace(lockBranch[1], `goto ${condLabel}  # PATCHED: Skip _show_lock call`);
          details.push(`Patched _show_lock branch in ${icName}: → goto ${condLabel}`);
          patched = true;
        }

        const adminBranch = icContent.match(/(if-(?:nez|eqz)\s+v\d+,\s+:cond_\d+)[\s\S]{0,500}showAdminDialog/);
        if (adminBranch) {
          const condLabel = adminBranch[1].match(/:cond_\d+/)?.[0] || ":cond_0";
          icContent = icContent.replace(adminBranch[1], `goto ${condLabel}  # PATCHED: Skip showAdminDialog call`);
          details.push(`Patched showAdminDialog branch in ${icName}: → goto ${condLabel}`);
          patched = true;
        }

        const directLockCall = icContent.match(/invoke-virtual\s+\{[^}]*\},\s+L[^;]*MainActivity;->_show_lock\(\)V/g);
        if (directLockCall) {
          for (const call of directLockCall) {
            icContent = icContent.replace(call, `# PATCHED: ${call}`);
          }
          details.push(`Commented out _show_lock() calls in ${icName}`);
          patched = true;
        }

        const directAdminCall = icContent.match(/invoke-virtual\s+\{[^}]*\},\s+L[^;]*MainActivity;->showAdminDialog\(\)V/g);
        if (directAdminCall) {
          for (const call of directAdminCall) {
            icContent = icContent.replace(call, `# PATCHED: ${call}`);
          }
          details.push(`Commented out showAdminDialog() calls in ${icName}`);
          patched = true;
        }
      }

      if (icContent !== icBefore) {
        fs.writeFileSync(icFile, icContent, "utf-8");
      }
    }
  } catch (e) {
    details.push(`Inner class patch error: ${(e as Error).message}`);
  }

  if (!patched) {
    details.push("No standard login patterns found in MainActivity - attempting Compose/Kotlin pattern analysis");

    try {
      const loginDialogFiles = execSync(
        `find "${decompiledDir}" -name "*LoginDialog*.smali" -type f 2>/dev/null || true`,
        { encoding: "utf-8", maxBuffer: 10 * 1024 * 1024 }
      ).trim().split("\n").filter(Boolean);

      for (const ldf of loginDialogFiles) {
        if (!fs.existsSync(ldf)) continue;
        let ldContent = fs.readFileSync(ldf, "utf-8");
        const ldName = path.basename(ldf);

        const dialogMethodMatch = ldContent.match(
          /\.method public static final (AdminLoginDialog|LoginDialog|showLoginDialog)\(Lkotlin\/jvm\/functions\/Function1;Landroidx\/compose\/runtime\/Composer;I\)V[\s\S]*?\.end method/
        );
        if (dialogMethodMatch) {
          const methodName = dialogMethodMatch[1];
          const noopBody = `.method public static final ${methodName}(Lkotlin/jvm/functions/Function1;Landroidx/compose/runtime/Composer;I)V
    .locals 2
    # PATCHED: Login dialog bypassed - immediately call onLoginSuccess (Flow Optimization)
    const-string v0, ""
    invoke-interface {p0, v0}, Lkotlin/jvm/functions/Function1;->invoke(Ljava/lang/Object;)Ljava/lang/Object;
    return-void
.end method`;
          ldContent = ldContent.replace(dialogMethodMatch[0], noopBody);
          fs.writeFileSync(ldf, ldContent, "utf-8");
          details.push(`Replaced ${methodName}() body in ${ldName} → calls onLoginSuccess("") immediately`);
          patched = true;
        }
      }
    } catch (e) {
      details.push(`Compose analysis error: ${(e as Error).message}`);
    }
  }

  if (!patched && loginFlow.loginActivityClass) {
    const loginActBase = loginFlow.loginActivityClass.split(".").pop() || "";
    if (loginActBase !== "MainActivity") {
      try {
        const loginActFiles = execSync(
          `find "${decompiledDir}" -path "*/${packagePath}/*" -name "${loginActBase}.smali" -type f 2>/dev/null || true`,
          { encoding: "utf-8" }
        ).trim().split("\n").filter(Boolean);

        for (const loginActFile of loginActFiles) {
          let loginContent = fs.readFileSync(loginActFile, "utf-8");
          const relFile = loginActFile.replace(decompiledDir + "/", "");
          let loginPatched = false;

          const mainActTarget = loginFlow.mainActivityClass?.replace(/\./g, "/") || "";
          if (mainActTarget && loginContent.includes(`L${mainActTarget};`)) {
            const branchBeforeMain = loginContent.match(/(if-(?:nez|eqz)\s+v\d+,\s+:cond_\d+)[\s\S]{0,600}L[^;]*MainActivity/);
            if (branchBeforeMain) {
              const condLabel = branchBeforeMain[1].match(/:cond_\d+/)?.[0] || ":cond_0";
              loginContent = loginContent.replace(branchBeforeMain[1], `goto ${condLabel}  # PATCHED: Skip login gate`);
              details.push(`Patched login gate branch in ${path.basename(loginActFile)}`);
              loginPatched = true;
            }
          }

          const firebaseGuardBranch = loginContent.match(/(if-(?:nez|eqz)\s+v\d+,\s+:cond_\d+)[\s\S]{0,500}(?:guard|token|password|verify)/i);
          if (firebaseGuardBranch && !loginPatched) {
            const condLabel = firebaseGuardBranch[1].match(/:cond_\d+/)?.[0] || ":cond_0";
            loginContent = loginContent.replace(firebaseGuardBranch[1], `goto ${condLabel}  # PATCHED: Skip Firebase guard check`);
            details.push(`Patched Firebase guard in ${path.basename(loginActFile)}`);
            loginPatched = true;
          }

          if (loginPatched) {
            fs.writeFileSync(loginActFile, loginContent, "utf-8");
            patched = true;
          }
        }
      } catch (e) {
        details.push(`Login activity patch error: ${(e as Error).message}`);
      }
    }
  }

  if (loginFlow.sharedPrefsName && loginFlow.loginCheckKey) {
    const prefsPattern = new RegExp(
      `const-string\\s+(v\\d+),\\s+"${loginFlow.loginCheckKey.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`,
      "g"
    );
    const prefsMatch = content.match(prefsPattern);
    if (prefsMatch) {
      const targetValue = loginFlow.loginCheckValue || "true";
      const afterPrefs = content.indexOf(prefsMatch[0]);
      const nextChunk = content.substring(afterPrefs, afterPrefs + 500);
      const branchInChunk = nextChunk.match(/(if-(?:nez|eqz)\s+v\d+,\s+:cond_\d+)/);
      if (branchInChunk) {
        const condLabel = branchInChunk[0].match(/:cond_\d+/)?.[0] || ":cond_0";
        content = content.replace(branchInChunk[1], `goto ${condLabel}  # PATCHED: SharedPrefs login bypass`);
        details.push(`Patched SharedPreferences login check for key "${loginFlow.loginCheckKey}"`);
        patched = true;
      }
    }
  }

  fs.writeFileSync(actualMainPath, content, "utf-8");
  details.push(`${patched ? "Patches applied" : "No patches applied"} to ${path.basename(actualMainPath)}`);

  return { success: patched, details };
}

function genericManifestPatch(decompiledDir: string, loginFlow: LoginFlowResult): { success: boolean; details: string[] } {
  const details: string[] = [];
  const manifestPath = path.join(decompiledDir, "AndroidManifest.xml");

  if (!fs.existsSync(manifestPath)) {
    return { success: false, details: ["AndroidManifest.xml not found"] };
  }

  const rawBytes = fs.readFileSync(manifestPath);
  if (rawBytes[0] !== 0x3C) {
    return { success: true, details: ["Manifest is binary (NP Protect) — no manifest patching needed"] };
  }

  let content = rawBytes.toString("utf-8");
  let patched = false;

  const mainAct = loginFlow.mainActivityClass;
  const launcherAct = loginFlow.loginActivityClass;

  if (launcherAct && mainAct && launcherAct !== mainAct) {
    const launcherBaseName = launcherAct.split(".").pop()?.toLowerCase() || "";
    const isLauncherLoginGate = launcherBaseName.includes("pass") || launcherBaseName.includes("login") || launcherBaseName.includes("splash") || launcherBaseName.includes("auth");

    const launcherActRegex = launcherAct.replace(/\./g, "\\.");
    const currentLauncherHasIntentFilter = new RegExp(
      `<activity[^>]*android:name="${launcherActRegex}"[^>]*>[\\s\\S]*?<action android:name="android\\.intent\\.action\\.MAIN"[\\s\\S]*?</activity>`
    ).test(content);

    if (currentLauncherHasIntentFilter || isLauncherLoginGate) {
      const intentFilterBlock = `
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>`;

      content = content.replace(
        /<intent-filter>\s*<action android:name="android\.intent\.action\.MAIN"\s*\/>\s*<category android:name="android\.intent\.category\.LAUNCHER"\s*\/>\s*<\/intent-filter>/g,
        `<!-- REMOVED: Original LAUNCHER intent filter (Flow Optimization) -->`
      );

      const mainActRegex = mainAct.replace(/\./g, "\\.");
      const mainActSelfClosing = new RegExp(`(<activity[^>]*android:name="${mainActRegex}"[^/]*)\/>`);
      const mainActBlock = new RegExp(`(<activity[^>]*android:name="${mainActRegex}"[^>]*>)`);

      if (mainActSelfClosing.test(content)) {
        content = content.replace(mainActSelfClosing, `$1>${intentFilterBlock}\n        </activity>`);
        details.push(`Moved LAUNCHER intent from ${launcherAct.split(".").pop()} to ${mainAct.split(".").pop()}`);
        patched = true;
      } else if (mainActBlock.test(content)) {
        content = content.replace(mainActBlock, `$1${intentFilterBlock}`);
        details.push(`Added LAUNCHER intent to ${mainAct.split(".").pop()}`);
        patched = true;
      }
    }
  }

  if (!patched && mainAct) {
    const mainActRegex = mainAct.replace(/\./g, "\\.");
    const mainHasLauncher = new RegExp(
      `<activity[^>]*android:name="${mainActRegex}"[^>]*>[\\s\\S]*?android\\.intent\\.action\\.MAIN`
    ).test(content);
    if (mainHasLauncher) {
      details.push(`${mainAct.split(".").pop()} confirmed as LAUNCHER activity`);
    } else {
      details.push(`${mainAct.split(".").pop()} does not have LAUNCHER intent`);
    }
  }

  fs.writeFileSync(manifestPath, content, "utf-8");
  if (!patched) {
    details.push("No manifest changes needed — main activity is already launcher");
    patched = true;
  }
  return { success: patched, details };
}

function generateDebugKeystore(outputPath: string): boolean {
  try {
    if (fs.existsSync(outputPath)) fs.unlinkSync(outputPath);
    execSync(
      `keytool -genkeypair -v -keystore "${outputPath}" -storepass android -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Debug,OU=Debug,O=Debug,L=Debug,ST=Debug,C=US"`,
      { stdio: "pipe" }
    );
    return true;
  } catch (e) {
    console.error("Keystore generation failed:", e);
    return false;
  }
}

function injectAndFixApk(builtApkPath: string, originalApkPath: string): { injected: string[]; fixes: string[] } {
  const injected: string[] = [];
  const fixes: string[] = [];
  try {
    const builtZip = new AdmZip(builtApkPath);
    const originalZip = new AdmZip(originalApkPath);
    const newZip = new AdmZip();
    const builtEntryNames = new Set(builtZip.getEntries().map(e => e.entryName));

    for (const entry of builtZip.getEntries()) {
      if (entry.isDirectory) continue;
      const name = entry.entryName;
      const data = entry.getData();
      if (!data || data.length === 0) continue;

      const mustStore = name.endsWith(".so") || name === "resources.arsc" || name.endsWith(".arsc");

      if (mustStore && entry.header.method !== 0) {
        fixes.push(`Fixed compression: ${name} (DEFLATE→STORE)`);
      }

      newZip.addFile(name, data);
      if (mustStore) {
        const added = newZip.getEntry(name);
        if (added) added.header.method = 0;
      }
    }

    for (const origEntry of originalZip.getEntries()) {
      if (origEntry.isDirectory) continue;
      if (origEntry.entryName.startsWith("META-INF/")) continue;
      if (origEntry.entryName.endsWith(".dex")) continue;
      if (builtEntryNames.has(origEntry.entryName)) continue;
      if (/^res\/[a-zA-Z0-9]/.test(origEntry.entryName)) continue;
      if (origEntry.entryName === "resources.arsc") continue;
      if (origEntry.entryName === "AndroidManifest.xml") continue;

      const data = origEntry.getData();
      if (data && data.length > 0) {
        const mustStore = origEntry.entryName.endsWith(".so") || origEntry.entryName.endsWith(".arsc");
        newZip.addFile(origEntry.entryName, data);
        if (mustStore) {
          const added = newZip.getEntry(origEntry.entryName);
          if (added) added.header.method = 0;
        }
        injected.push(origEntry.entryName.length > 80
          ? origEntry.entryName.substring(0, 40) + "..." + ` (${(data.length / 1024).toFixed(0)}KB)`
          : origEntry.entryName);
      }
    }

    newZip.writeZip(builtApkPath);
  } catch (e) {
    injected.push(`error: ${(e as Error).message}`);
  }
  return { injected, fixes };
}

function rebuildAndSign(decompiledDir: string, outputApk: string): { success: boolean; details: string[]; outputPath?: string } {
  const details: string[] = [];
  const buildTmp = `/tmp/apk_build_${Date.now()}`;
  const builtPath = path.join(buildTmp, "built.apk");
  const signerJar = path.join(process.cwd(), "uber-apk-signer.jar");
  const debugKeystore = "/tmp/debug.keystore";

  try {
    fs.mkdirSync(buildTmp, { recursive: true });

    if (!fs.existsSync(debugKeystore)) {
      execSync(
        `keytool -genkeypair -v -keystore "${debugKeystore}" -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 -storepass android -keypass android -dname "CN=Android Debug,O=Android,C=US" 2>&1`,
        { encoding: "utf-8" }
      );
    }

    details.push("Building APK with apktool...");
    execSync(`apktool b "${decompiledDir}" -o "${builtPath}" 2>&1`, {
      maxBuffer: 50 * 1024 * 1024,
      encoding: "utf-8",
      timeout: 300000,
    });
    if (!fs.existsSync(builtPath)) {
      return { success: false, details: [...details, "apktool build produced no output APK"] };
    }
    details.push("APK built successfully");

    const sessionDir = path.dirname(decompiledDir);
    const originalApkFiles = fs.readdirSync(sessionDir).filter((f: string) =>
      f.endsWith(".apk") && !f.startsWith("fixed") && !f.startsWith("Optimized") && !f.startsWith("unsigned")
    );
    if (originalApkFiles.length > 0) {
      const originalApkPath = path.join(sessionDir, originalApkFiles[0]);
      const { injected, fixes } = injectAndFixApk(builtPath, originalApkPath);
      if (injected.length > 0) {
        details.push(`Injected ${injected.length} missing entries from original APK`);
        for (const entry of injected.slice(0, 5)) {
          details.push(`  + ${entry}`);
        }
        if (injected.length > 5) {
          details.push(`  + ... and ${injected.length - 5} more`);
        }
      }
      if (fixes.length > 0) {
        for (const fix of fixes) {
          details.push(fix);
        }
      }
    }

    details.push("Signing APK (V1 jarsigner + V2/V3 uber-apk-signer)...");

    execSync(
      `jarsigner -verbose -sigalg SHA256withRSA -digestalg SHA-256 -keystore "${debugKeystore}" -storepass android -keypass android "${builtPath}" androiddebugkey 2>&1`,
      { maxBuffer: 50 * 1024 * 1024, encoding: "utf-8", timeout: 120000 }
    );
    details.push("V1 signature applied (jarsigner)");

    try {
      const signOutput = execSync(
        `java -jar "${signerJar}" -a "${builtPath}" --allowResign --overwrite --skipZipAlign --ksDebug "${debugKeystore}" 2>&1`,
        { maxBuffer: 50 * 1024 * 1024, encoding: "utf-8", timeout: 120000 }
      );
      const v2Match = signOutput.match(/signature verified \[([^\]]+)\]/);
      const schemes = v2Match ? v2Match[1] : "v1, v2, v3";
      details.push(`V2+V3 signature applied [${schemes}]`);
    } catch (e: any) {
      details.push("V2/V3 signing note: " + (e.message || "").substring(0, 100));
    }

    const finalPath = path.join(WORKSPACE, outputApk);
    ensureDir(path.dirname(finalPath));
    fs.copyFileSync(builtPath, finalPath);
    details.push(`Final output: ${outputApk}`);

    try { fs.rmSync(buildTmp, { recursive: true, force: true }); } catch(e) {}

    return { success: true, details, outputPath: finalPath };
  } catch (e: any) {
    details.push(`Build/Sign error: ${e.message}`);
    try { fs.rmSync(buildTmp, { recursive: true, force: true }); } catch(e2) {}
    return { success: false, details };
  }
}

export async function registerRoutes(
  httpServer: Server,
  app: Express
): Promise<Server> {

  ensureDir(WORKSPACE);
  ensureDir("/tmp/apk_uploads");

  function cleanupOldSessions() {
    try {
      const entries = fs.readdirSync(WORKSPACE);
      const sessions = entries.filter((e: string) => {
        const p = path.join(WORKSPACE, e);
        return fs.statSync(p).isDirectory() && /^[a-z0-9]+$/.test(e);
      });
      if (sessions.length > 3) {
        const sorted = sessions.sort((a: string, b: string) => {
          return fs.statSync(path.join(WORKSPACE, a)).mtimeMs - fs.statSync(path.join(WORKSPACE, b)).mtimeMs;
        });
        const toRemove = sorted.slice(0, sorted.length - 3);
        for (const s of toRemove) {
          fs.rmSync(path.join(WORKSPACE, s), { recursive: true, force: true });
        }
      }
    } catch (e) {}
  }

  app.post("/api/upload", upload.single("apk"), async (req: Request, res: Response) => {
    try {
      cleanupOldSessions();

      const file = (req as any).file;
      if (!file) {
        return res.status(400).json({ error: "No APK file uploaded" });
      }

      const sessionId = Date.now().toString(36) + Math.random().toString(36).substring(2, 8);
      const sessionDir = path.join(WORKSPACE, sessionId);
      ensureDir(sessionDir);

      const apkPath = path.join(sessionDir, file.originalname || "app.apk");
      fs.renameSync(file.path, apkPath);

      res.json({
        sessionId,
        fileName: file.originalname,
        fileSize: file.size,
        message: "APK uploaded successfully",
      });
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  });

  app.post("/api/decompile/:sessionId", async (req: Request, res: Response) => {
    try {
      const { sessionId } = req.params;
      if (!validateSessionId(sessionId)) {
        return res.status(400).json({ error: "Invalid session ID" });
      }
      const sessionDir = path.join(WORKSPACE, sessionId);

      if (!fs.existsSync(sessionDir)) {
        return res.status(404).json({ error: "Session not found" });
      }

      const apkFiles = fs.readdirSync(sessionDir).filter((f: string) => f.endsWith(".apk"));
      if (apkFiles.length === 0) {
        return res.status(404).json({ error: "No APK file found in session" });
      }

      const apkPath = path.join(sessionDir, apkFiles[0]);
      const rawDir = path.join(sessionDir, "raw");
      const fixedApk = path.join(sessionDir, "fixed.apk");
      const decompiledDir = path.join(sessionDir, "decompiled");

      ensureDir(rawDir);

      const steps: string[] = [];

      steps.push("Extracting and re-packaging APK for compatibility...");
      try {
        const origZip = new AdmZip(apkPath);
        const fixZip = new AdmZip();
        for (const entry of origZip.getEntries()) {
          if (entry.isDirectory) continue;
          const data = entry.getData();
          if (data && data.length > 0) {
            fixZip.addFile(entry.entryName, data, "", entry.header.method);
          }
        }
        fixZip.writeZip(fixedApk);
        steps.push("APK re-packaged with all entries preserved (including Unicode paths)");
      } catch (admZipErr: any) {
        steps.push("AdmZip re-pack failed, falling back to unzip+zip...");
        try {
          execSync(`unzip -o "${apkPath}" -d "${rawDir}" 2>&1`, {
            maxBuffer: 50 * 1024 * 1024,
            encoding: "utf-8",
          });
        } catch (unzipErr: any) {
          const extractedFiles = fs.readdirSync(rawDir);
          if (extractedFiles.length === 0) {
            throw new Error("Failed to extract APK: " + (unzipErr.message || "unknown error"));
          }
        }
        execSync(`cd "${rawDir}" && zip -r "${fixedApk}" . 2>&1`, {
          maxBuffer: 50 * 1024 * 1024,
          encoding: "utf-8",
        });
        steps.push("ZIP headers fixed (fallback method)");
      }

      let isNpProtect = false;
      try {
        const checkZip = new AdmZip(fixedApk);
        isNpProtect = checkZip.getEntries().some((e: any) =>
          e.entryName.includes("libnp_protect") || e.entryName.includes("np/protect")
        );
      } catch (e) {}

      const apktoolFlags = isNpProtect ? '-r' : '';
      if (isNpProtect) {
        steps.push("NP Protect detected — preserving original resources (no decode)");
      }

      steps.push("Decompiling with apktool...");
      const apktoolOutput = execSync(
        `apktool d ${apktoolFlags} "${fixedApk}" -o "${decompiledDir}" -f 2>&1`,
        { maxBuffer: 50 * 1024 * 1024, encoding: "utf-8", timeout: 300000 }
      );
      steps.push("Decompilation complete");

      const dexCount = apktoolOutput.split("\n").filter((l: string) => l.includes("Baksmaling")).length;
      steps.push(`Processed ${dexCount} DEX files`);

      const smaliCount = execSync(
        `find "${decompiledDir}" -name "*.smali" -type f | wc -l`,
        { encoding: "utf-8" }
      ).trim();
      steps.push(`Found ${smaliCount} smali files`);

      res.json({
        success: true,
        steps,
        dexCount,
        smaliFiles: parseInt(smaliCount) || 0,
        message: "APK decompiled successfully",
      });
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  });

  app.get("/api/analyze/:sessionId", async (req: Request, res: Response) => {
    try {
      const { sessionId } = req.params;
      if (!validateSessionId(sessionId)) {
        return res.status(400).json({ error: "Invalid session ID" });
      }
      const decompiledDir = path.join(WORKSPACE, sessionId, "decompiled");

      if (!fs.existsSync(decompiledDir)) {
        return res.status(404).json({ error: "Decompiled data not found. Run decompile first." });
      }

      const manifestPath = path.join(decompiledDir, "AndroidManifest.xml");
      const sessionDir = path.join(WORKSPACE, sessionId);
      const fixedApkPath = path.join(sessionDir, "fixed.apk");
      const manifest = analyzeManifest(manifestPath, fs.existsSync(fixedApkPath) ? fixedApkPath : undefined);
      const credentials = searchForCredentials(decompiledDir);
      const encryptedStrings = findAllEncryptedStrings(decompiledDir);
      const plaintextStrings = findPlaintextStrings(decompiledDir, manifest.packageName);
      const loginFlow = analyzeLoginFlow(decompiledDir, manifest, encryptedStrings);

      const uniqueDecrypted = [...new Map(encryptedStrings.map((s) => [s.encrypted, s])).values()];

      const sensitiveStrings = plaintextStrings.filter(s => s.context === "sensitive" || s.context === "auth-related");
      const messageStrings = plaintextStrings.filter(s => s.context === "message");

      res.json({
        manifest: {
          packageName: manifest.packageName,
          launcherActivity: manifest.launcherActivity,
          activities: manifest.activities,
          permissions: manifest.permissions,
          services: manifest.services,
          receivers: manifest.receivers,
          providers: manifest.providers,
        },
        credentials,
        encryptedStrings: uniqueDecrypted.slice(0, 100),
        plaintextStrings: plaintextStrings.slice(0, 200),
        sensitiveStrings: sensitiveStrings.slice(0, 50),
        messageStrings: messageStrings.slice(0, 50),
        loginFlow,
        totalEncryptedStrings: encryptedStrings.length,
        totalPlaintextStrings: plaintextStrings.length,
      });
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  });

  app.post("/api/patch/:sessionId", async (req: Request, res: Response) => {
    try {
      const { sessionId } = req.params;
      if (!validateSessionId(sessionId)) {
        return res.status(400).json({ error: "Invalid session ID" });
      }
      const decompiledDir = path.join(WORKSPACE, sessionId, "decompiled");

      if (!fs.existsSync(decompiledDir)) {
        return res.status(404).json({ error: "Decompiled data not found" });
      }

      const manifestPath = path.join(decompiledDir, "AndroidManifest.xml");
      const patchSessionDir = path.join(WORKSPACE, sessionId);
      const patchFixedApk = path.join(patchSessionDir, "fixed.apk");
      const manifest = analyzeManifest(manifestPath, fs.existsSync(patchFixedApk) ? patchFixedApk : undefined);
      const encryptedStrings = findAllEncryptedStrings(decompiledDir);
      const loginFlow = analyzeLoginFlow(decompiledDir, manifest, encryptedStrings);

      const steps: string[] = [];

      steps.push("--- Smali Logic Patch ---");
      const smaliResult = genericSmaliPatch(decompiledDir, manifest.packageName, loginFlow);
      steps.push(...smaliResult.details);

      steps.push("--- Manifest Routing Patch ---");
      const manifestResult = genericManifestPatch(decompiledDir, loginFlow);
      steps.push(...manifestResult.details);

      res.json({
        success: smaliResult.success || manifestResult.success,
        steps,
      });
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  });

  app.post("/api/build/:sessionId", async (req: Request, res: Response) => {
    try {
      const { sessionId } = req.params;
      if (!validateSessionId(sessionId)) {
        return res.status(400).json({ error: "Invalid session ID" });
      }
      const decompiledDir = path.join(WORKSPACE, sessionId, "decompiled");

      if (!fs.existsSync(decompiledDir)) {
        return res.status(404).json({ error: "Decompiled data not found" });
      }

      const sessionDir = path.join(WORKSPACE, sessionId);
      const apkFiles = fs.readdirSync(sessionDir).filter((f: string) => f.endsWith(".apk") && !f.includes("fixed") && !f.includes("unsigned") && !f.includes("Optimized"));
      const originalName = apkFiles[0] || "app.apk";
      const outputName = `Optimized_${originalName}`;

      const result = rebuildAndSign(decompiledDir, path.join(sessionId, outputName));

      res.json({
        success: result.success,
        steps: result.details,
        downloadPath: result.success ? `/api/download/${sessionId}/${outputName}` : null,
      });
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  });

  app.get("/api/download/:sessionId/:filename", (req: Request, res: Response) => {
    const { sessionId, filename } = req.params;
    if (!validateSessionId(sessionId)) {
      return res.status(400).json({ error: "Invalid session ID" });
    }
    if (!/^[^/\\]+\.apk$/u.test(filename)) {
      return res.status(400).json({ error: "Invalid filename" });
    }
    const filePath = path.join(WORKSPACE, sessionId, filename);
    if (!filePath.startsWith(path.join(WORKSPACE, sessionId))) {
      return res.status(403).json({ error: "Access denied" });
    }

    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: "File not found" });
    }

    res.download(filePath, filename);
  });

  app.get("/api/files/:sessionId", (req: Request, res: Response) => {
    try {
      const { sessionId } = req.params;
      if (!validateSessionId(sessionId)) {
        return res.status(400).json({ error: "Invalid session ID" });
      }
      const decompiledDir = path.join(WORKSPACE, sessionId, "decompiled");

      if (!fs.existsSync(decompiledDir)) {
        return res.status(404).json({ error: "Decompiled data not found" });
      }

      const filePath = req.query.path as string;

      if (filePath) {
        const fullPath = path.join(decompiledDir, filePath);
        if (!fullPath.startsWith(decompiledDir)) {
          return res.status(403).json({ error: "Access denied" });
        }
        if (!fs.existsSync(fullPath)) {
          return res.status(404).json({ error: "File not found" });
        }
        const stat = fs.statSync(fullPath);
        if (stat.isDirectory()) {
          const entries = fs.readdirSync(fullPath).map((name: string) => {
            const entryPath = path.join(fullPath, name);
            const entryStat = fs.statSync(entryPath);
            return {
              name,
              type: entryStat.isDirectory() ? "directory" : "file",
              size: entryStat.size,
            };
          });
          return res.json({ type: "directory", entries });
        } else {
          if (stat.size > 500000) {
            return res.json({ type: "file", content: "[File too large to display]", size: stat.size });
          }
          const content = fs.readFileSync(fullPath, "utf-8");
          return res.json({ type: "file", content, size: stat.size });
        }
      }

      const entries = fs.readdirSync(decompiledDir).map((name: string) => {
        const entryPath = path.join(decompiledDir, name);
        const stat = fs.statSync(entryPath);
        return {
          name,
          type: stat.isDirectory() ? "directory" : "file",
          size: stat.size,
        };
      });
      res.json({ type: "directory", entries });
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  });

  return httpServer;
}

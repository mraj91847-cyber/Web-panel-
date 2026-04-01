# Flow Optimizer - APK Analysis & Patching Tool

## Overview
Web-based tool for analyzing and patching Android APKs. Decompiles APKs using apktool, analyzes login flows, decrypts obfuscated strings, finds hardcoded credentials, and bypasses login screens via Smali patching.

## Architecture
- **Frontend**: React + Vite + Tailwind CSS + shadcn/ui (client/)
- **Backend**: Express.js API server (server/)
- **Shared**: Schema types (shared/schema.ts)

## Key Features
- APK upload, decompilation (apktool), and analysis
- Encrypted string decryption (StringFog XOR with "UTF-8" key)
- Login flow detection and classification
- Smali patching for login bypass
- APK rebuild and signing (V1+V2+V3)
- File browser for decompiled APK contents

## URL Structure
- Frontend: served from root /
- API endpoints: /api/upload, /api/decompile/:id, /api/analyze/:id, /api/patch/:id, /api/build/:id, /api/download/:id/:filename, /api/files/:id

## Dependencies
### System Tools
- Java 17+ (for apktool and uber-apk-signer)
- apktool 2.9.3 (APK decompilation/rebuild)
- uber-apk-signer 1.3.0 (V1+V2+V3 APK signing)
- unzip, zip
- Node packages: multer, adm-zip, xml2js

## Processing Notes
- APKs re-packaged using AdmZip (preserves Unicode/obfuscated paths that unzip can't handle, e.g. NP Protect)
- After apktool rebuild, injectAndFixApk() copies missing assets/files from original APK AND fixes compression methods
- Skip injecting `res/` entries that start with alphanumeric (these are obfuscated resource names apktool already decoded)
- CRITICAL: .so native libs and resources.arsc MUST use STORE (method 0) not DEFLATE — Android requires uncompressed for mmap
- AdmZip addFile() ignores method param; must set entry.header.method = 0 AFTER addFile()
- Build output goes to `/tmp/apk_build_<timestamp>/` to avoid apktool "Unable to rename temporary file" bug
- Workspace: `/tmp/apk_processing` with session-based subdirectories
- CSS uses `H S% L%` format for Tailwind v4 color variables
- Font: JetBrains Mono for terminal, Inter for UI text
- Login flow types: `native_firebase_auth`, `firebase_dialog`, `firebase_guard`, `login_activity`, `shared_prefs`, `detected`, `unknown`
- native_firebase_auth: NativeLoginValidator (native SO lib) + CentralAuthConfig + TamperDetector + _AlertLogin + expired() — neutralize all 5 methods
- Launcher detection: Uses `<activity>...</activity>` block matching (excludes self-closing `/>` tags) to correctly identify the LAUNCHER activity
- Gate activity detection: If launcher name contains "pass", "login", "splash", "auth", it's treated as a gate; findMainContentActivity() returns the real content activity (MainActivity/Home/Dashboard)
- Manifest patching: Removes `<intent-filter>` with MAIN+LAUNCHER from gate activity and adds it to the real content activity
- Signing: V1 via jarsigner + V2/V3 via uber-apk-signer (both use same debug keystore at /tmp/debug.keystore)
- uber-apk-signer at `/home/runner/workspace/uber-apk-signer.jar` — flags: `--skipZipAlign --allowResign --overwrite`
- Compose patching: Replace AdminLoginDialog() function body to call onLoginSuccess("") immediately (don't patch call sites - breaks Compose group tracking)
- _show_lock / showAdminDialog: Neutralize methods in MainActivity.smali (replace with return-void) + comment out calls in inner classes
- IMPORTANT: User must uninstall original app before installing re-signed APK (different signing key causes "Installation failed")

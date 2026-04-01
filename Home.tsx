import { useState, useRef, useEffect } from "react";
import { Upload, Play, Terminal, FileCode2, ShieldAlert, Cpu, ChevronRight, Download, Search, FolderTree, Key, Eye, EyeOff, AlertTriangle, CheckCircle2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription, CardFooter } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { useToast } from "@/hooks/use-toast";

interface AnalysisResult {
  manifest: {
    packageName: string;
    launcherActivity: string | null;
    activities: string[];
    permissions: string[];
    services: string[];
    receivers: string[];
    providers: string[];
  };
  credentials: Array<{ type: string; value: string; location: string; context: string }>;
  encryptedStrings: Array<{ file: string; encrypted: string; decrypted: string; line: number }>;
  plaintextStrings: Array<{ file: string; value: string; line: number; context: string }>;
  sensitiveStrings: Array<{ file: string; value: string; line: number; context: string }>;
  messageStrings: Array<{ file: string; value: string; line: number; context: string }>;
  loginFlow: {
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
  };
  totalEncryptedStrings: number;
  totalPlaintextStrings: number;
}

interface FileEntry {
  name: string;
  type: "file" | "directory";
  size: number;
}

export default function Home() {
  const [file, setFile] = useState<File | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [currentStep, setCurrentStep] = useState("");
  const [progress, setProgress] = useState(0);
  const [logs, setLogs] = useState<string[]>([]);
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);
  const [downloadUrl, setDownloadUrl] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState("terminal");
  const [fileBrowser, setFileBrowser] = useState<{ path: string; entries: FileEntry[] } | null>(null);
  const [fileContent, setFileContent] = useState<{ path: string; content: string } | null>(null);
  const [showValues, setShowValues] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const { toast } = useToast();

  const addLog = (message: string) => {
    setLogs(prev => [...prev, `[${new Date().toLocaleTimeString().split(' ')[0]}] ${message}`]);
  };

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const selectedFile = e.target.files[0];
      if (selectedFile.name.endsWith('.apk')) {
        setFile(selectedFile);
        setSessionId(null);
        setAnalysis(null);
        setDownloadUrl(null);
        setLogs([]);
        setFileBrowser(null);
        setFileContent(null);
        addLog(`Target loaded: ${selectedFile.name} (${(selectedFile.size / 1024 / 1024).toFixed(2)} MB)`);
      } else {
        toast({ title: "Invalid file", description: "Only APK files are accepted.", variant: "destructive" });
      }
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const droppedFile = e.dataTransfer.files[0];
      if (droppedFile.name.endsWith('.apk')) {
        setFile(droppedFile);
        setSessionId(null);
        setAnalysis(null);
        setDownloadUrl(null);
        setLogs([]);
        setFileBrowser(null);
        setFileContent(null);
        addLog(`Target loaded: ${droppedFile.name} (${(droppedFile.size / 1024 / 1024).toFixed(2)} MB)`);
      } else {
        toast({ title: "Invalid file", description: "Only APK files are accepted.", variant: "destructive" });
      }
    }
  };

  const runFullPipeline = async () => {
    if (!file) return;

    setIsProcessing(true);
    setProgress(0);
    setLogs([]);
    setAnalysis(null);
    setDownloadUrl(null);
    setActiveTab("terminal");

    try {
      addLog("--- Flow Optimization Pipeline Started ---");

      // Step 1: Upload
      setCurrentStep("Uploading APK...");
      addLog("[Step 1/5] Uploading APK to server...");
      setProgress(5);

      const formData = new FormData();
      formData.append("apk", file);
      const uploadRes = await fetch("/api/upload", { method: "POST", body: formData });
      const uploadData = await uploadRes.json();

      if (!uploadRes.ok) throw new Error(uploadData.error);
      setSessionId(uploadData.sessionId);
      addLog(`Upload complete. Session: ${uploadData.sessionId}`);
      setProgress(15);

      // Step 2: Decompile
      setCurrentStep("Decompiling APK...");
      addLog("[Step 2/5] Decompiling APK with apktool...");
      setProgress(20);

      const decompileRes = await fetch(`/api/decompile/${uploadData.sessionId}`, { method: "POST" });
      const decompileData = await decompileRes.json();

      if (!decompileRes.ok) throw new Error(decompileData.error);
      decompileData.steps.forEach((s: string) => addLog(`  ${s}`));
      addLog(`Decompiled ${decompileData.dexCount} DEX files`);
      setProgress(45);

      // Step 3: Analyze
      setCurrentStep("Analyzing login flow...");
      addLog("[Step 3/5] Analyzing APK structure, manifest, and encrypted strings...");
      setProgress(50);

      const analyzeRes = await fetch(`/api/analyze/${uploadData.sessionId}`);
      const analyzeData = await analyzeRes.json();

      if (!analyzeRes.ok) throw new Error(analyzeData.error);
      setAnalysis(analyzeData);

      addLog(`Package: ${analyzeData.manifest.packageName}`);
      addLog(`Launcher: ${analyzeData.manifest.launcherActivity}`);
      addLog(`Activities found: ${analyzeData.manifest.activities.length}`);
      addLog(`Encrypted strings decoded: ${analyzeData.totalEncryptedStrings}`);
      addLog(`Credentials found: ${analyzeData.credentials.length}`);

      if (analyzeData.loginFlow) {
        addLog("--- Login Flow Analysis ---");
        analyzeData.loginFlow.flowDescription.forEach((s: string) => addLog(`  ${s}`));
      }
      setProgress(60);

      // Step 4: Patch
      setCurrentStep("Applying patches...");
      addLog("[Step 4/5] Applying Smali patches and Manifest routing...");
      setProgress(65);

      const patchRes = await fetch(`/api/patch/${uploadData.sessionId}`, { method: "POST" });
      const patchData = await patchRes.json();

      if (!patchRes.ok) throw new Error(patchData.error);
      patchData.steps.forEach((s: string) => addLog(`  ${s}`));
      setProgress(75);

      // Step 5: Build
      setCurrentStep("Rebuilding APK...");
      addLog("[Step 5/5] Rebuilding and signing APK...");
      setProgress(80);

      const buildRes = await fetch(`/api/build/${uploadData.sessionId}`, { method: "POST" });
      const buildData = await buildRes.json();

      if (!buildRes.ok) throw new Error(buildData.error);
      buildData.steps.forEach((s: string) => addLog(`  ${s}`));

      if (buildData.downloadPath) {
        setDownloadUrl(buildData.downloadPath);
        addLog(`[DONE] Optimized APK ready for download!`);
      } else {
        addLog("[WARNING] Build completed but download path not available");
      }
      setProgress(100);

      toast({ title: "Pipeline Complete", description: "APK has been analyzed, patched, and rebuilt." });
    } catch (e: any) {
      addLog(`[ERROR] ${e.message}`);
      toast({ title: "Error", description: e.message, variant: "destructive" });
    } finally {
      setIsProcessing(false);
      setCurrentStep("");
    }
  };

  const browseFiles = async (browsePath: string = "") => {
    if (!sessionId) return;
    try {
      const url = browsePath
        ? `/api/files/${sessionId}?path=${encodeURIComponent(browsePath)}`
        : `/api/files/${sessionId}`;
      const res = await fetch(url);
      const data = await res.json();

      if (data.type === "directory") {
        setFileBrowser({ path: browsePath, entries: data.entries });
        setFileContent(null);
        setActiveTab("files");
      } else if (data.type === "file") {
        setFileContent({ path: browsePath, content: data.content });
        setActiveTab("files");
      }
    } catch (e: any) {
      toast({ title: "Error", description: e.message, variant: "destructive" });
    }
  };

  return (
    <div className="min-h-screen bg-background text-foreground p-4 md:p-6 font-sans">
      <div className="max-w-7xl mx-auto space-y-6">

        <header className="flex items-center justify-between border-b border-border/50 pb-4 mb-6 mt-2">
          <div className="flex items-center gap-3">
            <div className="h-10 w-10 bg-primary/20 rounded-lg flex items-center justify-center border border-primary/30 shadow-[0_0_15px_rgba(22,163,74,0.15)]">
              <Cpu className="text-primary h-6 w-6" data-testid="icon-cpu" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-tight" data-testid="text-title">Flow Optimizer</h1>
              <p className="text-sm text-muted-foreground font-mono">APK Activity Routing & Smali Patcher</p>
            </div>
          </div>
          <span className="px-3 py-1 rounded-full bg-primary/10 text-primary text-xs font-mono border border-primary/20 flex items-center gap-2" data-testid="status-ready">
            <span className="h-2 w-2 rounded-full bg-primary animate-[pulse_2s_ease-in-out_infinite]"></span>
            {isProcessing ? currentStep : "System Ready"}
          </span>
        </header>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-4 space-y-4">
            {/* Upload Card */}
            <Card className="border-border/50 bg-card/50 backdrop-blur-sm shadow-xl">
              <CardHeader className="pb-3">
                <CardTitle className="flex items-center gap-2 text-lg">
                  <FileCode2 className="h-5 w-5 text-primary" />
                  Target Package
                </CardTitle>
                <CardDescription>Upload the APK for real decompilation and analysis.</CardDescription>
              </CardHeader>
              <CardContent>
                <label
                  className={`block border-2 border-dashed rounded-xl p-6 text-center transition-all cursor-pointer ${file ? 'border-primary/50 bg-primary/5' : 'border-border hover:border-primary/30 hover:bg-muted/50'}`}
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={handleDrop}
                  data-testid="input-file-drop"
                >
                  <input type="file" className="hidden" accept=".apk" onChange={handleFileChange} data-testid="input-file" />
                  <Upload className={`h-8 w-8 mx-auto mb-3 ${file ? 'text-primary' : 'text-muted-foreground'}`} />
                  {file ? (
                    <div className="space-y-1">
                      <p className="font-medium text-sm text-primary break-all" data-testid="text-filename">{file.name}</p>
                      <p className="text-xs text-muted-foreground">{(file.size / 1024 / 1024).toFixed(2)} MB</p>
                    </div>
                  ) : (
                    <div className="space-y-1">
                      <p className="text-sm font-medium">Drag & Drop APK here</p>
                      <p className="text-xs text-muted-foreground">or click to browse</p>
                    </div>
                  )}
                </label>
              </CardContent>
              <CardFooter className="flex flex-col gap-2">
                {downloadUrl ? (
                  <div className="w-full space-y-2">
                    <a href={downloadUrl} download className="w-full block">
                      <Button className="w-full bg-blue-600 text-white hover:bg-blue-700 font-mono shadow-[0_0_15px_rgba(37,99,235,0.3)]" data-testid="button-download">
                        <Download className="mr-2 h-4 w-4" />
                        Download Optimized APK
                      </Button>
                    </a>
                    <p className="text-xs text-yellow-400/80 text-center font-mono px-2" data-testid="text-install-note">
                      <AlertTriangle className="inline h-3 w-3 mr-1" />
                      Uninstall the original app before installing — re-signed APK uses a different key
                    </p>
                  </div>
                ) : (
                  <Button
                    onClick={runFullPipeline}
                    disabled={!file || isProcessing}
                    className="w-full bg-primary text-primary-foreground hover:bg-primary/90 font-mono shadow-[0_0_15px_rgba(22,163,74,0.3)] hover:shadow-[0_0_25px_rgba(22,163,74,0.4)] transition-all"
                    data-testid="button-optimize"
                  >
                    {isProcessing ? (
                      <><span className="animate-spin mr-2">⟳</span>Processing...</>
                    ) : (
                      <><Play className="mr-2 h-4 w-4" />Run Full Pipeline</>
                    )}
                  </Button>
                )}
                {sessionId && !isProcessing && (
                  <Button variant="outline" size="sm" className="w-full" onClick={() => browseFiles()} data-testid="button-browse">
                    <FolderTree className="mr-2 h-4 w-4" />
                    Browse Decompiled Files
                  </Button>
                )}
              </CardFooter>
            </Card>

            {/* Analysis Results */}
            {analysis && (
              <Card className="border-border/50 bg-card/50 backdrop-blur-sm">
                <CardHeader className="pb-3">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Search className="h-4 w-4 text-primary" />
                    Analysis Results
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3 text-sm">
                  <div className="p-3 rounded-lg border border-border/50 bg-background/50">
                    <p className="font-medium text-primary mb-1">Package</p>
                    <p className="text-xs text-muted-foreground font-mono break-all" data-testid="text-package">{analysis.manifest.packageName}</p>
                  </div>

                  <div className="p-3 rounded-lg border border-border/50 bg-background/50">
                    <p className="font-medium text-primary mb-1">Activities ({analysis.manifest.activities.length})</p>
                    {analysis.manifest.activities.map((a, i) => (
                      <p key={i} className={`text-xs font-mono break-all ${a === analysis.manifest.launcherActivity ? 'text-green-400' : 'text-muted-foreground'}`}>
                        {a === analysis.manifest.launcherActivity && "★ "}{a}
                      </p>
                    ))}
                  </div>

                  {analysis.credentials.length > 0 && (
                    <div className="p-3 rounded-lg border border-amber-500/30 bg-amber-500/5">
                      <div className="flex items-center justify-between mb-2">
                        <p className="font-medium text-amber-400 flex items-center gap-1">
                          <Key className="h-3 w-3" /> Credentials Found
                        </p>
                        <button onClick={() => setShowValues(!showValues)} className="text-xs text-muted-foreground hover:text-foreground" data-testid="button-toggle-values">
                          {showValues ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                        </button>
                      </div>
                      {analysis.credentials.map((c, i) => (
                        <div key={i} className="mb-2">
                          <p className="text-xs text-amber-300">{c.type}</p>
                          <p className="text-xs font-mono text-muted-foreground break-all" data-testid={`text-cred-${i}`}>
                            {showValues ? c.value : "••••••••••••"}
                          </p>
                          <p className="text-[10px] text-muted-foreground/50">{c.location}</p>
                        </div>
                      ))}
                    </div>
                  )}

                  {analysis.loginFlow.hardcodedPassword && (
                    <div className="p-3 rounded-lg border border-red-500/50 bg-red-500/10 animate-in fade-in">
                      <p className="font-medium text-red-400 mb-1 flex items-center gap-1">
                        <AlertTriangle className="h-3 w-3" /> Hardcoded Password Found!
                      </p>
                      <p className="text-lg font-mono text-red-300 font-bold" data-testid="text-hardcoded-password">
                        {showValues ? analysis.loginFlow.hardcodedPassword : "••••••••"}
                      </p>
                      {analysis.loginFlow.hardcodedCredentials.length > 0 && (
                        <p className="text-[10px] text-muted-foreground/50 mt-1">
                          Located in {analysis.loginFlow.hardcodedCredentials[0]?.location}
                        </p>
                      )}
                    </div>
                  )}

                  {analysis.loginFlow.hardcodedCredentials.length > 1 && (
                    <div className="p-3 rounded-lg border border-red-500/30 bg-red-500/5">
                      <p className="font-medium text-red-300 mb-1 text-xs">Additional Hardcoded Credentials</p>
                      {analysis.loginFlow.hardcodedCredentials.slice(1).map((c, i) => (
                        <div key={i} className="mb-1">
                          <p className="text-xs font-mono text-red-200">{c.key}: {showValues ? c.value : "••••••••"}</p>
                          <p className="text-[10px] text-muted-foreground/50">{c.location}</p>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="p-3 rounded-lg border border-primary/30 bg-primary/5">
                    <p className="font-medium text-primary mb-1 flex items-center gap-1">
                      <ShieldAlert className="h-3 w-3" /> Login Flow
                      <span className="text-[10px] text-muted-foreground ml-auto">
                        Type: {analysis.loginFlow.type}
                      </span>
                    </p>
                    {analysis.loginFlow.flowDescription.map((s, i) => (
                      <p key={i} className={`text-xs font-mono ${s.includes("HARDCODED") || s.includes("FOUND") ? "text-red-400 font-bold" : "text-muted-foreground"}`}>{s}</p>
                    ))}
                    {analysis.loginFlow.patchTargets.length > 0 && (
                      <div className="mt-2 pt-2 border-t border-primary/20">
                        <p className="text-[10px] text-primary/70 mb-1">Patch Targets:</p>
                        {analysis.loginFlow.patchTargets.map((t, i) => (
                          <p key={i} className="text-[10px] text-muted-foreground font-mono">{t.file}: {t.description}</p>
                        ))}
                      </div>
                    )}
                  </div>

                  {analysis.manifest.permissions.length > 0 && (
                    <div className="p-3 rounded-lg border border-border/50 bg-background/50">
                      <p className="font-medium text-purple-400 mb-1 text-xs">Permissions ({analysis.manifest.permissions.length})</p>
                      <div className="max-h-24 overflow-y-auto space-y-0.5">
                        {analysis.manifest.permissions.map((p, i) => (
                          <p key={i} className="text-[10px] text-muted-foreground font-mono break-all">
                            {p.replace("android.permission.", "")}
                          </p>
                        ))}
                      </div>
                    </div>
                  )}

                  {analysis.sensitiveStrings.length > 0 && (
                    <div className="p-3 rounded-lg border border-red-500/20 bg-red-500/5">
                      <p className="font-medium text-red-300 mb-1 text-xs">Sensitive Strings ({analysis.sensitiveStrings.length})</p>
                      <div className="max-h-32 overflow-y-auto space-y-1">
                        {analysis.sensitiveStrings.slice(0, 20).map((s, i) => (
                          <div key={i} className="text-[11px]">
                            <span className="text-red-300 font-mono">{showValues ? s.value : "••••••••"}</span>
                            <span className="text-muted-foreground/40 ml-2">{s.file.split("/").pop()}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {analysis.totalEncryptedStrings > 0 && (
                    <div className="p-3 rounded-lg border border-border/50 bg-background/50">
                      <p className="font-medium text-blue-400 mb-1">Decrypted Strings ({analysis.totalEncryptedStrings})</p>
                      <div className="max-h-40 overflow-y-auto space-y-1">
                        {analysis.encryptedStrings.slice(0, 30).map((s, i) => (
                          <div key={i} className="flex gap-2 text-[11px]">
                            <span className="text-muted-foreground/50 font-mono shrink-0">{s.encrypted}</span>
                            <span className="text-blue-300 font-mono">→</span>
                            <span className="text-foreground font-mono break-all">{s.decrypted}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {analysis.totalPlaintextStrings > 0 && (
                    <div className="p-3 rounded-lg border border-border/50 bg-background/50">
                      <p className="font-medium text-cyan-400 mb-1">App Strings ({analysis.totalPlaintextStrings})</p>
                      <div className="max-h-40 overflow-y-auto space-y-1">
                        {analysis.plaintextStrings.slice(0, 40).map((s, i) => (
                          <div key={i} className="flex gap-2 text-[11px]">
                            <span className={`font-mono break-all ${
                              s.context === "sensitive" ? "text-red-300" :
                              s.context === "auth-related" ? "text-amber-300" :
                              s.context === "message" ? "text-green-300" :
                              s.context === "network" ? "text-blue-300" :
                              "text-muted-foreground"
                            }`}>{s.value}</span>
                            <span className="text-muted-foreground/30 text-[9px] shrink-0">{s.context}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>
            )}
          </div>

          {/* Right Column */}
          <div className="lg:col-span-8 flex flex-col">
            <Card className="flex-grow border-border/50 bg-[#0c0c0e] shadow-2xl flex flex-col overflow-hidden min-h-[600px]">
              <div className="border-b border-border/30 bg-muted/20 py-2 px-4">
                <div className="flex items-center justify-between">
                  <div className="flex gap-1">
                    <button
                      onClick={() => setActiveTab("terminal")}
                      className={`text-xs font-mono px-3 py-1.5 rounded transition-colors ${activeTab === "terminal" ? "bg-muted/40 text-foreground" : "text-muted-foreground hover:text-foreground"}`}
                      data-testid="tab-terminal"
                    >
                      <Terminal className="h-3 w-3 mr-1.5 inline-block" />Terminal
                    </button>
                    <button
                      onClick={() => sessionId && setActiveTab("files")}
                      className={`text-xs font-mono px-3 py-1.5 rounded transition-colors ${!sessionId ? "opacity-40 cursor-not-allowed" : ""} ${activeTab === "files" ? "bg-muted/40 text-foreground" : "text-muted-foreground hover:text-foreground"}`}
                      disabled={!sessionId}
                      data-testid="tab-files"
                    >
                      <FolderTree className="h-3 w-3 mr-1.5 inline-block" />Files
                    </button>
                  </div>
                  <div className="flex gap-1.5">
                    <div className="h-3 w-3 rounded-full bg-destructive/80"></div>
                    <div className="h-3 w-3 rounded-full bg-amber-500/80"></div>
                    <div className="h-3 w-3 rounded-full bg-primary/80"></div>
                  </div>
                </div>
              </div>

              <CardContent className="flex-grow p-0 flex flex-col relative">
                {isProcessing && (
                  <div className="absolute top-0 left-0 right-0 z-10">
                    <Progress value={progress} className="h-1 rounded-none bg-background [&>div]:bg-primary" />
                  </div>
                )}

                {activeTab === "terminal" && (
                  <div ref={scrollRef} className="flex-grow p-4 overflow-y-auto font-mono text-sm space-y-1.5" data-testid="terminal-output">
                    {logs.length === 0 && !isProcessing && (
                      <div className="h-full flex flex-col items-center justify-center text-muted-foreground/30 gap-4 mt-20">
                        <Terminal className="h-16 w-16 opacity-30" />
                        <p>Upload an APK and click "Run Full Pipeline" to begin...</p>
                      </div>
                    )}
                    {logs.map((log, i) => {
                      const isError = log.includes('ERROR') || log.includes('Error') || log.includes('failed');
                      const isSuccess = log.includes('[DONE]');
                      const isStep = log.includes('[Step');
                      const isWarning = log.includes('[WARNING]');
                      const isHeader = log.includes('---');

                      return (
                        <div
                          key={i}
                          className={`flex items-start gap-2 animate-in fade-in slide-in-from-bottom-1 duration-200 ${
                            isError ? 'text-red-400' :
                            isSuccess ? 'text-primary font-medium' :
                            isWarning ? 'text-amber-400' :
                            isStep ? 'text-blue-400' :
                            isHeader ? 'text-primary/70 font-medium' :
                            'text-muted-foreground'
                          }`}
                        >
                          <ChevronRight className="h-3.5 w-3.5 mt-0.5 shrink-0 opacity-40" />
                          <span className="break-all text-[13px] leading-relaxed">{log}</span>
                        </div>
                      );
                    })}
                    {isProcessing && (
                      <div className="flex items-center gap-2 text-muted-foreground animate-pulse mt-2">
                        <span className="h-3 w-3 bg-primary/30 rounded-sm animate-spin"></span>
                        <span className="text-xs">{currentStep}</span>
                      </div>
                    )}
                  </div>
                )}

                {activeTab === "files" && (
                  <div className="flex-grow p-4 overflow-y-auto font-mono text-sm">
                    {fileBrowser && (
                      <div className="space-y-1">
                        <div className="flex items-center gap-2 mb-3 text-xs text-muted-foreground border-b border-border/30 pb-2">
                          <button onClick={() => browseFiles("")} className="hover:text-primary transition-colors" data-testid="button-root">root</button>
                          {fileBrowser.path && fileBrowser.path.split("/").filter(Boolean).map((part, i, arr) => (
                            <span key={i} className="flex items-center gap-2">
                              <span>/</span>
                              <button
                                onClick={() => browseFiles(arr.slice(0, i + 1).join("/"))}
                                className="hover:text-primary transition-colors"
                              >{part}</button>
                            </span>
                          ))}
                        </div>
                        {fileBrowser.path && (
                          <button
                            onClick={() => {
                              const parent = fileBrowser.path.split("/").slice(0, -1).join("/");
                              browseFiles(parent);
                            }}
                            className="flex items-center gap-2 text-muted-foreground hover:text-foreground p-1.5 rounded hover:bg-muted/30 w-full text-left text-xs"
                          >
                            📁 ..
                          </button>
                        )}
                        {fileBrowser.entries
                          .sort((a, b) => {
                            if (a.type !== b.type) return a.type === "directory" ? -1 : 1;
                            return a.name.localeCompare(b.name);
                          })
                          .map((entry, i) => (
                          <button
                            key={i}
                            onClick={() => {
                              const newPath = fileBrowser.path ? `${fileBrowser.path}/${entry.name}` : entry.name;
                              browseFiles(newPath);
                            }}
                            className="flex items-center justify-between gap-2 text-muted-foreground hover:text-foreground p-1.5 rounded hover:bg-muted/30 w-full text-left text-xs group"
                            data-testid={`file-entry-${i}`}
                          >
                            <span className="flex items-center gap-2 truncate">
                              <span>{entry.type === "directory" ? "📁" : "📄"}</span>
                              <span className="truncate group-hover:text-primary transition-colors">{entry.name}</span>
                            </span>
                            {entry.type === "file" && (
                              <span className="text-[10px] text-muted-foreground/50 shrink-0">
                                {entry.size > 1024 * 1024 ? `${(entry.size / 1024 / 1024).toFixed(1)}MB` : `${(entry.size / 1024).toFixed(1)}KB`}
                              </span>
                            )}
                          </button>
                        ))}
                      </div>
                    )}
                    {fileContent && (
                      <div className="space-y-2">
                        <div className="flex items-center justify-between mb-2 text-xs text-muted-foreground border-b border-border/30 pb-2">
                          <span className="truncate">{fileContent.path}</span>
                          <button onClick={() => { setFileContent(null); browseFiles(fileContent.path.split("/").slice(0, -1).join("/")); }} className="text-primary hover:underline shrink-0 ml-2" data-testid="button-back">
                            ← Back
                          </button>
                        </div>
                        <pre className="text-[11px] text-muted-foreground whitespace-pre-wrap break-all leading-relaxed bg-black/30 p-3 rounded-lg max-h-[500px] overflow-auto" data-testid="text-file-content">
                          {fileContent.content}
                        </pre>
                      </div>
                    )}
                    {!fileBrowser && !fileContent && (
                      <div className="h-full flex flex-col items-center justify-center text-muted-foreground/30 gap-4 mt-20">
                        <FolderTree className="h-16 w-16 opacity-30" />
                        <p>Click "Browse Decompiled Files" to explore</p>
                      </div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}
const { app, BrowserWindow, Menu, shell, ipcMain } = require("electron");
const path = require("path");
const fs = require("fs");

const dataFile = () => path.join(app.getPath("userData"), "data.json");
const backupDir = () => path.join(app.getPath("userData"), "backups");
let lastSnap = 0;

// Keep a timestamped copy of the previous data at most once per hour; keep the newest 30.
function snapshot() {
  try {
    if (!fs.existsSync(dataFile()) || Date.now() - lastSnap < 3600e3) return;
    fs.mkdirSync(backupDir(), { recursive: true });
    const ts = new Date().toISOString().replace(/[:.]/g, "-");
    fs.copyFileSync(dataFile(), path.join(backupDir(), "data-" + ts + ".json"));
    lastSnap = Date.now();
    const files = fs.readdirSync(backupDir()).filter(f => f.startsWith("data-")).sort();
    files.slice(0, Math.max(0, files.length - 30)).forEach(f => fs.unlinkSync(path.join(backupDir(), f)));
  } catch (e) {}
}
const trusted = (e) => e.senderFrame && e.senderFrame.url.startsWith("file://");

ipcMain.on("store:load", (e) => {
  if (!trusted(e)) { e.returnValue = null; return; }
  try { e.returnValue = fs.existsSync(dataFile()) ? fs.readFileSync(dataFile(), "utf8") : null; }
  catch (err) { e.returnValue = null; }
});
ipcMain.on("store:save", (e, json) => {
  if (!trusted(e)) { e.returnValue = false; return; }
  try {
    if (typeof json !== "string") throw new Error("bad");
    // Fail-closed: only the checksum-wrapped data format may be written.
    // A bare state object (which could carry an unwrapped key) is refused,
    // and a refused save leaves data.json and backups/ exactly as they were.
    const parsed = JSON.parse(json);
    if (!parsed || parsed.format !== "license-tool-data" || parsed.version !== 2 ||
        typeof parsed.checksum !== "string" || !/^[0-9a-f]{64}$/.test(parsed.checksum) ||
        !parsed.data || typeof parsed.data !== "object") throw new Error("bad-format");
    snapshot();
    const tmp = dataFile() + ".tmp";
    const fd = fs.openSync(tmp, "w", 0o600);
    try { fs.writeSync(fd, json, "utf8"); fs.fsyncSync(fd); }
    finally { fs.closeSync(fd); }
    fs.renameSync(tmp, dataFile());
    e.returnValue = true;
  } catch (err) { e.returnValue = false; }
});
ipcMain.on("store:info", (e) => { e.returnValue = { dir: app.getPath("userData") }; });
ipcMain.on("store:open", (e) => { if (trusted(e)) shell.openPath(app.getPath("userData")); });

if (!app.requestSingleInstanceLock()) app.quit();

function createWindow() {
  Menu.setApplicationMenu(null);
  const win = new BrowserWindow({
    width: 1100,
    height: 800,
    title: "أداة التراخيص",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  win.loadFile(path.join(__dirname, "app", "license-tool.html"));

  // Only WhatsApp links may open (in the default browser). Everything else is blocked.
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\/wa\.me\//.test(url)) shell.openExternal(url);
    return { action: "deny" };
  });
  win.webContents.on("will-navigate", (e, url) => {
    if (!url.startsWith("file://")) e.preventDefault();
  });
}

app.whenReady().then(createWindow);
app.on("second-instance", () => {
  const w = BrowserWindow.getAllWindows()[0];
  if (w) { if (w.isMinimized()) w.restore(); w.focus(); }
});
app.on("window-all-closed", () => app.quit());

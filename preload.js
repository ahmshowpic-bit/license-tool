const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("nativeStore", {
  load: () => ipcRenderer.sendSync("store:load"),
  save: (json) => ipcRenderer.sendSync("store:save", json),
  info: () => ipcRenderer.sendSync("store:info"),
  openFolder: () => ipcRenderer.send("store:open"),
});

"use strict";
const byId = id => document.getElementById(id);
const sessionKey = "ukey.hub.session";
let session = sessionStorage.getItem(sessionKey);
let lastStatus = null;
let mutating = false;
let polling = false;
let invitationTimer = null;

function announce(text = "", error = false) {
  byId("message").textContent = text;
  byId("message").classList.toggle("error", error);
}

function closeInvitation() {
  clearTimeout(invitationTimer);
  byId("invite").hidden = true;
  byId("manual").open = false;
  byId("invitation").value = "";
  byId("qr").width = 1;
}

function lock() {
  session = null;
  lastStatus = null;
  sessionStorage.removeItem(sessionKey);
  closeInvitation();
  byId("controls").hidden = true;
  byId("logout").hidden = true;
  byId("locked").hidden = false;
  byId("host").textContent = "Local controls";
}

async function api(path, data) {
  const headers = {};
  if (session) headers.Authorization = "Bearer " + session;
  const options = {headers, cache: "no-store"};
  if (data !== undefined) {
    options.method = "POST";
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(data);
  }
  const response = await fetch(path, options);
  if (response.status === 401) lock();
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "The hub could not complete that request.");
  return result;
}

function updateSwitch(id, value) {
  const button = byId(id);
  button.setAttribute("aria-checked", String(value));
  button.textContent = value ? "On" : "Off";
}

function deviceList(devices) {
  const list = byId("devices");
  // Polling must preserve focus on the current phone's action.
  const key = JSON.stringify(devices.map(item => [item.id, item.device_name]));
  if (list.dataset.key === key) return;
  list.dataset.key = key;
  list.replaceChildren();
  if (!devices.length) {
    const li = document.createElement("li");
    li.className = "row";
    li.textContent = "No paired phones.";
    list.append(li);
  }
  for (const device of devices) {
    const row = document.createElement("li");
    row.className = "phones";
    const label = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = device.device_name;
    const id = document.createElement("span");
    id.textContent = device.id;
    label.append(name, id);
    const revoke = document.createElement("button");
    revoke.textContent = "Revoke";
    revoke.type = "button";
    revoke.className = "revoke";
    revoke.setAttribute("aria-label", "Revoke " + device.device_name);
    revoke.onclick = () => {
      if (confirm("Revoke " + device.device_name + "? This phone will need to pair again.")) {
        change(() => api("/api/devices/revoke", {id: device.id}), "Phone revoked.");
      }
    };
    row.append(label, revoke);
    list.append(row);
  }
}

function render(status) {
  const added = lastStatus && status.paired_devices.some(
    d => !lastStatus.paired_devices.some(previous => previous.id === d.id)
  );
  if (added) closeInvitation();
  lastStatus = status;
  byId("locked").hidden = true;
  byId("controls").hidden = false;
  byId("logout").hidden = false;
  byId("host").textContent = status.hostname;
  byId("connection").textContent = status.connected ? status.peer_device_name || "Phone connected" : "Waiting for phone";
  byId("connectionDetail").textContent = !status.enabled ? "Phone approvals are paused."
    : status.connected ? "Ready for approval requests." : "Open uKey on the paired phone.";
  updateSwitch("signing", status.enabled);
  updateSwitch("autoLock", status.auto_lock);
  updateSwitch("wireless", status.wireless);
  byId("wifiHelp").textContent = status.wireless ? "Paired phones can connect over Wi-Fi." : "Using the USB tunnel on loopback.";
  byId("lockHelp").textContent = "Lock the desktop after " + status.auto_lock_grace_seconds + " seconds without the phone.";
  byId("deviceName").textContent = status.device_name;
  byId("endpoint").textContent = status.lan_ip + ":" + status.port;
  const names = {available: "Advertising", unavailable: "Unavailable", waiting: "Waiting for listener", off: "Off"};
  byId("discovery").textContent = names[status.discovery] || "Unknown";
  byId("usbCommand").textContent = "adb reverse tcp:" + status.port + " tcp:" + status.port;
  deviceList(status.paired_devices);
}

async function refresh(manual = false) {
  if (!session || mutating || polling) return;
  polling = true;
  try {
    const token = session;
    const status = await api("/api/status");
    if (token !== session || mutating) return;
    render(status);
    if (manual || byId("message").dataset.offline === "true") announce(manual ? "Status refreshed." : "");
    delete byId("message").dataset.offline;
  } catch (e) {
    byId("message").dataset.offline = "true";
    announce(e.message + " Run ukey status to check the service.", true);
  } finally { polling = false; }
}

async function change(action, message) {
  if (mutating || !session) return;
  mutating = true;
  const buttons = Array.from(document.querySelectorAll("#controls button, #logout"));
  buttons.forEach(el => { el.disabled = true; });
  try {
    await action();
    render(await api("/api/status"));
    announce(message);
  } catch (e) { announce(e.message, true); }
  finally { mutating = false; buttons.forEach(el => { el.disabled = false; }); }
}

function showInvite(result) {
  closeInvitation();
  const qr = byId("qr"), matrix = result.qr;
  qr.hidden = !matrix;
  if (matrix) {
    const scale = 5;
    qr.width = qr.height = matrix.length * scale;
    const ctx = qr.getContext("2d");
    ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, qr.width, qr.height);
    ctx.fillStyle = "#000";
    matrix.forEach((row, y) => row.forEach((dark, x) => {
      if (dark) ctx.fillRect(x * scale, y * scale, scale, scale);
    }));
  }
  byId("scanHelp").textContent = matrix ? "Scan in the uKey Android app, or enter the invitation manually."
    : "Copy the invitation and paste it into the uKey Android app.";
  if (!lastStatus.wireless) byId("scanHelp").textContent = "This invitation uses USB. For cable-free pairing, turn Wi-Fi connection on and create a new invitation.";
  byId("fingerprint").textContent = result.invitation.fp;
  byId("invitation").value = JSON.stringify(result.invitation);
  byId("manual").open = !matrix;
  byId("invite").hidden = false;
  byId("inviteTitle").focus();
  invitationTimer = setTimeout(closeInvitation, 15 * 60 * 1000);
}

for (const [id, path, key] of [["signing","toggle","enabled"],["autoLock","auto-lock","auto_lock"],["wireless","wireless","wireless"]]) {
  byId(id).onclick = () => change(async () => {
    await api("/api/" + path, {enabled: !lastStatus[key]});
    if (key === "wireless") closeInvitation();
  }, "Setting saved.");
}
byId("pair").onclick = () => change(async () => showInvite(await api("/api/pair", {new: true})), "New invitation ready.");
byId("closeInvite").onclick = () => { closeInvitation(); byId("pair").focus(); };
byId("refresh").onclick = () => refresh(true);
byId("copy").onclick = async () => {
  try { await navigator.clipboard.writeText(byId("invitation").value); announce("Invitation copied."); }
  catch { byId("invitation").select(); announce("Copy the selected invitation manually."); }
};
byId("logout").onclick = async () => {
  try { await api("/api/logout", {}); lock(); announce("Hub locked."); }
  catch (e) { announce(e.message, true); }
};
async function start() {
  const code = new URLSearchParams(location.hash.slice(1)).get("open");
  history.replaceState(null, "", location.pathname);
  if (code) {
    try {
      lock();
      session = (await api("/api/session", {code})).session;
      sessionStorage.setItem(sessionKey, session);
    } catch (e) { announce(e.message, true); }
  }
  await refresh();
}
start();
setInterval(() => { if (!document.hidden) refresh(); }, 4000);
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });

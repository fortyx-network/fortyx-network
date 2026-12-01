"use strict";

const field = (id) => document.getElementById(id);
const source = field("source");
const status = field("status");
const result = field("result");
const download = field("download");
let artifact = null;
let currentFilename = "contract.forte";
let busy = false;

source.value = `contract Counter {
  state count: u64 = 0;
  invariant (count <= 1000);

  pub fn increment(by: u64) {
    require (by > 0 && by <= 100);
    set count = count + by;
  }

  pub view fn current() -> u64 {
    return count;
  }

  fn reset() {
    set count = 0;
  }
}
`;

function message(text, error = false) {
  status.textContent = text;
  status.dataset.error = String(error);
}

function saveFile(name, body, type) {
  const url = URL.createObjectURL(new Blob([body], {type}));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function submit(action) {
  if (busy) return;
  busy = true;
  const rawSource = source.value;
  const storage = field("storage").value;
  const target = field("target").value;
  const payload = {action, source: rawSource, target, storage,
    method: field("method").value, args: field("args").value,
    caller: field("caller").value, trace: field("trace").checked};
  artifact = null;
  download.disabled = true;
  for (const name of ["check", "build", "run"]) field(name).disabled = true;
  result.textContent = "";
  message("処理中…");
  try {
    const response = await fetch("/api", {method: "POST",
      headers: {"Content-Type": "application/json", "X-Forte-Studio": "1"},
      body: JSON.stringify(payload)});
    if (![200, 400].includes(response.status)) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    if (!data.ok) throw new Error(data.error);
    result.textContent = data.result;
    if (action === "run" && source.value === rawSource && field("storage").value === storage) {
      field("storage").value = data.state;
    }
    if (action === "build") {
      artifact = {body: data.result, name: `forte-${target}.json`};
      download.disabled = false;
    }
    message(action === "run" ? "VM実行完了" : action === "build" ? "ビルド完了" : "検証完了");
  } catch (error) {
    message(error.message, true);
  } finally {
    busy = false;
    for (const name of ["check", "build", "run"]) field(name).disabled = false;
  }
}

for (const action of ["check", "build", "run"]) {
  field(action).addEventListener("click", () => submit(action));
}
field("open").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  if (file.size > 32768) {
    message("32 KiB以下のFORTEファイルを選んでください。", true);
    return;
  }
  try {
    source.value = await file.text();
    currentFilename = file.name;
    field("storage").value = "";
    result.textContent = "";
    artifact = null;
    download.disabled = true;
    message(`${file.name} を開きました。`);
  } catch (error) {
    message(error.message, true);
  }
});
field("save").addEventListener("click", () => saveFile(currentFilename, source.value, "text/plain"));
download.addEventListener("click", () => {
  if (artifact) saveFile(artifact.name, artifact.body + "\n", "application/json");
});

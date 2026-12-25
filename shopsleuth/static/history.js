const historyList = document.querySelector("#history-list");
const shareList = document.querySelector("#share-list");
const historyStatus = document.querySelector("#history-status");
const previous = document.querySelector("#previous");
const next = document.querySelector("#next");
let page = 1;
function action(parent, label, callback) {
  const button = shareText(parent, "button", label);
  button.type = "button";
  button.className = "secondary";
  button.addEventListener("click", async () => {
    button.disabled = true;
    try { await callback(); }
    catch (error) { historyStatus.textContent = error.message; }
    finally { button.disabled = false; }
  });
  return button;
}
function entry(parent) {
  const block = document.createElement("article");
  block.className = "history-entry";
  parent.append(block);
  return block;
}
async function mutate(path) {
  return api(path, {method:"POST", headers:{"Content-Type":"application/json", "X-CSRF-Token":csrf, "X-Confirm-Destructive":"yes"}, body:JSON.stringify({confirmed:true})});
}
async function loadHistory() {
  try {
    const data = await api("/api/history?page=" + page);
    historyList.replaceChildren();
    shareList.replaceChildren();
    if (!data.jobs.length) shareText(historyList, "p", "No recent checks on this page.");
    data.jobs.forEach(job => {
      const block = entry(historyList);
      shareText(block,"p",job.url);
      shareText(block,"small",new Date(job.created * 1000).toLocaleString("en-NZ") + " · " + ({queued:"Waiting to start",running:"Checking",done:"Report ready",failed:"Could not finish"}[job.status] || job.status));
      if (job.status === "done") {
        action(block,"View full report",async () => {
          const result = await api("/api/jobs/" + encodeURIComponent(job.id));
          showReport(result.report, result.context);
          document.querySelector("#headline").focus();
          report.scrollIntoView({block:"start"});
        });
      }
      if (job.preview) {
        const details = document.createElement("details");
        shareText(details, "summary", "Guest preview");
        showSharedProjection(details, job.preview);
        action(details, "Create or view share link", async () => {
          if (!await window.confirmAction("Share this report?", "Anyone with the current link can see this limited preview. The link changes every seven days and your private notes and source are not included.", "Create share")) return;
          const share = await mutate("/api/history/" + encodeURIComponent(job.id) + "/share");
          page = 1;
          await loadHistory();
          document.querySelector("#share-title").scrollIntoView();
          historyStatus.textContent = "Share created or already active. Copy the current link below.";
        });
        block.append(details);
      } else if (job.status === "done") {
        shareText(block,"small","This report cannot be shared.");
      }
    });
    if (!data.shares.length) shareText(shareList,"p","No shared reports on this page.");
    data.shares.forEach(share => {
      const block = entry(shareList);
      shareText(block,"small","Link changes: " + new Date(share.rotates_at * 1000).toLocaleString("en-NZ") + " (old link stops working)");
      const link = new URL("/shared",location.origin);
      link.hash = share.link_fragment;
      const input = document.createElement("input");
      input.className = "share-link"; input.type = "text"; input.readOnly = true; input.value = link.href;
      input.setAttribute("aria-label","Current guest link");
      block.append(input);
      action(block,"Copy current link",async () => {
        // Refresh at click time so a just-rotated link is never knowingly copied.
        const fresh = await api("/api/history?page=" + page);
        const current = fresh.shares.find(item => item.id === share.id);
        if (!current) throw new Error("Refresh the page to find the current share.");
        link.hash = current.link_fragment;
        input.value = link.href;
        try { await navigator.clipboard.writeText(link.href); historyStatus.textContent = "Current link copied."; }
        catch { input.focus(); input.select(); historyStatus.textContent = "Select and copy the current link."; }
      });
      action(block,"Turn off sharing",async () => {
        if (!await window.confirmAction("Turn off this shared link?", "This stops all current and future links for this share.", "Turn off sharing")) return;
        await mutate("/api/shares/" + encodeURIComponent(share.id) + "/revoke");
        await loadHistory();
        historyStatus.textContent = "Shared access turned off.";
      });
      const preview = document.createElement("details");
      shareText(preview,"summary","Exactly what guests see");
      showSharedProjection(preview,share.preview);
      block.append(preview);
    });
    previous.disabled = page === 1;
    next.disabled = !data.more;
    historyStatus.textContent = "Page " + page;
  } catch(error) { historyStatus.textContent = error.message; }
}
previous.addEventListener("click",()=>{if(page>1){page--;loadHistory();}});
next.addEventListener("click",()=>{page++;loadHistory();});
loadHistory();

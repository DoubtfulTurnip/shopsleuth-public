const guest = document.querySelector("#guest-report");
(async () => {
  try {
    const token = location.hash.slice(1);
    if (!token) throw new Error();
    const response = await fetch("/api/shared/report", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({token})});
    if (!response.ok) throw new Error();
    const result = await response.json();
    guest.replaceChildren();
    showSharedProjection(guest, result);
  } catch {
    guest.textContent = "This shared link is no longer available or has changed. Ask the person who shared it for the latest link.";
  }
})();

const csrf = document.querySelector('meta[name="csrf-token"]').content;
for (const form of document.querySelectorAll('#feedback-form, .feedback-resolution')) {
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const status = form.querySelector('.feedback-message');
    const submit = form.querySelector('button[type="submit"]');
    const body = Object.fromEntries(new FormData(form));
    const closing = Boolean(form.dataset.id) && ["resolved", "closed"].includes(body.status);
    if (closing && !await confirmAction("Update report status?", "The report will be marked " + body.status + " and the reporter can see the resolution.", "Save resolution")) return;
    submit.disabled = true;
    status.textContent = 'Saving.';
    try {
      if (form.dataset.id) body.revision = Number(form.dataset.revision);
      const path = form.dataset.id ? '/api/admin/reports/' + encodeURIComponent(form.dataset.id) : '/api/feedback';
      const response = await fetch(path, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf, ...(closing ? {'X-Confirm-Destructive': 'yes'} : {})},
        body: JSON.stringify(body)
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(result.error || 'Could not save. Sign in again if your session expired.');
      status.textContent = 'Saved.';
      window.location.reload();
    } catch (error) {
      status.textContent = error.message;
      submit.disabled = false;
    }
  });
}
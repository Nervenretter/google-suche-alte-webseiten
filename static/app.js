const form = document.getElementById('scan-form');
const statusEl = document.getElementById('status');
const resultsEl = document.getElementById('results');

function esc(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function renderResults(data) {
  if (!data.matches?.length) {
    resultsEl.innerHTML = '<p>Keine Joomla-Treffer gefunden.</p>';
    return;
  }

  const rows = data.matches.map((m) => `
    <tr>
      <td><a href="${esc(m.url)}" target="_blank" rel="noreferrer">${esc(m.domain)}</a></td>
      <td>${esc(m.detected_version || 'unbekannt')}</td>
      <td>${m.outdated ? '<span class="bad">Ja</span>' : '<span class="ok">Nein</span>'}</td>
      <td>${esc(m.confidence)}</td>
      <td>${esc(m.detection_source)}</td>
      <td>${esc(m.note)}</td>
    </tr>`).join('');

  resultsEl.innerHTML = `
    <h2>Treffer (${data.matches.length})</h2>
    <table>
      <thead>
        <tr><th>Website</th><th>Version</th><th>Veraltet?</th><th>Confidence</th><th>Quelle</th><th>Hinweis</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const payload = {
    region: document.getElementById('region').value.trim(),
    keyword: document.getElementById('keyword').value.trim(),
    max_results: Number(document.getElementById('max_results').value || 20)
  };

  statusEl.textContent = 'Suche läuft …';
  resultsEl.innerHTML = '';

  try {
    const response = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || `HTTP ${response.status}`);
    }

    statusEl.textContent = `Google-Ziele geprüft: ${data.searched_sites}`;
    renderResults(data);
  } catch (err) {
    statusEl.textContent = `Fehler: ${err.message}`;
  }
});

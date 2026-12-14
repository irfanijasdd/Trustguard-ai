(() => {
  const tabs = document.querySelectorAll('.tab');
  const input = document.getElementById('scan-value');
  const label = document.getElementById('scan-label');
  const submit = document.getElementById('scan-submit');
  const resultBox = document.getElementById('scan-result');
  if (!input || !submit) return;
  let kind = 'message';
  const config = {
    message: {label: 'Message to analyze', placeholder: 'Paste a suspicious message here…', max: 5000, button: 'Analyze message →'},
    url: {label: 'Website URL', placeholder: 'https://example.com/path', max: 2048, button: 'Check URL →'},
    phone: {label: 'Phone number', placeholder: '+91 98765 43210', max: 100, button: 'Check number →'},
    username: {label: 'Social media username', placeholder: '@example_username', max: 30, button: 'Check username →'}
  };
  tabs.forEach(tab => tab.addEventListener('click', () => {
    tabs.forEach(t => t.classList.toggle('selected', t === tab));
    kind = tab.dataset.kind;
    input.value = ''; input.maxLength = config[kind].max;
    input.placeholder = config[kind].placeholder; label.textContent = config[kind].label;
    submit.textContent = config[kind].button; resultBox.innerHTML = ''; resultBox.className = 'result';
  }));
  submit.addEventListener('click', async () => {
    const value = input.value.trim();
    if (!value) { showError('Enter something to analyze first.'); return; }
    submit.disabled = true; submit.textContent = 'Analyzing…';
    try {
      const csrf = document.querySelector('meta[name="csrf-token"]').content;
      const response = await fetch(`/api/scan/${kind}`, {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRFToken': csrf},
        body: JSON.stringify({value})
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'The scan could not be completed.');
      showResult(data);
    } catch (error) { showError(error.message); }
    finally { submit.disabled = false; submit.textContent = config[kind].button; }
  });
  function showError(message) { resultBox.className = 'result visible'; resultBox.innerHTML = `<div class="alert-error">${escapeHTML(message)}</div>`; }
  function showResult(data) {
    const level = String(data.level || 'unknown').toLowerCase();
    const indicators = Array.isArray(data.indicators) && data.indicators.length
      ? `<ul>${data.indicators.map(i => `<li>${escapeHTML(i.label)}</li>`).join('')}</ul>`
      : '<p class="muted">No indicators matched the rule-based checks.</p>';
    const aiActive = data.ai_status === 'active';
    const aiWarnings = Array.isArray(data.ai_warning_signs) && data.ai_warning_signs.length
      ? `<ul>${data.ai_warning_signs.map(x => `<li>${escapeHTML(x)}</li>`).join('')}</ul>`
      : '<p class="muted">No additional AI warning signs were identified.</p>';
    const aiRecommendations = Array.isArray(data.ai_recommendations) && data.ai_recommendations.length
      ? `<ul>${data.ai_recommendations.map(x => `<li>${escapeHTML(x)}</li>`).join('')}</ul>`
      : '';
    const recommendations = Array.isArray(data.recommendations)
      ? data.recommendations.map(x => `<li>${escapeHTML(x)}</li>`).join('')
      : '';
    const aiPanel = aiActive
      ? `<section class="ai-review"><div class="ai-review-head"><h4>✦ Gemini AI review</h4><span class="ai-badge">AI analysis active</span></div><p>${escapeHTML(data.ai_summary || data.explanation || '')}</p><div class="ai-meta"><span>AI score: <b>${escapeHTML(data.ai_risk_score)}/100</b></span><span>Rule-based score: <b>${escapeHTML(data.heuristic_score)}/100</b></span><span>Confidence: <b>${escapeHTML(data.confidence || 'Low')}</b></span></div><h4>AI warning signs</h4>${aiWarnings}${aiRecommendations ? `<h4>AI recommendations</h4>${aiRecommendations}` : ''}</section>`
      : `<section class="ai-review ai-fallback"><div class="ai-review-head"><h4>Gemini AI review unavailable</h4><span class="ai-badge muted-badge">Heuristic fallback</span></div><p>${data.ai_status === 'unavailable' ? 'Gemini is not configured or could not be reached. This result uses TrustGuard rule-based screening only.' : 'This result uses TrustGuard rule-based screening only.'}</p></section>`;
    resultBox.className = 'result visible';
    resultBox.innerHTML = `<div class="result-top"><div class="score ${level}">${escapeHTML(data.score)}<small>/100</small></div><div><h3>${escapeHTML(data.level)} risk indicator</h3><p class="muted">${escapeHTML(data.explanation || '')}</p><small class="muted">${escapeHTML(data.method || '')}</small></div></div>${aiPanel}<div class="result-details"><div><h4>Detection indicators</h4>${indicators}</div><div><h4>Recommended next steps</h4><ul>${recommendations}</ul></div></div><p class="result-disclaimer">A screening score is not a probability or proof. A low score does not guarantee safety. Gemini may make mistakes; verify important claims independently.</p>`;
  }
  function escapeHTML(value) { return String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
  document.querySelectorAll('[data-scroll]').forEach(link => link.addEventListener('click', e => { e.preventDefault(); document.getElementById(link.dataset.scroll)?.scrollIntoView({behavior:'smooth'}); }));
})();

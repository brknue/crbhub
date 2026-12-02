'use strict';
// Utilities: JSON formatter, regex tester, text compare, time/epoch converter. All fully offline.

// ---------------- JSON formatter & validator ----------------
registerTool({
  id: 'json', name: 'JSON Formatter', icon: '🧾', single: true,
  desc: 'Tidy, validate and minify JSON, with the exact location of any error. Offline.',
  create(panel) {
    const input = h('textarea', { class: 'field mono', rows: 10, placeholder: 'Paste JSON here…', spellcheck: 'false' });
    const output = h('textarea', { class: 'field mono', rows: 10, readonly: true });
    const status = h('div', { class: 'json-status' });
    function posToLineCol(text, pos) {
      const upto = text.slice(0, pos); const line = upto.split('\n').length; const col = pos - upto.lastIndexOf('\n');
      return { line, col };
    }
    function parse() {
      const t = input.value;
      if (!t.trim()) { output.value = ''; status.textContent = ''; status.className = 'json-status'; return null; }
      try { const v = JSON.parse(t); status.textContent = '✔ Valid JSON'; status.className = 'json-status ok'; return v; }
      catch (e) {
        const m = /position (\d+)/.exec(e.message);
        let where = '';
        if (m) { const { line, col } = posToLineCol(t, +m[1]); where = ` (line ${line}, column ${col})`; }
        status.textContent = '⚠ ' + e.message + where; status.className = 'json-status bad';
        return undefined;
      }
    }
    const format = () => { const v = parse(); if (v !== undefined) output.value = JSON.stringify(v, null, 2); };
    const minify = () => { const v = parse(); if (v !== undefined) output.value = JSON.stringify(v); };
    input.addEventListener('input', () => { parse(); });

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🧾 JSON Formatter'),
      h('p', { class: 'sub' }, 'Pretty-print, validate and minify JSON. Everything stays on your PC.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', onclick: format }, '✦ Format'), h('button', { class: 'btn ghost', onclick: minify }, '⇥ Minify'),
        h('button', { class: 'btn ghost', onclick: () => { input.value = output.value; parse(); } }, '↑ Use output as input'),
        Cyber.copyBtn(() => output.value, '⧉ Copy')),
      status,
      h('div', { class: 'grid2' }, h('div', {}, h('label', {}, 'Input'), input), h('div', {}, h('label', {}, 'Output'), output)),
      h('p', { class: 'note disclaimer' }, 'Parsed with the app\'s own JSON engine. Nothing is uploaded.')));
    return { exposure() { return [{ title: 'JSON Formatter', rows: [['Sent online', 'Nothing — fully offline']] }]; } };
  },
});

// ---------------- Regex tester ----------------
registerTool({
  id: 'regex', name: 'Regex Tester', icon: '🔍', single: true,
  desc: 'Test a regular expression against your text and highlight every match live. Offline.',
  create(panel) {
    const pat = h('input', { class: 'field mono', placeholder: 'Pattern, e.g. \\b\\w+@\\w+\\.\\w+\\b', spellcheck: 'false' });
    const flagsIn = h('input', { class: 'field mono', value: 'g', placeholder: 'flags', style: 'max-width:90px' });
    const text = h('textarea', { class: 'field mono', rows: 7, placeholder: 'Text to search…', spellcheck: 'false' });
    const hl = h('div', { class: 'regex-hl mono' });
    const status = h('div', { class: 'json-status' });
    const matchList = h('div', { class: 'results' });

    function run() {
      matchList.replaceChildren(); hl.replaceChildren();
      if (!pat.value) { status.textContent = ''; status.className = 'json-status'; hl.textContent = text.value; return; }
      let re;
      let flags = flagsIn.value.includes('g') ? flagsIn.value : flagsIn.value + 'g';
      try { re = new RegExp(pat.value, flags); } catch (e) { status.textContent = '⚠ ' + e.message; status.className = 'json-status bad'; hl.textContent = text.value; return; }
      const s = text.value; const matches = []; let m, guard = 0;
      while ((m = re.exec(s)) && guard++ < 10000) { matches.push(m); if (m.index === re.lastIndex) re.lastIndex++; }
      // build highlighted view
      let pos = 0;
      for (const mt of matches) {
        if (mt.index > pos) hl.append(document.createTextNode(s.slice(pos, mt.index)));
        hl.append(h('mark', {}, mt[0] || ''));
        pos = mt.index + (mt[0] ? mt[0].length : 0);
      }
      hl.append(document.createTextNode(s.slice(pos)));
      status.textContent = `✔ ${matches.length} match${matches.length === 1 ? '' : 'es'}`; status.className = 'json-status ok';
      matches.slice(0, 200).forEach((mt, i) => {
        matchList.append(h('div', { class: 'cyber-card' }, Cyber.kv([
          ['Match ' + (i + 1), mt[0]],
          ...(mt.length > 1 ? mt.slice(1).map((g, gi) => ['Group ' + (gi + 1), g == null ? '(none)' : g]) : []),
          ['Position', String(mt.index)],
        ])));
      });
    }
    [pat, flagsIn, text].forEach((el) => el.addEventListener('input', run));

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🔍 Regex Tester'),
      h('p', { class: 'sub' }, 'See exactly what your pattern matches. Capture groups are listed for each match.'),
      h('div', { class: 'row' }, h('label', {}, '/'), pat, h('label', {}, '/'), flagsIn),
      status,
      h('label', { style: 'margin-top:10px;display:block' }, 'Text'),
      text,
      h('label', { style: 'margin-top:10px;display:block' }, 'Matches highlighted'),
      hl,
      matchList,
      h('p', { class: 'note disclaimer' }, 'Uses the app\'s own regex engine (JavaScript). Flags: g global, i ignore-case, m multiline, s dotall. Nothing leaves your PC.')));
    run();
    return { exposure() { return [{ title: 'Regex Tester', rows: [['Sent online', 'Nothing — fully offline']] }]; } };
  },
});

// ---------------- Text compare (diff) ----------------
registerTool({
  id: 'diff', name: 'Text Compare', icon: '🔀', single: true,
  desc: 'Compare two blocks of text and see exactly what was added, removed or changed. Offline.',
  create(panel) {
    const a = h('textarea', { class: 'field mono', rows: 12, placeholder: 'Original text…', spellcheck: 'false' });
    const b = h('textarea', { class: 'field mono', rows: 12, placeholder: 'Changed text…', spellcheck: 'false' });
    const result = h('div', { class: 'diff-view mono' });
    const status = h('div', { class: 'json-status' });

    // Line-based LCS diff.
    function diffLines(x, y) {
      const A = x.split('\n'), B = y.split('\n');
      const n = A.length, m = B.length;
      if (n > 4000 || m > 4000) return null;
      const dp = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
      for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = A[i] === B[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
      const ops = []; let i = 0, j = 0;
      while (i < n && j < m) {
        if (A[i] === B[j]) { ops.push(['=', A[i]]); i++; j++; }
        else if (dp[i + 1][j] >= dp[i][j + 1]) { ops.push(['-', A[i]]); i++; }
        else { ops.push(['+', B[j]]); j++; }
      }
      while (i < n) ops.push(['-', A[i++]]);
      while (j < m) ops.push(['+', B[j++]]);
      return ops;
    }
    function run() {
      result.replaceChildren();
      if (!a.value && !b.value) { status.textContent = ''; status.className = 'json-status'; return; }
      const ops = diffLines(a.value, b.value);
      if (!ops) { status.textContent = 'Text too large to compare (keep each side under 4000 lines).'; status.className = 'json-status bad'; return; }
      let add = 0, del = 0;
      for (const [op, line] of ops) {
        if (op === '+') add++; if (op === '-') del++;
        result.append(h('div', { class: 'diff-line ' + (op === '+' ? 'add' : op === '-' ? 'del' : 'same') },
          h('span', { class: 'diff-gutter' }, op === '=' ? ' ' : op), h('span', {}, line || ' ')));
      }
      status.textContent = add || del ? `✔ ${add} line(s) added, ${del} removed` : '✔ The two texts are identical';
      status.className = 'json-status ' + (add || del ? 'ok' : 'ok');
    }
    [a, b].forEach((el) => el.addEventListener('input', () => { clearTimeout(run.t); run.t = setTimeout(run, 120); }));

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🔀 Text Compare'),
      h('p', { class: 'sub' }, 'Paste two versions and see the differences line by line.'),
      h('div', { class: 'grid2' }, h('div', {}, h('label', {}, 'Original'), a), h('div', {}, h('label', {}, 'Changed'), b)),
      status, result,
      h('p', { class: 'note disclaimer' }, 'Compared entirely on your PC. − removed, + added, no mark = unchanged.')));
    return { exposure() { return [{ title: 'Text Compare', rows: [['Sent online', 'Nothing — fully offline']] }]; } };
  },
});

// ---------------- Time & epoch converter ----------------
registerTool({
  id: 'time', name: 'Time Converter', icon: '🕑', single: true,
  desc: 'Convert between human dates and Unix timestamps, across UTC and your local zone. Offline.',
  create(panel) {
    const input = h('input', { class: 'field mono', placeholder: 'Unix seconds / milliseconds, or a date like 2026-01-31 14:00', spellcheck: 'false' });
    const out = h('div', { class: 'results' });
    function parse(v) {
      v = v.trim();
      if (!v) return null;
      if (/^\d{1,13}$/.test(v)) { const n = +v; return new Date(v.length > 10 ? n : n * 1000); }
      const d = new Date(v); return isNaN(d) ? null : d;
    }
    function run() {
      out.replaceChildren();
      const d = parse(input.value);
      if (input.value.trim() && !d) { out.append(h('p', { class: 'json-status bad' }, '⚠ Could not read that as a date or timestamp.')); return; }
      if (!d) return;
      const rel = (() => { const s = (d - Date.now()) / 1000; const ab = Math.abs(s); const u = ab < 60 ? [s, 's'] : ab < 3600 ? [s / 60, 'min'] : ab < 86400 ? [s / 3600, 'h'] : [s / 86400, 'days']; const val = Math.round(u[0]); return val === 0 ? 'now' : val > 0 ? `in ${val} ${u[1]}` : `${-val} ${u[1]} ago`; })();
      out.append(h('div', { class: 'cyber-card' }, Cyber.kv([
        ['Unix seconds', Math.floor(d.getTime() / 1000)],
        ['Unix milliseconds', d.getTime()],
        ['UTC (ISO 8601)', d.toISOString()],
        ['Your local time', d.toLocaleString()],
        ['UTC readable', d.toUTCString()],
        ['Relative', rel],
        ['Day of week', d.toLocaleDateString(undefined, { weekday: 'long' })],
      ])));
    }
    input.addEventListener('input', run);

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🕑 Time & Epoch Converter'),
      h('p', { class: 'sub' }, 'Paste a timestamp or a date and see every equivalent.'),
      h('div', { class: 'row' }, input, h('button', { class: 'btn', onclick: () => { input.value = String(Math.floor(Date.now() / 1000)); run(); } }, 'Now')),
      out,
      h('p', { class: 'note disclaimer' }, 'All conversions happen locally using your system clock and time zone.')));
    input.value = String(Math.floor(Date.now() / 1000)); run();
    return { exposure() { return [{ title: 'Time Converter', rows: [['Sent online', 'Nothing — fully offline']] }]; } };
  },
});

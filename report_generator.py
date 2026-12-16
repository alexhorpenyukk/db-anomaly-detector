"""
report_generator.py — Генератор HTML-звіту для системи виявлення аномалій.
Викликається автоматично з main.py після завершення аналізу.
"""

import html
import re
from datetime import datetime


SEVERITY_CONFIG = {
    "Критичний": {"color": "#ff4560", "bg": "rgba(255,69,96,0.12)",  "icon": "☠", "order": 0},
    "Високий":   {"color": "#ff9f43", "bg": "rgba(255,159,67,0.12)", "icon": "⚠", "order": 1},
    "Середній":  {"color": "#f4a261", "bg": "rgba(244,162,97,0.12)", "icon": "◈", "order": 2},
    "Низький":   {"color": "#56c596", "bg": "rgba(86,197,150,0.12)", "icon": "✓", "order": 3},
    "—":         {"color": "#8899aa", "bg": "rgba(136,153,170,0.1)", "icon": "?", "order": 4},
    "ПОМИЛКА":   {"color": "#b39ddb", "bg": "rgba(179,157,219,0.1)", "icon": "!", "order": 4},
}


def _esc(value) -> str:
    """HTML-екранування будь-якого динамічного значення перед вставкою у
    шаблон. Особливо важливо для тексту, згенерованого LLM, та для
    query_type/table, що технічно походять з бази даних і не мають
    вважатись довіреними."""
    return html.escape(str(value), quote=True)


def _severity_badge(severity):
    cfg = SEVERITY_CONFIG.get(severity, SEVERITY_CONFIG["—"])
    return (f'<span class="badge" style="color:{cfg["color"]};'
            f'background:{cfg["bg"]};border:1px solid {cfg["color"]}40;">'
            f'{cfg["icon"]} {_esc(severity)}</span>')


def _model_flag(flag):
    if flag == "✓":
        return '<span class="flag flag-on">✓</span>'
    return '<span class="flag flag-off">–</span>'


def _parse_report(text):
    sections = {"explanation": "", "actions": ""}
    if not text:
        return sections
    m = re.search(r'ПОЯСНЕННЯ:\s*(.+?)(?=ДІЇ:|$)', text, re.DOTALL)
    if m:
        sections["explanation"] = m.group(1).strip()
    m = re.search(r'ДІЇ:\s*(.+?)$', text, re.DOTALL)
    if m:
        sections["actions"] = m.group(1).strip()
    return sections


def generate_html_report(results, masker, y_true, if_pred, ae_pred,
                          llm_reports=None, output_path="anomaly_report.html"):
    now = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
    total_logs = len(y_true)
    if_found = int(sum(if_pred))
    ae_found = int(sum(ae_pred))
    llm_count = len(results)

    severity_counts = {}
    for r in results:
        s = r.get("Загроза LLM", "—")
        severity_counts[s] = severity_counts.get(s, 0) + 1

    critical_count = severity_counts.get("Критичний", 0)
    high_count = severity_counts.get("Високий", 0)

    # ── Картки ──
    cards_html = ""
    for i, r in enumerate(results):
        sev = r.get("Загроза LLM", "—")
        cfg = SEVERITY_CONFIG.get(sev, SEVERITY_CONFIG["—"])
        text = llm_reports[i] if llm_reports and i < len(llm_reports) else ""
        sec = _parse_report(text)

        actions_html = ""
        if sec["actions"]:
            lines = [l.strip().lstrip("•-1234567890.) ") for l in sec["actions"].split("\n") if l.strip()]
            actions_html = "".join(f"<li>{_esc(l)}</li>" for l in lines if l)

        attack_type = r.get('Тип атаки', '')
        cards_html += f"""
        <div class="card" style="border-left:3px solid {cfg['color']}">
          <div class="card-header">
            <div class="card-num">#{r['№']:02d}</div>
            <div class="card-meta">
              <span class="meta-time">🕐 {_esc(r['Час'])}</span>
              <span class="meta-query">{_esc(r['Запит'])} → {_esc(r['Таблиця'])}</span>
            </div>
            {_severity_badge(sev)}
          </div>
          <div class="card-stats">
            <div class="stat"><span class="stat-label">Рядків</span><span class="stat-val">{r['Рядків']:,}</span></div>
            <div class="stat"><span class="stat-label">Тривалість</span><span class="stat-val">{_esc(r['Трив.(ms)'])} ms</span></div>
            <div class="stat"><span class="stat-label">CPU</span><span class="stat-val">{_esc(r['CPU%'])}%</span></div>
            <div class="stat"><span class="stat-label">Isolation Forest</span>{_model_flag(r['IF'])}</div>
            <div class="stat"><span class="stat-label">Autoencoder</span>{_model_flag(r['AE'])}</div>
          </div>
          {"<div class='attack-type'>" + cfg['icon'] + " " + _esc(attack_type) + "</div>" if attack_type not in ('—', '') else ''}
          {"<div class='section-label'>Пояснення</div><p class='explanation'>" + _esc(sec['explanation']) + "</p>" if sec['explanation'] else ''}
          {"<div class='section-label'>Рекомендовані дії</div><ul class='actions-list'>" + actions_html + "</ul>" if actions_html else ''}
        </div>"""

    # ── Маскування ──
    mask_rows = ""
    for real, masked in masker.user_mapping.items():
        mask_rows += f"<tr><td>USER</td><td>{_esc(masked)}</td><td class='redacted'>{'█'*min(len(real),12)}</td></tr>"
    for real, masked in masker.ip_mapping.items():
        mask_rows += f"<tr><td>IP</td><td>{_esc(masked)}</td><td class='redacted'>{'█'*11}</td></tr>"

    # ── Severity bars ──
    sev_bars = ""
    for s in ["Критичний", "Високий", "Середній", "Низький", "—", "ПОМИЛКА"]:
        if s in severity_counts:
            cfg = SEVERITY_CONFIG[s]
            pct = severity_counts[s] / llm_count * 100 if llm_count else 0
            sev_bars += f"""
            <div class="sev-row">
              <span class="sev-label" style="color:{cfg['color']}">{cfg['icon']} {_esc(s)}</span>
              <div class="sev-track"><div class="sev-fill" style="width:{pct:.0f}%;background:{cfg['color']}"></div></div>
              <span class="sev-count">{severity_counts[s]}</span>
            </div>"""

    alert_pill = (
        f'<div class="status-pill"><div class="status-dot"></div>КРИТИЧНИХ: {critical_count}</div>'
        if critical_count > 0 else
        '<div class="status-pill ok"><div class="status-dot ok-dot"></div>ЗАГРОЗ НЕ ВИЯВЛЕНО</div>'
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="uk">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Звіт аномалій БД — {now}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Syne:wght@400;600;700;800&display=swap');
:root {{
  --bg:#080e17; --bg2:#0d1622; --bg3:#111e2e; --border:#1a2e45;
  --text:#c8daea; --muted:#5a7a99; --blue:#4a9eda; --red:#ff4560;
  --orange:#ff9f43; --yellow:#f4a261; --green:#56c596; --purple:#b39ddb;
}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--text);font-family:'Syne',sans-serif;font-size:14px;line-height:1.6}}

.header{{background:linear-gradient(135deg,#0d1622 0%,#0a1520 60%,#0d1f35 100%);border-bottom:1px solid var(--border);padding:36px 48px 28px;position:relative;overflow:hidden}}
.header::before{{content:'';position:absolute;inset:0;background:radial-gradient(ellipse 60% 80% at 80% 50%,rgba(74,158,218,.07) 0%,transparent 70%);pointer-events:none}}
.header-top{{display:flex;align-items:flex-start;justify-content:space-between;gap:24px}}
.system-tag{{font-family:'JetBrains Mono',monospace;font-size:10px;letter-spacing:3px;text-transform:uppercase;color:var(--blue);opacity:.7;margin-bottom:8px}}
h1{{font-size:26px;font-weight:800;letter-spacing:-.5px;color:#e8f4ff;line-height:1.2}}
.header-time{{font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--muted);margin-top:6px}}
.status-pill{{display:flex;align-items:center;gap:8px;background:rgba(255,69,96,.12);border:1px solid rgba(255,69,96,.3);border-radius:24px;padding:8px 16px;font-size:12px;font-weight:600;color:var(--red);white-space:nowrap;flex-shrink:0;animation:pulse-border 2s ease infinite}}
.status-pill.ok{{background:rgba(86,197,150,.1);border-color:rgba(86,197,150,.3);color:var(--green);animation:none}}
.status-dot{{width:7px;height:7px;border-radius:50%;background:var(--red);animation:pulse 1.5s ease infinite}}
.status-dot.ok-dot{{background:var(--green);animation:none}}
@keyframes pulse{{0%,100%{{opacity:1;transform:scale(1)}}50%{{opacity:.5;transform:scale(1.4)}}}}
@keyframes pulse-border{{0%,100%{{box-shadow:0 0 0 0 rgba(255,69,96,.2)}}50%{{box-shadow:0 0 0 6px rgba(255,69,96,0)}}}}

.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:1px;background:var(--border);border-top:1px solid var(--border)}}
.metric{{background:var(--bg2);padding:18px 22px;display:flex;flex-direction:column;gap:4px}}
.metric-val{{font-size:26px;font-weight:800;font-family:'JetBrains Mono',monospace;line-height:1}}
.metric-label{{font-size:10px;letter-spacing:1.5px;text-transform:uppercase;color:var(--muted)}}

.layout{{display:grid;grid-template-columns:1fr 290px;min-height:calc(100vh - 200px)}}
.main-col{{border-right:1px solid var(--border);padding:28px 32px}}
.side-col{{padding:24px 20px;display:flex;flex-direction:column;gap:20px}}

.section-title{{font-size:10px;letter-spacing:2.5px;text-transform:uppercase;color:var(--muted);font-family:'JetBrains Mono',monospace;margin-bottom:14px;display:flex;align-items:center;gap:10px}}
.section-title::after{{content:'';flex:1;height:1px;background:linear-gradient(to right,var(--border),transparent)}}

.card{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:18px 20px;margin-bottom:12px;transition:border-color .2s,transform .2s}}
.card:hover{{border-color:#2a4060;transform:translateX(2px)}}
.card-header{{display:flex;align-items:center;gap:12px;margin-bottom:12px}}
.card-num{{font-family:'JetBrains Mono',monospace;font-size:11px;font-weight:700;color:var(--muted);flex-shrink:0}}
.card-meta{{flex:1;display:flex;flex-direction:column;gap:2px}}
.meta-time{{font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--muted)}}
.meta-query{{font-size:13px;font-weight:600;color:var(--text)}}
.badge{{border-radius:6px;padding:4px 10px;font-size:11px;font-weight:700;font-family:'JetBrains Mono',monospace;letter-spacing:.5px;flex-shrink:0}}

.card-stats{{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px}}
.stat{{background:var(--bg3);border:1px solid var(--border);border-radius:5px;padding:5px 10px;display:flex;flex-direction:column;gap:1px}}
.stat-label{{font-size:9px;letter-spacing:1px;text-transform:uppercase;color:var(--muted)}}
.stat-val{{font-family:'JetBrains Mono',monospace;font-size:12px;font-weight:600;color:var(--text)}}
.flag{{font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700}}
.flag-on{{color:var(--red)}}.flag-off{{color:var(--muted)}}

.attack-type{{font-size:12px;font-weight:600;color:var(--orange);background:rgba(255,159,67,.08);border:1px solid rgba(255,159,67,.2);border-radius:5px;padding:6px 10px;margin-bottom:10px}}
.section-label{{font-size:9px;letter-spacing:2px;text-transform:uppercase;color:var(--muted);margin-bottom:4px;margin-top:10px}}
.explanation{{font-size:13px;color:#8fa8c0;line-height:1.65}}
.actions-list{{list-style:none;display:flex;flex-direction:column;gap:4px;margin-top:4px}}
.actions-list li{{font-size:12px;color:var(--text);padding:5px 10px 5px 24px;background:var(--bg3);border-radius:4px;border-left:2px solid var(--green);position:relative}}
.actions-list li::before{{content:'→';position:absolute;left:8px;color:var(--green);font-size:11px}}

.side-block{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:14px 16px}}
.side-block-title{{font-size:9px;letter-spacing:2px;text-transform:uppercase;color:var(--muted);margin-bottom:12px;font-family:'JetBrains Mono',monospace}}
.sev-row{{display:flex;align-items:center;gap:8px;margin-bottom:8px}}
.sev-label{{font-size:11px;font-weight:600;min-width:88px}}
.sev-track{{flex:1;height:4px;background:var(--bg3);border-radius:2px;overflow:hidden}}
.sev-fill{{height:100%;border-radius:2px}}
.sev-count{{font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--muted);min-width:16px;text-align:right}}

.pipeline-step{{display:flex;align-items:flex-start;gap:10px;margin-bottom:10px}}
.step-num{{width:20px;height:20px;border-radius:50%;background:var(--bg3);border:1px solid var(--blue);color:var(--blue);font-size:9px;font-weight:700;display:flex;align-items:center;justify-content:center;flex-shrink:0;font-family:'JetBrains Mono',monospace}}
.step-name{{font-size:11px;font-weight:600;color:var(--text)}}
.step-desc{{font-size:10px;color:var(--muted)}}

.mask-table{{width:100%;border-collapse:collapse;font-family:'JetBrains Mono',monospace;font-size:10px}}
.mask-table th{{color:var(--muted);text-align:left;padding:4px 6px;border-bottom:1px solid var(--border);font-weight:400;letter-spacing:1px}}
.mask-table td{{padding:4px 6px;border-bottom:1px solid rgba(26,46,69,.5);color:var(--text)}}
.redacted{{color:var(--red);letter-spacing:2px;opacity:.6}}

.footer{{text-align:center;padding:18px;border-top:1px solid var(--border);font-size:10px;color:var(--muted);font-family:'JetBrains Mono',monospace;letter-spacing:1px}}
</style>
</head>
<body>

<div class="header">
  <div class="header-top">
    <div>
      <div class="system-tag">DB Anomaly Detection System · Звіт безпеки</div>
      <h1>Виявлені аномалії<br>в логах бази даних</h1>
      <div class="header-time">🕐 Згенеровано: {now}</div>
    </div>
    {alert_pill}
  </div>
</div>

<div class="metrics">
  <div class="metric">
    <div class="metric-val" style="color:var(--blue)">{total_logs:,}</div>
    <div class="metric-label">Логів проаналізовано</div>
  </div>
  <div class="metric">
    <div class="metric-val" style="color:var(--orange)">{if_found}</div>
    <div class="metric-label">Isolation Forest</div>
  </div>
  <div class="metric">
    <div class="metric-val" style="color:var(--purple)">{ae_found}</div>
    <div class="metric-label">Autoencoder</div>
  </div>
  <div class="metric">
    <div class="metric-val" style="color:var(--yellow)">{llm_count}</div>
    <div class="metric-label">Передано в LLM</div>
  </div>
  <div class="metric">
    <div class="metric-val" style="color:{'var(--red)' if (critical_count+high_count)>0 else 'var(--green)'}">{critical_count + high_count}</div>
    <div class="metric-label">Критичних + Високих</div>
  </div>
</div>

<div class="layout">
  <div class="main-col">
    <div class="section-title">LLM-аналіз підозрілих записів</div>
    {cards_html or '<p style="color:var(--muted);text-align:center;padding:48px">Аномалій не знайдено</p>'}
  </div>

  <div class="side-col">
    <div class="side-block">
      <div class="side-block-title">Розподіл загроз</div>
      {sev_bars}
    </div>

    <div class="side-block">
      <div class="side-block-title">Pipeline аналізу</div>
      <div class="pipeline-step"><div class="step-num">1</div><div><div class="step-name">Завантаження даних</div><div class="step-desc">{total_logs:,} записів</div></div></div>
      <div class="pipeline-step"><div class="step-num">2</div><div><div class="step-name">Isolation Forest</div><div class="step-desc">Виявлено {if_found} аномалій</div></div></div>
      <div class="pipeline-step"><div class="step-num">3</div><div><div class="step-name">Autoencoder</div><div class="step-desc">Виявлено {ae_found} аномалій</div></div></div>
      <div class="pipeline-step"><div class="step-num">4</div><div><div class="step-name">Консенсус + маскування</div><div class="step-desc">GDPR: IP та user захищені</div></div></div>
      <div class="pipeline-step"><div class="step-num">5</div><div><div class="step-name">Gemini LLM-аналіз</div><div class="step-desc">{llm_count} записів оцінено</div></div></div>
    </div>

    <div class="side-block">
      <div class="side-block-title">🔒 Маскування (GDPR)</div>
      <table class="mask-table">
        <tr><th>Тип</th><th>Токен</th><th>Реальне</th></tr>
        {mask_rows or '<tr><td colspan="3" style="color:var(--muted);text-align:center">—</td></tr>'}
      </table>
    </div>
  </div>
</div>

<div class="footer">
  СИСТЕМА ВИЯВЛЕННЯ АНОМАЛІЙ У ЛОГАХ БД &nbsp;·&nbsp;
  Isolation Forest + Autoencoder + Gemini LLM &nbsp;·&nbsp; {now}
</div>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    print(f"\n✅ HTML-звіт збережено: {output_path}")
    return output_path

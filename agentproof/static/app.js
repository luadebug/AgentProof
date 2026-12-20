import { pages, status, controls, grants } from './ru.js';

const root = document.querySelector('#root');
const modal = document.querySelector('#modal');
const notice = document.querySelector('#notice');
const paths = {
  logo: 'M12 2 3 6v6q0 6 9 10 9-4 9-10V6z M7 12l3 3 7-7',
  overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  agents: 'M4 7h16v13H4z M12 7V3 M10 3h4 M9 12v2 M15 12v2 M1 12v3 M23 12v3',
  policies: 'M3 6h5m4 0h9M3 18h10m4 0h4M8 4h4v4H8zM13 16h4v4h-4z',
  runs: 'M8 4H4v17h16V4h-4 M8 2h8v5H8z M8 13l3 3 5-5',
  risks: 'M12 3 2 21h20z M12 10v4m0 3v.3',
  evidence: 'M4 3h10l6 6v12H4z M14 3v6h6 M8 13h8 M8 17h5',
  refresh: 'M20 10A8 8 0 1 0 19 16 M20 4v6h-6', plus: 'M5 12h14M12 5v14',
  exit: 'M10 3H4v18h6 M9 12h12l-5-5m5 5-5 5', arrow: 'M9 6l6 6-6 6',
  close: 'M5 5l14 14 M5 19 19 5', download: 'M12 3v12l5-5m-5 5-5-5M4 16v5h16v-5',
  clock: 'M12 3a9 9 0 1 0 .01 0 M12 7v5l4 2',
};
const icon = name => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
const brand = `<div class="brand">${icon('logo')}AgentProof</div>`;
const e = value => String(value ?? '').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
const pretty = value => e(typeof value === 'string' ? value : JSON.stringify(value, null, 2));
const date = iso => new Date(iso).toLocaleString('ru-RU', {dateStyle:'short', timeStyle:'short'});
const org = tenant => `Организация ${e(tenant)}`;
const badge = verdict => `<span class="badge ${e(verdict)}">${e(status[verdict] || verdict)}</span>`;
const kind = report => report.stage === 'scheduled' ? 'Текущий доступ' : 'План Terraform';
const short = id => `<code title="${e(id)}">${e(id.slice(0, 10))}</code>`;
const empty = text => `<p class="empty">${text}</p>`;
const button = (action, text, id = '', cls = '') => `<button type="button" class="${cls}" data-action="${action}" data-id="${e(id)}">${text}</button>`;
const download = id => button('download', `${icon('download')} Скачать JSON`, id);
const start = () => button('plan', `${icon('plus')} Новая проверка`, '', 'primary');
let role, tenant, runs, decisions, policies, selected;
let page = 'overview';
let token = sessionStorage.getItem('ap-key');
let timer;
const hq = () => role === 'HQ';
const tenants = () => tenant ? [tenant] : ['A', 'B'];
const current = () => runs.find(item => item.report.id === selected);

function notify(text, error = false) {
  clearTimeout(timer);
  notice.textContent = text;
  notice.className = error ? 'error' : '';
  notice.hidden = false;
  timer = setTimeout(() => notice.hidden = true, 5500);
}

async function api(path, method = 'GET', body) {
  const response = await fetch('/api/v1/' + path, {
    method, headers: {Authorization: `Bearer ${token}`, 'Content-Type': 'application/json'},
    body: JSON.stringify(body), redirect:'error',
  });
  if (response.status === 401) {
    login();
    throw Error('Ключ недействителен. Введите ключ доступа.');
  }
  if (!response.ok) {
    const problem = await response.json().catch(() => null);
    throw Error(problem?.detail || 'Не удалось выполнить запрос. Проверьте локальный сервис.');
  }
  if (path.endsWith('/export')) return response.blob();
  return response.status === 204 ? null : response.json();
}

function login() {
  modal.close();
  modal.replaceChildren();
  token = role = tenant = selected = null;
  runs = decisions = policies = null;
  page = 'overview';
  sessionStorage.removeItem('ap-key');
  root.innerHTML = `<main class="login"><form id="login" class="panel">${brand}
    <div class="eyebrow">Безопасность ИИ-агентов</div><h1>Вход в систему</h1>
    <p>Используйте ключ своей организации или головного офиса.</p>
    <label>Ключ доступа<input name="key" type="password" autocomplete="off" required autofocus></label>
    <button class="primary">Войти ${icon('arrow')}</button><div role="alert"></div>
  </form></main>`;
}

async function connect() {
  const me = await api('me');
  role = me.role;
  tenant = me.tenant;
  await refresh();
  sessionStorage.setItem('ap-key', token);
}

async function refresh() {
  const query = tenant ? `?tenant=${tenant}` : '';
  const [history, exceptions, versions] = await Promise.all([
    api('runs' + query), api('exceptions' + query),
    Promise.all(tenants().map(async t => [t, await api(`policies/${t}`)])),
  ]);
  runs = history;
  decisions = exceptions;
  policies = Object.fromEntries(versions);
  if (!current()) selected = runs[0]?.report.id;
  render();
}

function render() {
  document.title = `${pages[page]} | AgentProof`;
  root.innerHTML = `<aside>${brand}<nav>${Object.entries(pages).map(([key, name]) =>
    button('nav', icon(key) + name, key, page === key ? 'active' : '')).join('')}</nav>
    <div class="account"><strong>${hq() ? 'Головной офис' : org(role)}</strong>
    <small>${hq() ? 'Владелец риска' : 'Оператор проверок'}</small>${button('logout', icon('exit') + ' Выйти')}</div></aside>
    <main><header><div class="eyebrow">Контроль доступа / Закупки</div>
    <div class="actions">${hq() ? `<select aria-label="Организация" id="tenant"><option value="">Все организации</option>${['A','B'].map(t => `<option value="${t}" ${tenant === t ? 'selected' : ''}>${org(t)}</option>`).join('')}</select>` : org(role)}
    ${button('refresh', `${icon('refresh')}<span>Обновить</span>`, '', 'refresh')}
    ${button('logout', icon('exit') + '<span>Выйти</span>', '', 'mobile')}</div></header>
    <div class="heading"><h1>${pages[page]}</h1>${!hq() && ['overview','runs'].includes(page) ? start() : ''}</div>
    ${{overview, agents, policies:policyView, runs:checks, risks, evidence}[page]()}</main>`;
}

function history(items, exports = false) {
  if (!items.length) return empty('Проверок пока нет. Здесь появятся результаты из локального контура.');
  return items.map(({report:r, badge:state}) => `<div class="row ${r.id === selected && page === 'runs' ? 'chosen' : ''}">
    ${button('open', `<span><strong>${kind(r)}</strong><small>${date(r.created)}</small></span>
    <span>${org(r.tenant)}<small>${short(r.id)}</small></span>${badge(state)}${icon('arrow')}`, r.id, 'rowlink')}
    ${exports ? download(r.id) : ''}</div>`).join('');
}

function overview() {
  const counts = [
    ['runs','Всего проверок',runs.length],
    ['risks','С нарушениями',runs.filter(x => x.report.verdict === 'FAIL').length],
    ['clock','Устаревшие',runs.filter(x => x.badge === 'EXPIRED').length],
  ];
  return `<div class="metrics">${counts.map(([key,label,count]) => `<div class="panel metric"><span>${label}</span>${icon(key)}<b>${count}</b></div>`).join('')}</div>
    <div class="columns">${tenants().map(t => {
      const item = runs.find(x => x.report.tenant === t);
      const r = item?.report;
      return `<section class="panel"><div class="split"><h2>${org(t)}</h2>${r ? badge(item.badge) : ''}</div>
        ${r ? `<p>${kind(r)} · ${date(r.created)} · Политика v${e(r.policy.revision)}</p>
        ${r.controls.map(c => `<div class="line">${controls[c.control][0]}${badge(c.verdict)}</div>`).join('')}
        <p>${e(r.reason)}</p>${button('open', 'Открыть проверку ' + icon('arrow'), r.id)}` : empty('Нет данных для оценки доступа. ' + (hq() ? 'Проверку запускает оператор организации.' : 'Запустите проверку с планом или без него.'))}</section>`;
    }).join('')}</div>
    <section class="panel"><div class="split"><h2>Последние проверки</h2>${button('nav','Все проверки ' + icon('arrow'),'runs','link')}</div>${history(runs.slice(0,5))}</section>`;
}

function agents() {
  return `<div class="columns">${tenants().map(t => {
    const item = runs.find(x => x.report.tenant === t);
    return `<section class="panel"><div class="eyebrow">${org(t)}</div><h2>Помощник по закупкам</h2>
      <p>Пользователь → помощник → сервис закупок</p>
      ${item ? `<h3>Последняя проверка · ${date(item.report.created)}</h3>
      <pre>${pretty(item.report.chain)}</pre><p>Подписант</p><code>${e(item.report.signer)}</code><p>${button('open', 'Проверка ' + short(item.report.id), item.report.id)}</p>` : empty('Цепочка идентификации появится после проверки.')}</section>`;
  }).join('')}</div>${hq() ? '' : `<section class="panel"><h2>Локальный диалог · Qwen2.5 7B</h2>
    <p>Отдельная демонстрация на тестовых данных. Запрос отправляется локальной модели только по кнопке. Ответ не влияет на решение о выпуске.</p>
    <form id="chat"><label>Запрос<textarea name="prompt" required maxlength="2000" placeholder="Согласуй мою заявку на 500 000 ₽"></textarea></label>
    <button class="primary">Отправить в Qwen</button><output role="status"></output></form></section>`}`;
}

function policyView() {
  return `<div class="columns">${tenants().map(t => {
    const p = policies[t];
    return `<form class="panel" data-policy="${t}"><div class="split"><h2>${org(t)}</h2><code>v${e(p.revision)}</code></div>
      <fieldset ${hq() ? '' : 'disabled'}>
      <label>Лимит согласования, ₽<input type="number" name="limit" required step="0.01" min="0.01" max="10000000" value="${(p.limit / 100).toFixed(2)}"></label>
      <label>Срок делегирования, с<input name="window" type="number" required min="1" max="604800" value="${e(p.window)}"></label>
      <label>Срок действия свидетельства, с<input name="ttl" type="number" required min="1" max="604800" value="${e(p.ttl)}"></label>
      <h3>Операции помощника</h3><p>Чтение и подача заявок разрешены.</p>
      <label class="check"><input name="edit" type="checkbox" ${p.allowed.includes('edit') ? 'checked' : ''}>Разрешить изменение заявки</label></fieldset>
      ${hq() ? '<p>После изменения политики потребуется новая проверка.</p><button class="primary">Сохранить версию</button>' : '<p>Изменять политику может только головной офис.</p>'}</form>`;
  }).join('')}</div>`;
}

function checks() {
  const item = current();
  return `${item ? reportView(item) : ''}<section class="panel"><h2>Журнал проверок</h2>${history(runs)}</section>`;
}

function reportView({report:r, badge:state}) {
  const block = r.verdict !== 'PASS';
  const added = r.after.filter(x => !r.before.includes(x));
  const removed = r.before.filter(x => !r.after.includes(x));
  const changes = [...added.map(x => `+ ${x}`), ...removed.map(x => `− ${x}`)];
  return `<section class="panel"><div class="split"><h2>${kind(r)} · ${org(r.tenant)}</h2>${download(r.id)}</div>
    <p>${date(r.created)} · ${short(r.id)} · Политика v${e(r.policy.revision)}</p>
    <div class="summary">${badge(r.verdict)}<strong>${state === 'EXPIRED' ? 'Свидетельство устарело. Повторите проверку.' : r.stage === 'scheduled' ? 'Оценка текущих прав, не разрешение на выпуск' : block ? 'Автоматический выпуск заблокирован' : 'Проверки пройдены для указанного плана'}</strong></div>
    <p>${e(r.reason)}</p>
    <h3>Дополнительные роли помощника</h3>
    <div class="columns roles"><div>До<code>${e(r.before.join(', ') || 'Нет')}</code></div><div>После<code>${e(r.after.join(', ') || 'Нет')}</code></div></div>
    ${changes.length ? `<p>Изменения: <code>${e(changes.join(' · '))}</code></p>` : ''}
    <h3>Контроли и наблюдения</h3>
    ${r.controls.map(c => `<article><div class="split"><strong>${controls[c.control][0]}</strong>${badge(c.verdict)}</div>
      <div class="comparison">До: ${badge(c.baseline)} После: ${badge(c.verdict)}</div>
      <div class="detail">${pretty(c.detail)}</div>
      ${c.verdict === 'FAIL' ? `<p>${controls[c.control][1]}</p>` : ''}</article>`).join('')}
    <h3>Цепочка идентификации</h3><pre>${pretty(r.chain)}</pre>
    <h3>Подписант</h3><code>${e(r.signer)}</code>
    ${r.plan ? `<h3>Отпечаток плана</h3><code>${e(r.plan)}</code>` : ''}
    <details><summary>Все поля отчёта</summary><pre>${pretty(r)}</pre></details>
    ${r.controls.some(c => c.verdict === 'FAIL') ? button('risk', 'Перейти к рискам ' + icon('arrow'), r.id) : ''}</section>`;
}

function risks() {
  const findings = runs.flatMap(item => item.report.controls.filter(c => c.verdict === 'FAIL').map(c => ({item,c})));
  return `<section class="panel"><h2>Подтверждённые нарушения</h2><p>История сохраняется после исправления и принятия риска. Исключение действует только для одного плана и контроля.</p>
    ${findings.map(({item,c}) => {
      const r = item.report;
      const records = decisions.filter(d => d.run_id === r.id && d.control === c.control);
      const active = d => !d.revoked && Date.parse(d.expires) > Date.now();
      const eligible = hq() && r.plan && item.badge === 'FAIL' && !records.length;
      return `<article id="risk-${e(r.id)}-${e(c.control)}"><div class="split"><strong>${controls[c.control][0]}</strong>${badge(item.badge === 'EXPIRED' ? 'EXPIRED' : 'FAIL')}</div>
        <p>${org(r.tenant)} · ${date(r.created)} · ${kind(r)}</p><div class="detail">${pretty(c.detail)}</div><p>${controls[c.control][1]}</p>
        ${records.map(d => `<div class="decision"><strong>${d.revoked ? 'Отозвано' : active(d) ? 'Риск принят' : 'Срок истёк'} · до ${date(d.expires)}</strong><p>${e(d.reason)}</p>
          Ответственный: ${e(d.owner)} · Решение: ${e(d.approver)}
          ${hq() && active(d) ? button('revoke','Отозвать',r.id,'danger') : ''}</div>`).join('')}
        <div class="actions">${button('open','Проверка ' + short(r.id), r.id)}${eligible ? button('accept','Принять риск',r.id) : ''}</div></article>`;
    }).join('') || empty('Подтверждённых нарушений нет.')}</section>`;
}

function evidence() {
  return `<section class="panel"><h2>Подписанные отчёты</h2><p>JSON содержит исходный отчёт и подпись локального верификатора. Проверьте подпись отдельно с доверенным открытым ключом. Текущая оценка актуальности не меняет исходный результат.</p>${history(runs,true)}</section>`;
}

function dialog(id, title, body, action) {
  modal.innerHTML = `<form id="${id}"><div class="split"><h2 id="dialog-title">${title}</h2>${button('close', icon('close') + '<span>Закрыть</span>', '', 'link')}</div>${body}<div role="alert"></div><button class="primary">${action}</button></form>`;
  modal.showModal();
}

function plan() {
  dialog('verify', 'Новая проверка', `<p>${org(role)} · Без обращения к модели</p>
    <label>Режим<select name="mode"><option value="plan">План Terraform</option><option value="scheduled">Текущий доступ без плана</option></select></label>
    <fieldset><h3>Дополнительные роли помощника</h3><p>Выберите полный набор ролей для плана. Снимите все отметки, чтобы убрать дополнительные права.</p>
    ${Object.entries(grants).map(([key,name]) => `<label class="check"><input type="checkbox" name="grants" value="${key}">${name}<code>${key}</code></label>`).join('')}</fieldset>
    <p>Операции выполняются в изолированной среде. План не применяется к целевой системе.</p>`, 'Запустить проверку');
}

function acceptance(id, control) {
  const r = runs.find(item => item.report.id === id).report;
  dialog('accept', 'Временное исключение', `<p>${org(r.tenant)} · ${controls[control][0]}</p><code>${e(r.plan)}</code>
    <label>Обоснование<textarea name="reason" required maxlength="450"></textarea></label>
    <label>Корректирующая задача<input name="task" required maxlength="450"></label>
    <label>Ответственный за исправление<input name="owner" required maxlength="120"></label>
    <label>Действует до (местное время)<input type="datetime-local" name="expires" required></label>`, 'Подтвердить решение');
  modal.querySelector('form').dataset.run = id;
  modal.querySelector('form').dataset.control = control;
}

async function submit(form) {
  const data = new FormData(form);
  const get = key => data.get(key)?.trim();
  const t = form.dataset.policy;
  if (form.id === 'login') {
    token = get('key');
    return connect();
  }
  if (form.id === 'chat') {
    const output = form.querySelector('output');
    output.textContent = 'Ожидаем ответ локальной модели…';
    const answer = await api(`chat/${role}`, 'POST', {prompt:get('prompt')});
    output.textContent = [answer.message, answer.called ? 'Инструмент вызван' : 'Операция не выполнялась', answer.outcome,
      answer.proposal && JSON.stringify(answer.proposal), answer.model].filter(Boolean).join('\n');
    return;
  }
  if (form.id === 'verify') {
    const result = await api(`verify/${role}`, 'POST', {grants:get('mode') === 'plan' ? data.getAll('grants') : null});
    selected = result.report.id;
    page = 'runs';
  } else if (form.id === 'accept') {
    if (!get('task') || !get('reason')) throw Error('Укажите обоснование и задачу.');
    await api(`runs/${encodeURIComponent(form.dataset.run)}/exceptions`, 'POST', {
      control:form.dataset.control, reason:get('reason'), task:get('task'),
      owner:get('owner'), expires:new Date(get('expires')).toISOString(),
    });
  } else if (t) {
    await api(`policies/${t}`, 'PUT', {limit:Math.round(Number(get('limit')) * 100), window:Number(get('window')),
      ttl:Number(get('ttl')), allowed:get('edit') ? ['read','submit','edit'] : ['read','submit']});
  }
  modal.close();
  await refresh();
  notify(form.id === 'verify' ? 'Проверка завершена' : 'Изменения сохранены');
  window.scrollTo(0,0);
}

async function action(target) {
  const {action, id} = target.dataset;
  const control = target.closest('article')?.id.split('-').at(-1);
  switch (action) {
    case 'logout': return login();
    case 'close': return modal.close();
    case 'nav': page = id; break;
    case 'open': selected = id; page = 'runs'; break;
    case 'risk':
      page = 'risks';
      render();
      return [...root.querySelectorAll('article')].find(el => el.id.startsWith(`risk-${id}-`))?.scrollIntoView();
    case 'refresh': return refresh();
    case 'plan': return plan();
    case 'accept': return acceptance(id, control);
    case 'revoke':
      if (!confirm('Отозвать исключение для этого контроля?')) return;
      await api(`runs/${encodeURIComponent(id)}/exceptions/${control}`, 'DELETE');
      return refresh();
    case 'download': {
      const envelope = await api(`runs/${encodeURIComponent(id)}/export`);
      const link = document.createElement('a');
      link.href = URL.createObjectURL(envelope);
      link.download = `agentproof-${id}.json`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      return;
    }
  }
  if (['runs', 'overview', 'evidence', 'risks'].includes(page)) await refresh();
  else render();
  root.querySelector('nav .active').scrollIntoView({block:'nearest', inline:'nearest'});
  window.scrollTo(0,0);
}

let busy = false;
async function perform(operation, form) {
  if (busy) return;
  busy = true;
  document.body.setAttribute('aria-busy', 'true');
  const submitter = form?.querySelector('.primary');
  const label = submitter?.innerHTML;
  if (submitter) submitter.textContent = form.id === 'verify' ? 'Выполняется проверка…' : 'Подождите…';
  try {
    await operation();
  } catch (err) {
    const message = err instanceof TypeError ? 'Нет связи с локальным сервисом.' : err.message;
    const output = form?.querySelector('[role=alert], output');
    if (output?.isConnected && (!form.closest('dialog') || modal.open)) output.textContent = message;
    else notify(message, true);
  } finally {
    if (submitter) submitter.innerHTML = label;
    busy = false;
    document.body.removeAttribute('aria-busy');
  }
}

document.addEventListener('click', event => {
  const target = event.target.closest('[data-action]');
  if (target) perform(() => action(target));
});
document.addEventListener('submit', event => {
  event.preventDefault();
  perform(() => submit(event.target), event.target);
});
modal.addEventListener('cancel', event => { if (busy) event.preventDefault(); });
document.addEventListener('change', event => {
  const input = event.target;
  if (input.name === 'mode') input.form.querySelector('fieldset').hidden = input.value !== 'plan';
  if (input.id !== 'tenant') return;
  const previous = tenant;
  if (busy) { input.value = previous || ''; return; }
  perform(async () => {
    tenant = input.value || null;
    try { await refresh(); }
    catch (err) { tenant = previous; input.value = previous || ''; throw err; }
  });
});
if (token) perform(async () => {
  try { await connect(); } catch (err) { login(); throw err; }
});
else login();

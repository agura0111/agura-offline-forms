/*
 * offline-forms/app.js — あ蔵 書類（オフライン）
 * 2026-12-15: サーバー・DBに一切つながらずに、同意書・インタビューシート・カウンセリングシートを記入するアプリ。
 *   - 名簿と書類の形は、PCのバックアップビューアーが書き出す「タブレット用データ」(.agtab, AGURA-SEALED-1)から読む
 *   - 端末内(IndexedDB)の名簿・記入内容は、パスコードから作った鍵で暗号化して保存する(平文では置かない)
 *   - 記入した書類は「書き出し」で .agof(同じ暗号化)にして、復旧後にシステムへ取り込む(取り込み側は別途)
 *   - fetch は一切しない(sw.js だけがアプリ自身のファイルを扱う)
 */
'use strict';
(() => {
const APP_VERSION = '2026-12-15.2';
const ITER = 310000;
const IDLE_LOCK_MS = 10 * 60 * 1000;
const FORM_NAMES = {consent: '同意書', interview: 'インタビューシート', counseling: 'カウンセリングシート'};
const $app = document.getElementById('app');

/* ---------- 画面の部品 ---------- */
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k in el) el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid.nodeType ? kid : String(kid));
  return el;
}
let view = '';
function render(name, node) {
  view = name;
  $app.replaceChildren(node);
  window.scrollTo(0, 0);
}
function busy(button, text) {
  const old = button.textContent;
  button.disabled = true; button.textContent = text;
  return () => { button.disabled = false; button.textContent = old; };
}
function ask(message, okText, cancelText) {
  return new Promise(resolve => {
    const box = h('div', {class: 'modal'}, h('div', {class: 'card'},
      h('p', {text: message}),
      h('div', {class: 'row'},
        cancelText ? h('button', {text: cancelText, onclick: () => { box.remove(); resolve(false); }}) : null,
        h('button', {class: 'primary', text: okText || 'OK', onclick: () => { box.remove(); resolve(true); }}))));
    document.body.append(box);
  });
}
const plain = html => String(html || '').replace(/<br\s*\/?>/gi, '\n').replace(/<\/(p|div|li)>/gi, '\n').replace(/<[^>]*>/g, '')
  .replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&amp;/g, '&').trim();
const norm = s => String(s || '').normalize('NFKC').replace(/[\s\-ー－]/g, '').replace(/[ァ-ン]/g, c => String.fromCharCode(c.charCodeAt(0) - 0x60)).toLowerCase();
const values = v => (v && typeof v === 'object') ? Object.values(v) : [];
function nowLocal() {
  const d = new Date(), p = n => String(n).padStart(2, '0'), off = -d.getTimezoneOffset();
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds())
    + (off >= 0 ? '+' : '-') + p(Math.floor(Math.abs(off) / 60)) + ':' + p(Math.abs(off) % 60);
}
const shortTime = iso => String(iso || '').slice(0, 16).replace('T', ' ');

/* ---------- 暗号(AGURA-SEALED-1) ---------- */
const te = new TextEncoder(), td = new TextDecoder();
function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function deriveKey(pass, salt, iter) {
  const base = await crypto.subtle.importKey('raw', te.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter}, base, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}
async function gzip(bytes, decompress) {
  const stream = new Blob([bytes]).stream().pipeThrough(decompress ? new DecompressionStream('gzip') : new CompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}
async function seal(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, key, await gzip(te.encode(JSON.stringify(obj)))));
  return {iv: b64(iv), data: b64(data)};
}
async function unseal(key, box) {
  const bytes = await crypto.subtle.decrypt({name: 'AES-GCM', iv: unb64(box.iv)}, key, unb64(box.data));
  return JSON.parse(td.decode(await gzip(new Uint8Array(bytes), true)));
}
async function openFile(text, pass, kind) {
  let file;
  try { file = JSON.parse(text); } catch (e) { throw new Error('このファイルは読めません。タブレット用データ(.agtab)を選んでください。'); }
  if (!file || file.format !== 'AGURA-SEALED-1' || file.kind !== kind) throw new Error('このファイルは読めません。タブレット用データ(.agtab)を選んでください。');
  const key = await deriveKey(pass, unb64(file.salt), Number(file.iter) || ITER);
  try { return await unseal(key, file); } catch (e) { throw new Error('パスコードが違います。'); }
}

/* ---------- 端末内の保存(IndexedDB、値は暗号化) ---------- */
const DB = (() => {
  let opening;
  const open = () => opening || (opening = new Promise((resolve, reject) => {
    const req = indexedDB.open('agura-offline-forms', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('kv');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  }));
  const run = async (mode, fn) => {
    const db = await open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('kv', mode), req = fn(tx.objectStore('kv'));
      tx.oncomplete = () => resolve(req ? req.result : undefined);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('保存できませんでした'));
    });
  };
  return {
    get: k => run('readonly', s => s.get(k)),
    put: (k, v) => run('readwrite', s => s.put(v, k)),
    del: k => run('readwrite', s => s.delete(k)),
    keys: () => run('readonly', s => s.getAllKeys()),
    clear: () => run('readwrite', s => s.clear()),
  };
})();

const S = {key: null, vault: null, data: null, newCustomers: [], customer: null, plan: null, lastTouch: Date.now()};

async function saveData(tablet) {
  await DB.put('data', await seal(S.key, tablet));
  await DB.put('meta', {backup_generated: tablet.backup_generated, customers: tablet.customers.length, imported_at: nowLocal()});
  S.data = tablet;
}
async function loadAll() {
  S.data = await unseal(S.key, await DB.get('data'));
  S.newCustomers = [];
  for (const k of await DB.keys()) if (String(k).startsWith('newcust:')) S.newCustomers.push(await unseal(S.key, await DB.get(k)));
}
async function listRecords() {
  const out = [];
  for (const k of await DB.keys()) {
    if (!String(k).startsWith('rec:')) continue;
    const row = await DB.get(k);
    out.push({key: k, meta: row.meta, record: await unseal(S.key, row.box)});
  }
  return out.sort((a, b) => String(b.meta.created_at).localeCompare(String(a.meta.created_at)));
}
async function saveRecord(form, body) {
  const c = S.customer;
  const record = {
    id: crypto.randomUUID(), form, created_at: nowLocal(), app_version: APP_VERSION, backup_generated: S.data.backup_generated,
    customer: c.source === 'backup'
      ? {source: 'backup', id: c.id, full_name: c.full_name, full_name_kana: c.full_name_kana, phone: c.phone}
      : {source: 'new', local_id: c.local_id, full_name: c.full_name, full_name_kana: c.full_name_kana, phone: c.phone,
         gender: c.gender, birth_date: c.birth_date, postal_code: c.postal_code, address: c.address},
    ...body,
  };
  await DB.put('rec:' + record.id, {meta: {form, created_at: record.created_at, exported_at: null, backup_at: null}, box: await seal(S.key, record)});
  return record;
}

/* ---------- 起動・ロック ---------- */
async function start() {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js').catch(() => {});
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  S.vault = await DB.get('vault');
  if (S.vault) lockScreen(); else setupScreen();
}

function setupScreen() {
  const file = h('input', {type: 'file'});
  const pass = h('input', {type: 'password', autocomplete: 'off'});
  const msg = h('p', {class: 'err'});
  const go = h('button', {class: 'primary', text: '読み込んで始める', onclick: async () => {
    if (!file.files[0] || !pass.value) { msg.textContent = 'ファイルとパスコードを入れてください。'; return; }
    const done = busy(go, '読み込んでいます…');
    try {
      const tablet = await openFile(await file.files[0].text(), pass.value, 'tablet-data');
      if (tablet.format !== 'AGURA-TABLET-1') throw new Error('このファイルは読めません。');
      const salt = crypto.getRandomValues(new Uint8Array(16));
      S.key = await deriveKey(pass.value, salt, ITER);
      S.vault = {salt: b64(salt), iter: ITER, check: await seal(S.key, {ok: true})};
      await saveData(tablet);
      await DB.put('vault', S.vault);
      pass.value = '';
      await loadAll();
      home();
    } catch (e) { msg.textContent = e.message; done(); }
  }});
  render('setup', h('section', {class: 'card narrow'},
    h('h1', {text: 'あ蔵 書類（オフライン）'}),
    h('p', {text: 'はじめに、PCのバックアップビューアーで作った「タブレット用データ」(.agtab) を読み込みます。パスコードは、書き出すときに決めたものです。このパスコードで、アプリを開きます。'}),
    h('label', {class: 'field'}, h('span', {text: 'タブレット用データ'}), file),
    h('label', {class: 'field'}, h('span', {text: 'パスコード'}), pass),
    go, msg));
}

function lockScreen() {
  S.key = null; S.data = null; S.newCustomers = []; S.customer = null; S.plan = null;
  const pass = h('input', {type: 'password', autocomplete: 'off'});
  const msg = h('p', {class: 'err'});
  const go = h('button', {class: 'primary', text: '開く', onclick: async () => {
    const done = busy(go, '確認しています…');
    try {
      const key = await deriveKey(pass.value, unb64(S.vault.salt), S.vault.iter);
      try { await unseal(key, S.vault.check); } catch (e) { throw new Error('パスコードが違います。'); }
      S.key = key;
      await loadAll();
      // スタッフがロックを開けたときに、控えのない書類を自動で保存する(ボタンを押した流れの中なので、ダウンロードが止められない)
      let saved = 0;
      try { saved = await autoBackup(); } catch (e) { /* 控えに失敗しても、書類は端末内に残っている */ }
      home(saved ? '控えを ' + saved + '件、ダウンロードフォルダに保存しました（暗号化済み）。' : '');
    } catch (e) { msg.textContent = e.message; pass.value = ''; done(); }
  }});
  pass.addEventListener('keydown', e => { if (e.key === 'Enter') go.click(); });
  render('lock', h('section', {class: 'card narrow'},
    h('h1', {text: 'あ蔵 書類（オフライン）'}),
    h('p', {class: 'sub', text: 'スタッフ用のパスコードを入れてください。'}),
    h('label', {class: 'field'}, h('span', {text: 'パスコード'}), pass),
    go, msg,
    h('button', {class: 'ghost', text: 'パスコードを忘れた・この端末の中身を全部消す', onclick: resetAll})));
  setTimeout(() => pass.focus(), 50);
}

async function resetAll() {
  const keys = await DB.keys();
  const unsent = (await Promise.all(keys.filter(k => String(k).startsWith('rec:')).map(k => DB.get(k)))).filter(r => !r.meta.exported_at).length;
  if (!await ask('この端末の名簿と、記入した書類をすべて消します。' + (unsent ? '\nまだ送っていない書類が ' + unsent + ' 件あります。これも消え、元に戻せません。' : '\n元に戻せません。'), '消す', 'やめる')) return;
  if (unsent && !await ask('本当に消しますか？ 送っていない書類 ' + unsent + ' 件が失われます。', '消す', 'やめる')) return;
  await DB.clear();
  S.vault = null;
  setupScreen();
}

/* ---------- ホーム(スタッフ) ---------- */
async function home(note) {
  S.customer = null; S.plan = null;
  const recs = await listRecords();
  const unsent = recs.filter(r => !r.meta.exported_at).length;
  const results = h('div');
  const search = h('input', {type: 'search', placeholder: '氏名・ふりがな・電話番号で探す', autocomplete: 'off'});
  const draw = () => {
    const q = norm(search.value);
    results.replaceChildren();
    if (!q) return;
    const all = [...S.newCustomers.map(c => ({...c, source: 'new'})), ...S.data.customers.map(c => ({...c, source: 'backup'}))];
    const hits = all.filter(c => [c.full_name, c.full_name_kana, c.phone].some(v => norm(v).includes(q))).slice(0, 40);
    for (const c of hits) {
      results.append(h('button', {class: 'result', onclick: () => customerScreen(c)},
        h('span', null, h('span', {class: 'name', text: c.full_name || '(名前なし)'}), c.source === 'new' ? h('span', {class: 'tag new', text: 'この端末で新規'}) : null,
          h('br'), h('span', {class: 'sub', text: [c.full_name_kana, c.phone].filter(Boolean).join('　')})),
        h('span', {class: 'sub', text: c.last_visit ? '最終来店 ' + c.last_visit : ''})));
    }
    if (!hits.length) results.append(h('p', {class: 'sub', text: '見つかりません。名簿にいない方は「新規のお客様」から記入してください。'}));
  };
  search.addEventListener('input', draw);
  const ready = 'serviceWorker' in navigator && navigator.serviceWorker.controller;
  render('home', h('div', null,
    h('div', {class: 'top'},
      h('div', {class: 'grow'}, h('h1', {text: 'あ蔵 書類（オフライン）'}),
        h('p', {class: 'sub', text: '名簿: ' + S.data.backup_generated + ' 時点のバックアップ／' + S.data.customers.length + '人'})),
      h('button', {text: 'ロック', onclick: lockScreen})),
    note ? h('p', {class: 'notice', text: '✓ ' + note}) : null,
    h('section', {class: 'card'}, search, h('div', {style: 'margin-top:12px'}, results),
      h('button', {class: 'accent big wide', text: '＋ 新規のお客様（名簿にいない方）', onclick: newCustomerScreen})),
    h('section', {class: 'card'},
      h('button', {class: 'wide', text: '記入した書類　' + recs.length + '件' + (unsent ? '（まだ送っていない ' + unsent + '件）' : ''), onclick: recordsScreen}),
      h('button', {class: 'wide', text: '名簿・書類の形を新しくする（タブレット用データを読み込む）', onclick: updateDataScreen})),
    h('p', {class: 'footer', text: (ready ? 'この端末はオフラインで使えます' : 'オフラインの準備ができていません。一度ネットにつながった状態で開き直してください') + '　／　版 ' + APP_VERSION})));
  setTimeout(() => search.focus(), 50);
}

function newCustomerScreen() {
  const f = {};
  const input = (key, label, type) => (f[key] = h('input', {type: type || 'text', autocomplete: 'off'}), h('label', {class: 'field'}, h('span', {text: label}), f[key]));
  const gender = h('select', null, h('option', {value: '', text: '未選択'}), h('option', {value: 'female', text: '女性'}), h('option', {value: 'male', text: '男性'}));
  const msg = h('p', {class: 'err'});
  render('newcust', h('div', null,
    h('div', {class: 'top'}, h('h1', {class: 'grow', text: '新規のお客様'}), h('button', {text: '戻る', onclick: home})),
    h('section', {class: 'card'},
      h('p', {class: 'sub', text: '名簿にいない方です。システムに取り込むときに、既存のお客様と同じ人か確認します。'}),
      input('full_name', 'お名前（必須）'), input('full_name_kana', 'ふりがな'), input('phone', '電話番号', 'tel'),
      h('label', {class: 'field'}, h('span', {text: '性別'}), gender),
      input('birth_date', '生年月日', 'date'), input('postal_code', '郵便番号'), input('address', 'ご住所'),
      h('button', {class: 'primary', text: '登録して書類へ', onclick: async () => {
        if (!f.full_name.value.trim()) { msg.textContent = 'お名前を入れてください。'; return; }
        const c = {source: 'new', local_id: crypto.randomUUID(), created_at: nowLocal(), gender: gender.value};
        for (const k of Object.keys(f)) c[k] = f[k].value.trim();
        await DB.put('newcust:' + c.local_id, await seal(S.key, c));
        S.newCustomers.push(c);
        customerScreen(c);
      }}), msg)));
}

async function customerScreen(c) {
  S.customer = c;
  const mine = (await listRecords()).filter(r => c.source === 'backup' ? r.record.customer.id === c.id : r.record.customer.local_id === c.local_id);
  render('customer', h('div', null,
    h('div', {class: 'top'},
      h('div', {class: 'grow'}, h('h1', {text: (c.full_name || '(名前なし)') + ' 様'}),
        h('p', {class: 'sub', text: [c.full_name_kana, c.phone, c.last_visit ? '最終来店 ' + c.last_visit : (c.source === 'new' ? 'この端末で新規登録' : '')].filter(Boolean).join('　')})),
      h('button', {text: '戻る', onclick: home})),
    h('section', {class: 'card'},
      h('h2', {text: '記入する書類を選ぶ'}),
      h('button', {class: 'accent big wide', text: 'はじめての方：同意書 → インタビュー → カウンセリング（続けて記入）', onclick: () => plan(['consent', 'interview', 'counseling'])}),
      h('button', {class: 'big wide', text: '同意書', onclick: () => plan(['consent'])}),
      h('button', {class: 'big wide', text: 'インタビューシート', onclick: () => plan(['interview'])}),
      h('button', {class: 'big wide', text: 'カウンセリングシート', onclick: () => plan(['counseling'])})),
    mine.length ? h('section', {class: 'card'}, h('h2', {text: 'この端末で記入済み'}),
      mine.map(r => h('p', {text: shortTime(r.meta.created_at) + '　' + FORM_NAMES[r.meta.form] + (r.record.counseling ? '（' + r.record.counseling.sheet_label + '）' : '')}))) : null));
}

/* スタッフが書類の種類を選んでから、お客様に渡す */
function plan(forms) {
  S.plan = {forms, index: 0, consent: null, sheet: null};
  if (forms.includes('consent')) return chooseConsent();
  if (forms.includes('counseling')) return chooseSheet();
  handOver();
}
function chooseConsent() {
  const list = S.data.consents || [];
  render('choose', h('div', null,
    h('div', {class: 'top'}, h('h1', {class: 'grow', text: 'どの同意書にしますか'}), h('button', {text: '戻る', onclick: () => customerScreen(S.customer)})),
    h('section', {class: 'card'},
      list.length ? null : h('p', {class: 'err', text: 'タブレット用データに同意書がありません。'}),
      list.map(d => h('button', {class: 'wide', onclick: () => { S.plan.consent = d; S.plan.forms.includes('counseling') ? chooseSheet() : handOver(); }},
        h('strong', {text: d.title}), d.addenda.length ? h('span', {text: '　＋ ' + d.addenda.join('・')}) : null,
        h('br'), h('span', {class: 'sub', text: '最終の同意 ' + shortTime(d.last_used) + '　／　' + d.count + '件'}))))));
}
function chooseSheet() {
  const sheets = S.data.counseling || [];
  const button = s => h('button', {class: 'wide big', text: s.label, onclick: () => { S.plan.sheet = s; handOver(); }});
  render('choose', h('div', null,
    h('div', {class: 'top'}, h('h1', {class: 'grow', text: 'どのカウンセリングシートにしますか'}), h('button', {text: '戻る', onclick: () => customerScreen(S.customer)})),
    h('section', {class: 'card'}, sheets.filter(s => !s.staff_only).map(button)),
    h('section', {class: 'card'}, h('h2', {text: '店側が記入するシート'}), sheets.filter(s => s.staff_only).map(button))));
}
function handOver() {
  render('handover', h('div', {class: 'thanks'},
    h('h1', {text: 'タブレットをお客様にお渡しください'}),
    h('p', {text: (S.customer.full_name || '') + ' 様　／　' + S.plan.forms.map(f => FORM_NAMES[f]).join(' → ')}),
    h('button', {class: 'primary big', text: 'はじめる', onclick: nextForm}),
    h('p', null, h('button', {class: 'ghost', text: 'やめる', onclick: () => customerScreen(S.customer)}))));
}
function nextForm() {
  const form = S.plan.forms[S.plan.index];
  if (!form) return thanks();
  if (form === 'consent') consentForm(S.plan.consent);
  else if (form === 'interview') interviewForm();
  else counselingForm(S.plan.sheet);
}
function steps() {
  if (S.plan.forms.length < 2) return null;
  return h('div', {class: 'steps'}, S.plan.forms.map((f, i) => h('span', {class: i < S.plan.index ? 'done' : i === S.plan.index ? 'now' : '', text: (i + 1) + '. ' + FORM_NAMES[f]})));
}
async function cancelForm() {
  if (await ask('記入をやめますか？ このページの入力内容は保存されません。', 'やめる', '続ける')) lockScreen();
}
async function finishForm(form, body) {
  await saveRecord(form, body);
  S.plan.index++;
  nextForm();
}
function thanks() {
  render('thanks', h('div', {class: 'thanks'},
    h('h1', {text: 'ご記入ありがとうございました'}),
    h('p', {text: 'タブレットをスタッフにお返しください。'}),
    h('button', {class: 'primary big', text: 'スタッフに戻す', onclick: lockScreen})));
}
function formHeader(title) {
  return h('div', null, h('div', {class: 'top'}, h('h1', {class: 'grow', text: title}), h('button', {text: '中止', onclick: cancelForm})), steps());
}

/* ---------- 同意書 ---------- */
// 本番 precheckBuildConsentChecksForCustomer() と同じ: 追加同意に確認項目があればそれだけ、無ければ共通の項目
function consentChecks(t) {
  const rows = [], bySort = (a, b) => a.sort - b.sort;
  for (const ad of values(t.addenda)) for (const c of values(ad.extra_checks)) {
    if (String(c.label || '').trim() && ad.code) rows.push({kind: 'addenda_extra', id: String(c.id || ''), code: String(ad.code), label: String(c.label), required: !!c.required, sort: Number(c.sort_order || 0)});
  }
  if (rows.length) return rows.sort(bySort);
  // 文言が無い古い控えは、本番の同意書PDF(precheckPdfBuildConsent)と同じ既定の文にする
  rows.push({kind: 'consent_label', label: String(t.consent_label || '').trim() || '私は、上記記載内容について説明を受け、理解し、施術を受けることに同意致します。', required: true, sort: Number(t.consent_label_sort_order ?? 10)});
  rows.push({kind: 'future_label', label: String(t.future_label || '').trim() || 'また、次回以降も同意致します。', required: false, sort: Number(t.future_label_sort_order ?? 100)});
  for (const c of values(t.extra_checks)) if (String(c.label || '').trim()) rows.push({kind: 'common_extra', id: String(c.id || ''), label: String(c.label), required: !!c.required, sort: Number(c.sort_order || 0)});
  return rows.sort(bySort);
}

function signaturePad() {
  const canvas = h('canvas'), hint = h('span', {class: 'hint', text: 'ここに指でご署名ください'});
  const wrap = h('div', {class: 'sig-wrap'}, canvas, hint);
  let ctx, drawing = false, empty = true, last = null;
  const setup = () => {
    const r = canvas.getBoundingClientRect(), dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(r.width * dpr); canvas.height = Math.round(r.height * dpr);
    ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr); ctx.lineWidth = 3; ctx.lineCap = ctx.lineJoin = 'round'; ctx.strokeStyle = '#111';
    empty = true; hint.hidden = false;
  };
  const point = e => { const r = canvas.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  canvas.addEventListener('pointerdown', e => { if (!ctx) setup(); drawing = true; last = point(e); canvas.setPointerCapture(e.pointerId); e.preventDefault(); });
  canvas.addEventListener('pointermove', e => {
    if (!drawing) return;
    const p = point(e);
    ctx.beginPath(); ctx.moveTo(last[0], last[1]); ctx.lineTo(p[0], p[1]); ctx.stroke();
    last = p; empty = false; hint.hidden = true; wrap.classList.remove('missing');
  });
  const stop = () => { drawing = false; };
  canvas.addEventListener('pointerup', stop); canvas.addEventListener('pointercancel', stop);
  requestAnimationFrame(setup);
  return {
    el: wrap,
    clear: setup,
    isEmpty: () => empty,
    // 本番と同じく、描いた部分だけに切り詰めたPNG
    image() {
      const {width, height} = canvas, px = ctx.getImageData(0, 0, width, height).data;
      let x0 = width, y0 = height, x1 = -1, y1 = -1;
      for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) if (px[(y * width + x) * 4 + 3] > 0) {
        if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y;
      }
      if (x1 < 0) return '';
      const pad = 12, out = document.createElement('canvas');
      out.width = x1 - x0 + 1 + pad * 2; out.height = y1 - y0 + 1 + pad * 2;
      out.getContext('2d').drawImage(canvas, x0, y0, x1 - x0 + 1, y1 - y0 + 1, pad, pad, x1 - x0 + 1, y1 - y0 + 1);
      return out.toDataURL('image/png');
    },
  };
}

function consentForm(doc) {
  const t = doc.template || {}, c = S.customer;
  const checks = consentChecks(t).map(row => {
    const box = h('input', {type: 'checkbox'});
    const label = h('label', {class: 'check'}, box, h('span', null, row.required ? h('span', {class: 'req', text: '必須　'}) : null, row.label));
    box.addEventListener('change', () => { label.classList.toggle('on', box.checked); label.classList.remove('missing'); });
    return {row, box, label};
  });
  const name = h('input', {type: 'text', value: c.full_name || '', autocomplete: 'off'});
  const postal = h('input', {type: 'text', value: c.postal_code || '', autocomplete: 'off', inputMode: 'numeric'});
  const address = h('input', {type: 'text', value: c.address || '', autocomplete: 'off'});
  const mode = ['text_only', 'signature_only', 'both'].includes(t.signature_mode) ? t.signature_mode : 'both';
  const pad = mode === 'text_only' ? null : signaturePad();
  const msg = h('p', {class: 'err'});
  const sections = list => values(list).map(s => [s.title ? h('h3', {text: s.title}) : null, s.body ? h('p', {text: s.body}) : null]);
  const save = h('button', {class: 'primary big', text: '同意して次へ', onclick: async () => {
    let first = null;
    const miss = el => { el.classList.add('missing'); first = first || el; };
    for (const ch of checks) if (ch.row.required && !ch.box.checked) miss(ch.label);
    if (!name.value.trim()) miss(name);
    if (pad && pad.isEmpty()) miss(pad.el);
    if (first) { msg.textContent = '赤い枠のところをご確認ください。'; first.scrollIntoView({behavior: 'smooth', block: 'center'}); return; }
    const result = {common: {}, addenda: {}};
    for (const ch of checks) {
      if (ch.row.kind === 'common_extra') result.common[ch.row.id] = ch.box.checked;
      if (ch.row.kind === 'addenda_extra') (result.addenda[ch.row.code] = result.addenda[ch.row.code] || {})[ch.row.id] = ch.box.checked;
    }
    const pick = kind => { const ch = checks.find(x => x.row.kind === kind); return ch ? ch.box.checked : checks.filter(x => x.row.required).every(x => x.box.checked); };
    const done = busy(save, '保存しています…');
    try {
      await finishForm('consent', {consent: {
        document_key: doc.key, document_title: doc.title, consent_version: doc.version, template: t,
        agreed_name: name.value.trim(), postal_code: postal.value.trim(), agreed_address: address.value.trim(),
        agreed_checked: pick('consent_label'), future_checked: checks.some(x => x.row.kind === 'future_label') ? pick('future_label') : false,
        extra_checks_result: result, signature_image: pad ? pad.image() : '', signature_mode: mode,
      }});
    } catch (e) { msg.textContent = '保存できませんでした: ' + e.message; done(); }
  }});
  render('form', h('div', null,
    formHeader(doc.title || '同意書'),
    h('section', {class: 'form doc-body'},
      sections(t.sections),
      values(t.addenda).length ? h('h2', {text: '追加同意事項'}) : null,
      values(t.addenda).map(ad => [ad.title ? h('h3', {text: '● ' + ad.title}) : null, values(ad.sections).length ? sections(ad.sections) : (ad.body ? h('p', {text: ad.body}) : null)]),
      values(t.footer).map(line => h('p', {class: 'doc-footer', text: line})),
      h('h2', {text: 'ご同意内容'}), checks.map(ch => ch.label),
      h('h2', {text: 'お客様情報'}),
      h('label', {class: 'field'}, h('span', {text: 'お名前（必須）'}), name),
      h('label', {class: 'field'}, h('span', {text: '郵便番号'}), postal),
      h('label', {class: 'field'}, h('span', {text: 'ご住所'}), address),
      pad ? [h('h2', {text: 'ご署名'}), pad.el, h('div', {class: 'row', style: 'justify-content:flex-end;margin-top:8px'}, h('button', {text: '書き直す', onclick: () => pad.clear()}))] : null),
    msg, h('div', {class: 'bar'}, save)));
}

/* ---------- インタビュー・カウンセリング(項目の定義から組み立てる) ---------- */
function optionList(raw) {
  return values(raw).map(o => {
    if (o && typeof o === 'object') {
      if ('value' in o) return {value: String(o.value), label: String(o.label ?? o.value)};
      if (0 in o) return {value: String(o[0]), label: String(o[1] ?? o[0])};
    }
    return {value: String(o), label: String(o)};
  }).filter(o => o.value !== '');
}

function fieldsForm({title, fields, prefill, saveText, onSave}) {
  const vals = {}, blocks = new Map(), prevMatch = new Map();
  const isStaff = f => f.visibility_scope === 'staff' || f.submitted_by === 'staff';
  const showTargets = new Set();
  for (const f of fields) for (const r of values(f.conditional_rules)) if (r.enabled !== false && r.action === 'show') showTargets.add(String(r.target_key));
  const list = fields.filter(f => f && f.key && !f.__deleted && (f.visible !== false || showTargets.has(String(f.key)))).sort((a, b) => (a.sort || 0) - (b.sort || 0));

  const setValue = (f, value) => { vals[f.key] = value; const b = blocks.get(f.key); if (b && b.sync) b.sync(); };
  const block = f => {
    const key = String(f.key), type = String(f.type || 'text'), staff = isStaff(f);
    const req = h('span', {class: 'req'}), reason = h('div', {class: 'reason'});
    const wrap = h('div', {class: 'q'});
    const b = {f, wrap, req, reason, staff, chips: new Map()};
    blocks.set(key, b);
    if (type === 'info') {
      wrap.append(h('div', {class: 'info'}, f.label ? h('strong', {text: f.label}) : null, f.label ? h('br') : null, plain(f.help_text)));
      return wrap;
    }
    wrap.append(h('span', {class: 'label'}, f.label || key, req));
    if (f.help_text) wrap.append(h('p', {class: 'help', text: plain(f.help_text)}));
    if (type === 'body_diagram') {
      wrap.append(h('p', {class: 'help', text: 'オフラインでは人型図は使えません。気になる箇所は、ほかの欄にお書きください。'}));
      return wrap;
    }
    if (prefill && f.customer_field && prefill[f.customer_field]) vals[key] = String(prefill[f.customer_field]);
    if (['select', 'radio', 'checkbox_group', 'checkbox'].includes(type)) {
      const multi = type === 'checkbox_group';
      const options = type === 'checkbox' ? [{value: '1', label: 'はい'}] : f._options;
      if (multi) vals[key] = vals[key] || [];
      const box = h('div', {class: 'chips'});
      for (const o of options) {
        const chip = h('button', {type: 'button', class: 'chip', text: o.label, onclick: () => {
          if (multi) { const set = new Set(vals[key]); set.has(o.value) ? set.delete(o.value) : set.add(o.value); vals[key] = [...set]; }
          else vals[key] = vals[key] === o.value ? '' : o.value;
          b.sync(); update();
        }});
        b.chips.set(o.value, chip);
        box.append(chip);
      }
      b.sync = () => { for (const [v, chip] of b.chips) chip.classList.toggle('on', multi ? (vals[key] || []).includes(v) : vals[key] === v); };
      b.sync();
      wrap.append(box);
    } else {
      const control = type === 'textarea' ? h('textarea') : h('input', {type: {date: 'date', number: 'number', tel: 'tel', email: 'email'}[type] || 'text', autocomplete: 'off'});
      control.value = vals[key] || '';
      control.addEventListener('input', () => { vals[key] = control.value; wrap.classList.remove('missing'); update(); });
      b.sync = () => { control.value = vals[key] || ''; };
      wrap.append(control);
    }
    wrap.append(reason);
    return wrap;
  };

  // 連動ルール(本番 precheck/index.php と同じ5種類: show / hide / require・optional / exclude / set)
  const update = () => {
    const st = new Map(), get = k => st.get(k) || (st.set(k, {show: false, hide: false, req: null, excl: new Set(), reasons: []}), st.get(k));
    const popups = [];
    for (const f of list) {
      const rules = values(f.conditional_rules);
      rules.forEach((r, i) => {
        if (r.enabled === false || !r.target_key) return;
        const v = vals[f.key], when = String(r.when_value ?? '');
        const matches = Array.isArray(v) ? v.includes(when) : String(v ?? '') === when;
        const id = f.key + '#' + i, was = prevMatch.get(id) || false;
        prevMatch.set(id, matches);
        const s = get(String(r.target_key)), target = blocks.get(String(r.target_key));
        if (!matches) return;
        if (r.action === 'show') s.show = true;
        else if (r.action === 'hide') { s.hide = true; if (!was && r.on_clear === 'clear' && target) setValue(target.f, Array.isArray(vals[target.f.key]) ? [] : ''); }
        else if (r.action === 'require' || r.action === 'optional') s.req = r.action === 'require';
        else if (r.action === 'exclude' && r.target_option) s.excl.add(String(r.target_option));
        else if (r.action === 'set' && r.target_option && !was && target) {
          setValue(target.f, String(target.f.type) === 'checkbox_group' ? [...new Set([...(vals[target.f.key] || []), String(r.target_option)])] : String(r.target_option));
        }
        if (r.reason_text) s.reasons.push(String(r.reason_text));
        if (!was && r.popup_text) popups.push(String(r.popup_text));
      });
    }
    for (const [key, b] of blocks) {
      const s = st.get(key) || {show: false, hide: false, req: null, excl: new Set(), reasons: []};
      b.hidden = s.hide || (b.f.visible === false && !s.show);
      b.required = !b.staff && (s.req === null ? !!b.f.required : s.req);
      b.wrap.classList.toggle('hidden', b.hidden);
      b.req.textContent = b.required ? '必須' : '';
      b.reason.textContent = s.reasons.join('\n');
      for (const [v, chip] of b.chips) {
        chip.disabled = s.excl.has(v);
        if (chip.disabled) {
          if (Array.isArray(vals[key]) && vals[key].includes(v)) vals[key] = vals[key].filter(x => x !== v);
          else if (vals[key] === v) vals[key] = '';
        }
      }
      if (b.sync) b.sync();
    }
    if (popups.length) ask(popups.join('\n\n'), 'わかりました');
  };

  const customerPart = h('div'), staffPart = h('div');
  for (const f of list) (isStaff(f) ? staffPart : customerPart).append(block(f));
  const msg = h('p', {class: 'err'});
  const save = h('button', {class: 'primary big', text: saveText, onclick: async () => {
    let first = null;
    for (const [key, b] of blocks) {
      const v = vals[key], empty = v === undefined || v === '' || (Array.isArray(v) && !v.length);
      b.wrap.classList.toggle('missing', !b.hidden && b.required && empty);
      if (!b.hidden && b.required && empty) first = first || b.wrap;
    }
    if (first) { msg.textContent = '「必須」の項目をご記入ください。'; first.scrollIntoView({behavior: 'smooth', block: 'center'}); return; }
    const payload = {};
    for (const [key, b] of blocks) {
      const v = vals[key];
      if (b.hidden || v === undefined || v === '' || (Array.isArray(v) && !v.length)) continue;
      payload[key] = String(b.f.type) === 'checkbox' ? true : v;
    }
    const done = busy(save, '保存しています…');
    try { await onSave(payload); } catch (e) { msg.textContent = '保存できませんでした: ' + e.message; done(); }
  }});
  update();
  render('form', h('div', null, formHeader(title),
    h('section', {class: 'form'}, customerPart,
      staffPart.childNodes.length ? h('div', {class: 'staff-area'}, h('h2', {text: '店側記入欄（スタッフが記入）'}), staffPart) : null),
    msg, h('div', {class: 'bar'}, save)));
}

function interviewForm() {
  const def = S.data.interview;
  const fields = def.fields.map(f => ({...f, _options: optionList(Array.isArray(f.options) || (f.options && typeof f.options === 'object')
    ? f.options : f.key === 'lead_sources' ? def.lead_sources : f.key === 'experienced_treatments' ? def.treatments : [])}));
  fieldsForm({title: 'インタビューシート', fields, prefill: S.customer, saveText: S.plan.index < S.plan.forms.length - 1 ? '保存して次へ' : '保存する',
    onSave: payload => finishForm('interview', {interview: {schema_version: def.version, payload}})});
}

function counselingForm(sheet) {
  const fields = sheet.fields.map(f => ({...f, _options: optionList(f.options)}));
  fieldsForm({title: sheet.label, fields, prefill: null, saveText: '保存する',
    onSave: payload => finishForm('counseling', {counseling: {sheet_type: sheet.type, sheet_label: sheet.label, schema_version: sheet.version,
      submitted_by: sheet.staff_only ? 'staff' : 'customer', payload}})});
}

/* ---------- 記入した書類・書き出し・控え ---------- */
const stamp = at => at.slice(0, 16).replace(/[-:T]/g, '');
async function sealedFile(recs, at) {
  const body = {format: 'AGURA-OFFLINE-FORMS-1', exported_at: at, app_version: APP_VERSION, backup_generated: S.data.backup_generated,
    records: recs.map(r => r.record)};
  return JSON.stringify({format: 'AGURA-SEALED-1', kind: 'offline-forms', iter: S.vault.iter, salt: S.vault.salt, ...await seal(S.key, body)});
}
function download(text, name) {
  const a = h('a', {href: URL.createObjectURL(new Blob([text], {type: 'application/octet-stream'})), download: name});
  document.body.append(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
}
async function mark(recs, field, at) {
  for (const r of recs) {
    const row = await DB.get(r.key);
    if (!row) continue;
    row.meta[field] = at;
    await DB.put(r.key, row);
  }
}
async function autoBackup() {
  const recs = (await listRecords()).filter(r => !r.meta.backup_at && !r.meta.exported_at);
  if (!recs.length) return 0;
  const at = nowLocal();
  download(await sealedFile(recs, at), 'agura-shorui-hikae-' + stamp(at) + '.agof');
  await mark(recs, 'backup_at', at);
  return recs.length;
}
const statusOf = m => m.exported_at ? {cls: 'done', text: '送り済み'} : m.backup_at ? {cls: 'kept', text: '控えあり'} : {cls: 'todo', text: 'まだ'};

async function recordsScreen() {
  const recs = await listRecords();
  const unsent = recs.filter(r => !r.meta.exported_at);
  const msg = h('p', {class: 'ok', role: 'status'});
  const canShare = !!(navigator.canShare && navigator.canShare({files: [new File(['x'], 'x.txt', {type: 'text/plain'})]}));
  const send = (list, how) => async ev => {
    const done = busy(ev.currentTarget, how === 'share' ? '準備しています…' : '保存しています…');
    try { await exportRecords(list, how, msg); } catch (e) { msg.className = 'err'; msg.textContent = '書き出せませんでした: ' + e.message; done(); }
  };
  const list = h('div', {class: 'rec-list'});
  for (const r of recs) {
    const st = statusOf(r.meta), c = r.record.customer;
    list.append(h('div', {class: 'rec'},
      h('div', {class: 'grow'},
        h('div', {class: 'rec-name'}, (c.full_name || '(名前なし)') + ' 様', c.source === 'new' ? h('span', {class: 'tag new', text: '新規'}) : null),
        h('div', {class: 'sub', text: shortTime(r.meta.created_at) + '　' + FORM_NAMES[r.meta.form] + (r.record.counseling ? '（' + r.record.counseling.sheet_label + '）' : '')})),
      h('span', {class: 'state ' + st.cls, text: st.text}),
      h('button', {class: 'danger small', text: '削除', onclick: async () => {
        if (!await ask((c.full_name || '') + ' 様の' + FORM_NAMES[r.meta.form] + 'を、この端末から削除します。' + (r.meta.exported_at ? '' : '\nまだ送っていません。') + '\n元に戻せません。', '削除する', 'やめる')) return;
        await DB.del(r.key); recordsScreen();
      }})));
  }
  render('records', h('div', null,
    h('div', {class: 'top'}, h('h1', {class: 'grow', text: '記入した書類'}), h('button', {text: '戻る', onclick: home})),
    h('section', {class: 'card'},
      h('h2', {text: 'システムへ送る（復旧したら）'}),
      h('p', {class: 'count'}, h('span', {class: 'num', text: String(unsent.length)}), ' 件　まだ送っていない書類'),
      canShare ? h('button', {class: 'primary big wide center', text: 'Googleドライブなどへ送る（共有）', disabled: !unsent.length, onclick: send(unsent, 'share')}) : null,
      h('button', {class: (canShare ? '' : 'primary ') + 'big wide center', text: 'ダウンロードフォルダに保存', disabled: !unsent.length, onclick: send(unsent, 'download')}),
      msg,
      h('p', {class: 'sub', text: 'ファイルはアプリのパスコードで暗号化されています。PCでシステムに取り込むときも、同じパスコードを使います。'}),
      h('div', {class: 'row end'},
        h('button', {class: 'ghost', text: '全部をもう一度送る（' + recs.length + '件）', disabled: !recs.length, onclick: send(recs, canShare ? 'share' : 'download')}),
        h('button', {class: 'danger', text: '送り済みを削除', disabled: recs.length === unsent.length, onclick: async () => {
          if (!await ask('送り済みの ' + (recs.length - unsent.length) + ' 件を、この端末から削除します。\nシステムへの取り込みが終わっていることを確かめてから行ってください。', '削除する', 'やめる')) return;
          for (const r of recs) if (r.meta.exported_at) await DB.del(r.key);
          recordsScreen();
        }}))),
    h('section', {class: 'card'},
      h('h2', {text: '一覧'}),
      h('p', {class: 'legend'}, h('span', {class: 'state todo', text: 'まだ'}), ' 端末の中だけ　', h('span', {class: 'state kept', text: '控えあり'}), ' ダウンロードに控え　', h('span', {class: 'state done', text: '送り済み'})),
      recs.length ? list : h('p', {class: 'sub', text: 'まだありません。'})),
    h('section', {class: 'card soft'},
      h('h2', {text: '自動の控えについて'}),
      h('p', {class: 'sub', text: '記入のあと、スタッフがロックを開けたときに、控えのない書類をダウンロードフォルダへ自動で保存します（暗号化済み・ファイル名 agura-shorui-hikae-…）。Chromeのデータが消えても、この控えから戻せます。送り終わったら、控えのファイルは消してかまいません。'}))));
}

async function exportRecords(recs, how, msg) {
  const at = nowLocal(), text = await sealedFile(recs, at);
  if (how === 'share') {
    // 共有で送れるのは決まった種類だけなので、中身はそのままで .txt を付ける(取り込み側は中身で判定する)
    const file = new File([text], 'agura-shorui-' + stamp(at) + '.agof.txt', {type: 'text/plain'});
    try {
      await navigator.share({files: [file], title: 'あ蔵 書類（' + recs.length + '件）'});
    } catch (e) {
      if (e && e.name === 'AbortError') { msg.className = 'sub'; msg.textContent = '送るのをやめました。'; recordsScreen(); return; }
      throw e;
    }
    await mark(recs, 'exported_at', at);
    msg.textContent = recs.length + '件を送りました。届いたことを確かめてください。';
  } else {
    download(text, 'agura-shorui-' + stamp(at) + '.agof');
    await mark(recs, 'exported_at', at);
    msg.textContent = recs.length + '件をダウンロードフォルダに保存しました。';
  }
  setTimeout(recordsScreen, 2500);
}

function updateDataScreen() {
  const file = h('input', {type: 'file'});
  const pass = h('input', {type: 'password', autocomplete: 'off'});
  const msg = h('p', {class: 'err'});
  const go = h('button', {class: 'primary', text: '読み込む', onclick: async () => {
    if (!file.files[0] || !pass.value) { msg.textContent = 'ファイルとパスコードを入れてください。'; return; }
    const done = busy(go, '読み込んでいます…');
    try {
      const tablet = await openFile(await file.files[0].text(), pass.value, 'tablet-data');
      if (tablet.format !== 'AGURA-TABLET-1') throw new Error('このファイルは読めません。');
      await saveData(tablet);
      pass.value = '';
      home();
    } catch (e) { msg.textContent = e.message; done(); }
  }});
  render('update', h('div', null,
    h('div', {class: 'top'}, h('h1', {class: 'grow', text: '名簿・書類の形を新しくする'}), h('button', {text: '戻る', onclick: home})),
    h('section', {class: 'card'},
      h('p', {text: '新しい「タブレット用データ」を読み込みます。記入した書類と、この端末で登録した新規のお客様は残ります。アプリを開くパスコードは変わりません。'}),
      h('label', {class: 'field'}, h('span', {text: 'タブレット用データ'}), file),
      h('label', {class: 'field'}, h('span', {text: 'そのファイルのパスコード'}), pass),
      go, msg)));
}

/* しばらく触らなければ、スタッフ画面はロックする(記入中の書類は除く) */
document.addEventListener('pointerdown', () => { S.lastTouch = Date.now(); }, true);
setInterval(() => {
  if (S.key && ['home', 'customer', 'records', 'update', 'newcust', 'choose', 'thanks'].includes(view) && Date.now() - S.lastTouch > IDLE_LOCK_MS) lockScreen();
}, 30000);

start().catch(e => { $app.replaceChildren(h('p', {class: 'card narrow err', text: 'このブラウザでは動きません: ' + e.message})); });
})();

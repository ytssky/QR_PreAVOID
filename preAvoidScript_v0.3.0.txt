// ==UserScript==
// @name プレアボイド報告 自動入力（試作）
// @namespace jshp-preavoid-filler
// @version 0.3.0
// @description カルテ側Claudeが出したJSON（またはPAE1形式の暗号文を合言葉で復号したJSON）を、プレアボイド報告システムの新規作成画面に流し込むスクリプト。送信はしません。確認と送信は薬剤師自身が行います。
// @match https://preavoid-jshp.info/reports/add*
// @grant none
// @run-at document-idle
// ==/UserScript==
/*
使い方
1. Tampermonkey にこのファイルを取り込む
2. プレアボイド報告システムにログインし、様式に合った新規作成画面を開く
3. 画面右上のパネルに JSON（または暗号文＋合言葉）を貼り付けて「自動入力」を押す
4. 結果一覧（入力できた項目／要手動の項目）を見ながら、全項目を目視確認してから送信する

注意
- このスクリプトは送信・一時保存などのボタンを一切押しません
- ログイン情報は扱いません。外部への通信もしません（薬剤名・副作用名の検索は画面本来の機能を使います）
*/
(function () {
'use strict';
// ============================================================
// PAE (PreAvoid Encryption) v1 — 暗号化ページとTampermonkeyスクリプトで
// 共通に使う暗号コード。両方に同じ内容が埋め込まれている（build.py が注入）。
// 方式: 合言葉 → PBKDF2(SHA-256, 600000回) → AES-256-GCM
// 平文は gzip 圧縮してから暗号化する（使えない環境では無圧縮）
// 形式: "PAE1:" + JSON{v, iter, salt, iv, zip, data}（salt/iv/data は Base64）
// ============================================================
const PAE_ITER = 600000;
const PAE_PREFIX = 'PAE1:';
function paeB64encode(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function paeB64decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function paeDeriveKey(passphrase, salt, iter) {
  const base = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function paeCompress(bytes) {
  if (typeof CompressionStream === 'undefined') return null;
  try {
    const cs = new CompressionStream('gzip');
    const buf = await new Response(new Blob([bytes]).stream().pipeThrough(cs)).arrayBuffer();
    return new Uint8Array(buf);
  } catch (e) { return null; }
}
async function paeDecompress(bytes) {
  const ds = new DecompressionStream('gzip');
  const buf = await new Response(new Blob([bytes]).stream().pipeThrough(ds)).arrayBuffer();
  return new Uint8Array(buf);
}
async function paeEncrypt(plaintext, passphrase) {
  let bytes = new TextEncoder().encode(plaintext);
  let zip = 0;
  const comp = await paeCompress(bytes);
  if (comp && comp.length < bytes.length) { bytes = comp; zip = 1; }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await paeDeriveKey(passphrase, salt, PAE_ITER);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, bytes);
  const env = {
    v: 1, iter: PAE_ITER,
    salt: paeB64encode(salt), iv: paeB64encode(iv),
    zip: zip, data: paeB64encode(new Uint8Array(ct))
  };
  return PAE_PREFIX + JSON.stringify(env);
}
async function paeDecrypt(payload, passphrase) {
  if (!payload || payload.indexOf(PAE_PREFIX) !== 0) throw new Error('PAE1形式の暗号文ではありません');
  const env = JSON.parse(payload.slice(PAE_PREFIX.length));
  const key = await paeDeriveKey(passphrase, paeB64decode(env.salt), env.iter || PAE_ITER);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: paeB64decode(env.iv) }, key, paeB64decode(env.data));
  let bytes = new Uint8Array(pt);
  if (env.zip) bytes = await paeDecompress(bytes);
  return new TextDecoder().decode(bytes);
}
// QR分割: 1枚に収まらない場合は "PAE1#k/n#" を頭に付けて分割する
function paeSplit(payload, size) {
  if (payload.length <= size) return [payload];
  const n = Math.ceil(payload.length / size);
  const parts = [];
  for (let i = 0; i < n; i++) {
    parts.push('PAE1#' + (i + 1) + '/' + n + '#' + payload.slice(i * size, (i + 1) * size));
  }
  return parts;
}
const PAE_FRAME_RE = /^PAE1#(\d+)\/(\d+)#/;

let paeBuffer = { n: 0, parts: {}, ready: null };
let qrsBuffer = { sid: null, n: 0, parts: {} };

// ---------- 小物ユーティリティ ----------
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const norm = (s) =>
String(s == null? '': s)
.replace(/[\s　]+/g, '')
.replace(/（/g, '(')
.replace(/）/g, ')')
.trim();
function fire(el, types) {
types.forEach((t) => {
el.dispatchEvent(new Event(t, { bubbles: true}));
});
if (window.jQuery) {
try { window.jQuery(el).trigger('change');} catch (e) { /* noop */}
}
}
function setValue(el, v) {
const proto = el.tagName === 'TEXTAREA'? HTMLTextAreaElement.prototype: HTMLInputElement.prototype;
const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
setter.call(el, v);
fire(el, ['input', 'change']);
}
function labelText(input) {
if (input.id) {
const lab = document.querySelector('label[for="' + CSS.escape(input.id) + '"]');
if (lab) return lab.textContent.trim();
}
const wrap = input.closest('label');
return wrap? wrap.textContent.trim(): '';
}
const byName = (name) => document.querySelector('[name="' + name + '"]');
const allByNamePrefix = (prefix) =>
Array.from(document.querySelectorAll('[name^="' + prefix + '["]')).filter(
(el) =>!el.name.includes('counttag')
);

// ---------- 結果記録 ----------
const report = { filled: [], manual: [], notes: []};
const ok = (what) => report.filled.push(what);
const ng = (what, why) => report.manual.push(what + '（' + why + '）');
const note = (msg) => report.notes.push(msg);

// ---------- 基本部品の入力 ----------
function fillText(name, value, label) {
if (value == null || value === '') return;
const el = byName(name);
if (!el) { ng(label || name, '画面に項目が見つかりません'); return;}
setValue(el, String(value));
ok(label || name);
}
function fillSelectByText(name, value, label) {
if (value == null || value === '') return;
const el = byName(name);
if (!el || el.tagName!== 'SELECT') { ng(label || name, '画面に項目が見つかりません'); return;}
const target = norm(value);
let opt = Array.from(el.options).find((o) => norm(o.text) === target);
if (!opt) opt = Array.from(el.options).find((o) => String(o.value) === String(value));
if (!opt) { ng(label || name, '選択肢「' + value + '」が画面にありません'); return;}
el.value = opt.value;
fire(el, ['change']);
ok(label || name);
}
function fillRadio(name, value, label) {
if (value == null || value === '') return;
const group = Array.from(document.querySelectorAll('input[type="radio"][name="' + name + '"]'));
if (!group.length) { ng(label || name, '画面に項目が見つかりません'); return;}
const target = norm(value);
const hit = group.filter((r) => norm(labelText(r)) === target);
if (!hit.length) { ng(label || name, '選択肢「' + value + '」が画面にありません'); return;}
if (hit.length > 1) note('「' + (label || name) + '」の選択肢「' + value + '」が複数あるため、先に一致したものを選びました。目視で確認してください');
if (!hit[0].checked) hit[0].click();
ok(label || name);
}
function fillCheckGroup(prefix, values, label) {
if (!Array.isArray(values) ||!values.length) return;
const boxes = allByNamePrefix(prefix);
if (!boxes.length) { ng(label || prefix, '画面に項目が見つかりません'); return;}
values.forEach((v) => {
const target = norm(v);
const hit = boxes.filter((b) => norm(labelText(b)) === target);
if (!hit.length) { ng((label || prefix) + '：' + v, '選択肢が画面にありません'); return;}
if (!hit[0].checked) hit[0].click();
ok((label || prefix) + '：' + v);
});
}
function fillCheckbox(name, value, label) {
if (value == null) return;
const el = byName(name);
if (!el) { ng(label || name, '画面に項目が見つかりません'); return;}
if (el.checked !== !!value) el.click();
ok(label || name);
}

// ---------- 繰り返しブロック ----------
function rowIndexes(base) {
const set = new Set();
document.querySelectorAll('[name^="' + base + '["]').forEach((el) => {
const m = el.name.match(new RegExp('^' + base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\[(\\d+)\\]'));
if (m) set.add(Number(m[1]));
});
return Array.from(set).sort((a, b) => a - b);
}
async function ensureRows(base, addBtnSelector, count, label) {
let guard = 0;
while (rowIndexes(base).length < count && guard < 10) {
const btn = document.querySelector(addBtnSelector);
if (!btn) { ng(label, '追加ボタンが見つかりません'); return;}
btn.click();
await sleep(350);
guard++;
}
}

// ---------- 薬剤名（select2検索） ----------
async function fillDrugSelect(selectEl, formalName, searchName, label) {
if (!selectEl) { ng(label, '画面に項目が見つかりません'); return;}
if (!window.jQuery ||!window.jQuery(selectEl).data('select2')) {
ng(label, '検索式プルダウンの初期化が確認できません'); return;
}
const $sel = window.jQuery(selectEl);
try {
$sel.select2('open');
await sleep(300);
const searchInput = document.querySelector('.select2-container--open.select2-search__field');
if (!searchInput) { ng(label, '検索欄が開けませんでした'); $sel.select2('close'); return;}
const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
setter.call(searchInput, searchName || formalName);
searchInput.dispatchEvent(new Event('input', { bubbles: true}));
searchInput.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true, key: 'a'}));
// 候補が出るまで最大5秒待つ
let options = [];
for (let i = 0; i < 25; i++) {
await sleep(200);
options = Array.from(document.querySelectorAll('.select2-container--open.select2-results__option'))
.filter((o) =>!o.classList.contains('loading-results') && o.getAttribute('aria-disabled')!== 'true'
&&!/検索|入力|見つかりません|ありません/.test(o.textContent));
if (options.length) break;
}
if (!options.length) { ng(label, '候補が出ませんでした。手動で選んでください'); $sel.select2('close'); return;}
const nf = norm(formalName);
let hit = options.find((o) => norm(o.textContent) === nf)
|| options.find((o) => norm(o.textContent).includes(nf) || nf.includes(norm(o.textContent)));
if (!hit && options.length === 1) hit = options[0];
if (!hit) {
ng(label, '候補が複数あり自動で決められませんでした（候補：' + options.slice(0, 3).map((o) => o.textContent.trim()).join(' / ') + '）');
$sel.select2('close');
return;
}
hit.dispatchEvent(new MouseEvent('mouseup', { bubbles: true}));
await sleep(200);
ok(label + '（' + hit.textContent.trim() + '）');
} catch (e) {
ng(label, '検索操作でエラー：' + e.message);
try { $sel.select2('close');} catch (e2) { /* noop */}
}
}

// ---------- 副作用名（検索モーダル） ----------
async function fillSideEffectTerm(rowIdx, se, label) {
const term = se.term_jp_meddra || se.term_jp;
if (!term) return;
const openLink = document.querySelector('a[data-bs-toggle="modal"][data-element="' + rowIdx + '"]');
if (!openLink) { ng(label, '検索モーダルを開くリンクが見つかりません'); return;}
openLink.click();
await sleep(600);
const modal = document.getElementById('searchModalToggle');
if (!modal) { ng(label, '検索モーダルが見つかりません'); return;}
try {
if (se.soc_hint) {
const soc = modal.querySelector('[name="search_soc"]');
if (soc) {
const opt = Array.from(soc.options).find((o) => norm(o.text) === norm(se.soc_hint));
if (opt) { soc.value = opt.value; fire(soc, ['change']);}
}
}
const kw = modal.querySelector('[name="search_keyword"]');
if (kw) setValue(kw, term);
const searchBtn = Array.from(modal.querySelectorAll('button')).find((b) => b.textContent.trim() === '検索');
if (searchBtn) searchBtn.click();
let list = null;
for (let i = 0; i < 25; i++) {
await sleep(200);
list = modal.querySelector('[name="search_term_jp"]');
if (list && list.options.length) break;
}
if (!list ||!list.options.length) { ng(label, '用語の候補が出ませんでした。手動で選んでください'); closeModal(modal); return;}
const nt = norm(term);
const opt = Array.from(list.options).find((o) => norm(o.text) === nt)
|| Array.from(list.options).find((o) => norm(o.text).includes(nt) || nt.includes(norm(o.text)));
if (!opt) { ng(label, '候補に一致する用語がありませんでした。手動で選んでください'); closeModal(modal); return;}
list.value = opt.value;
fire(list, ['change']);
if (se.grade) {
const g = modal.querySelector('[name="search_grade_id"]');
if (g) {
const go = Array.from(g.options).find((o) => norm(o.text) === norm(se.grade));
if (go) { g.value = go.value; fire(g, ['change']);}
}
}
const confBtn = Array.from(modal.querySelectorAll('button')).find((b) => b.textContent.trim() === '確定');
if (confBtn) confBtn.click();
await sleep(400);
ok(label + '（' + opt.text.trim() + '）');
} catch (e) {
ng(label, 'モーダル操作でエラー：' + e.message);
closeModal(modal);
}
}
function closeModal(modal) {
const btn = modal.querySelector('[data-bs-dismiss="modal"].btn-close') || modal.querySelector('[data-bs-dismiss="modal"]');
if (btn) btn.click();
}

// ---------- 本体 ----------
async function runFill(data, render) {
const pageType = new URLSearchParams(location.search).get('type');
if (String(data.form_type)!== String(pageType)) {
note('警告：JSONの様式（' + data.form_type + '）と画面の様式（' + pageType + '）が違います。中止しました');
render();
return;
}
// 患者背景など共通項目
fillText('title', data.title, '事例表題');
fillText('age', data.age, '年齢');
fillText('day_moon_age', data.day_moon_age, '日・月齢');
fillSelectByText('day_moon_age_type_id', data.day_moon_age_type_id, '日/ヶ月の別');
fillRadio('sex_id', data.sex_id, '性別');
fillRadio('pregnancy_id', data.pregnancy_id, '妊娠');
fillText('height', data.height, '身長');
fillText('weight', data.weight, '体重');
fillRadio('hospitalization_outpatient_id', data.hospitalization_outpatient_id, '入院/外来');
fillText('primary_disease', data.primary_disease, '原疾患');
fillRadio('med_hist_hepatopathy_id', data.med_hist_hepatopathy_id, '既往：肝障害');
fillRadio('med_hist_renal_dysfunction_id', data.med_hist_renal_dysfunction_id, '既往：腎機能障害');
fillRadio('itv_work_id', data.itv_work_id, '介入業務');
fillText('itv_work_other', data.itv_work_other, '介入業務：その他の詳細');
fillCheckGroup('opp', data.opp, '介入のきっかけ');
fillText('opp_other', data.opp_other, 'きっかけ：その他の詳細');
fillCheckGroup('cause', data.cause, '要因');
fillText('cause_other', data.cause_other, '要因：その他の詳細');
fillCheckGroup('evidence', data.evidence, '根拠');
fillText('evidence_other', data.evidence_other, '根拠：その他の詳細');

// 様式2・3
fillText('intervention_overview', data.intervention_overview, '介入概要');
// 様式3
fillCheckGroup('treatment_classification', data.treatment_classification, '治療分類');
fillText('treatment_classification_other', data.treatment_classification_other, '治療分類：その他の詳細');
fillCheckGroup('evaluation_index', data.evaluation_index, '評価指標');
fillText('evaluation_index_other', data.evaluation_index_other, '評価指標：その他の詳細');
fillSelectByText('result_id', data.result_id, '結果');

// 介入薬剤ブロック
const drugs = Array.isArray(data.intervention_drugs)? data.intervention_drugs: [];
if (drugs.length) {
await ensureRows('report_intervention_drugs', '.add-item1', drugs.length, '介入薬剤ブロック');
for (let i = 0; i < drugs.length; i++) {
const d = drugs[i];
const base = 'report_intervention_drugs[' + i + ']';
const lbl = '介入薬剤' + (i + 1);
fillSelectByText(base + '[mst_intervention_classification_id]', d.classification, lbl + '：介入分類');
fillText(base + '[before_dosage_etc]', d.before_dosage_etc, lbl + '：変更前の用量等');
fillText(base + '[after_dosage_etc]', d.after_dosage_etc, lbl + '：変更後の用量等');
if (d.is_suspect_drug!= null) fillCheckbox(base + '[is_suspect_drug]', d.is_suspect_drug, lbl + '：被疑薬');
fillText(base + '[suspect_drug_intended_use]', d.suspect_drug_intended_use, lbl + '：被疑薬の使用目的');
fillText(base + '[suspect_drug_period_start]', d.suspect_drug_period_start, lbl + '：使用期間（開始）');
fillText(base + '[suspect_drug_period_end]', d.suspect_drug_period_end, lbl + '：使用期間（終了）');
fillText(base + '[suspect_drug_comment]', d.suspect_drug_comment, lbl + '：使用期間コメント');
fillSelectByText(base + '[suspect_drug_attachment_documents]', d.suspect_drug_attachment_documents, lbl + '：添付文書の記載');
fillSelectByText(base + '[suspect_drug_rmp]', d.suspect_drug_rmp, lbl + '：RMPの記載');
render();
if (d.before_drug_name) {
await fillDrugSelect(byName(base + '[before_drug_name]'), d.before_drug_name, d.before_drug_search, lbl + '：変更前の薬剤名');
render();
}
if (d.after_drug_name) {
await fillDrugSelect(byName(base + '[after_drug_name]'), d.after_drug_name, d.after_drug_search, lbl + '：変更後の薬剤名');
render();
}
}
}

// 副作用ブロック（様式1）
const ses = Array.isArray(data.side_effects)? data.side_effects: [];
if (ses.length) {
await ensureRows('report_side_effects', '.add-item2', ses.length, '副作用ブロック');
for (let i = 0; i < ses.length; i++) {
const se = ses[i];
const base = 'report_side_effects[' + i + ']';
const lbl = '副作用' + (i + 1);
fillSelectByText(base + '[mst_side_effect_grade_id]', se.grade, lbl + '：Grade');
fillText(base + '[discovery_date]', se.discovery_date, lbl + '：発見日');
fillText(base + '[expression_period_start]', se.expression_period_start, lbl + '：発現期間（開始）');
fillText(base + '[expression_period_end]', se.expression_period_end, lbl + '：発現期間（終了）');
fillText(base + '[expression_period_comment]', se.expression_period_comment, lbl + '：発現期間コメント');
render();
await fillSideEffectTerm(i, se, lbl + '：副作用名');
render();
}
}

// 併用薬・経過・その他（様式1）
fillText('concomitant_medication', data.concomitant_medication, '併用薬');
const procs = Array.isArray(data.processes)? data.processes: [];
if (procs.length) {
await ensureRows('report_processes', '.add-item3', procs.length, '経過ブロック');
procs.forEach((p, i) => {
fillText('report_processes[' + i + '][text_day]', p.text_day, '経過' + (i + 1) + '：日付');
fillText('report_processes[' + i + '][content]', p.content, '経過' + (i + 1) + '：内容');
});
}
fillRadio('patient_interview', data.patient_interview, '患者面談');
fillSelectByText('outcome_id', data.outcome_id, '転帰');
fillSelectByText('causal_relationship_id', data.causal_relationship_id, '因果関係');
fillSelectByText('ministry_safety_info_report_id', data.ministry_safety_info_report_id, '厚労省安全性情報報告');
fillSelectByText('organization_side_effect_damage_relief_apply_id', data.organization_side_effect_damage_relief_apply_id, '副作用被害救済機構申請');

// 備考
fillText('note', data.note, '備考・追加など');

if (Array.isArray(data.missing_required) && data.missing_required.length) {
note('JSONの missing_required（カルテから決められなかった必須項目）：' + data.missing_required.join('、'));
}
if (Array.isArray(data.unconfirmed) && data.unconfirmed.length) {
note('JSONの unconfirmed（未確認項目）：' + data.unconfirmed.map((u) => (typeof u === 'string'? u: JSON.stringify(u))).join('、'));
}
note('完了しました。送信はしていません。全項目を目視確認してから「入力内容確認」を押してください');
render();
}

// ---------- パネル ----------
function buildPanel() {
if (document.getElementById('preavoid-filler-panel')) return;
const panel = document.createElement('div');
panel.id = 'preavoid-filler-panel';
panel.style.cssText = [
'position:fixed', 'top:10px', 'right:10px', 'width:350px', 'max-height:92vh',
'overflow:auto', 'z-index:99999', 'background:#fff', 'border:2px solid #0d6efd',
'border-radius:8px', 'padding:10px', 'box-shadow:0 4px 16px rgba(0,0,0,.25)',
'font-size:13px', 'color:#212529'
].join(';');
panel.innerHTML =
'<div style="font-weight:bold;margin-bottom:6px;">プレアボイド自動入力（試作）</div>' +
'<div style="margin-bottom:6px;">JSONまたは暗号文を貼り付けて「自動入力」を押してください。送信はしません。</div>' +
'<input type="password" id="paf-pass" placeholder="合言葉（暗号文のときだけ必要）" style="width:100%;box-sizing:border-box;font-size:12px;margin-bottom:6px;padding:4px;">' +
'<textarea id="paf-json" rows="8" style="width:100%;box-sizing:border-box;font-size:12px;" placeholder="ここにJSONを貼り付け"></textarea>' +
'<div style="margin:6px 0;">' +
'<button type="button" id="paf-run" style="background:#0d6efd;color:#fff;border:0;border-radius:4px;padding:6px 14px;cursor:pointer;">自動入力</button> ' +
'<button type="button" id="paf-clear" style="background:#fff;color:#212529;border:1px solid #ced4da;border-radius:4px;padding:6px 10px;cursor:pointer;">結果を消す</button>' +
'</div>' +
'<div id="paf-result" style="white-space:pre-wrap;word-break:break-word;"></div>';
document.body.appendChild(panel);

const resultBox = panel.querySelector('#paf-result');
function render() {
const lines = [];
if (report.notes.length) lines.push('\n' + report.notes.map((n) => '・' + n).join('\n'));
if (report.filled.length) lines.push('\n' + report.filled.map((n) => '✓ ' + n).join('\n'));
if (report.manual.length) lines.push('\n' + report.manual.map((n) => '× ' + n).join('\n'));
resultBox.textContent = lines.join('\n\n');
}
panel.querySelector('#paf-clear').addEventListener('click', () => {
report.filled = []; report.manual = []; report.notes = []; paeBuffer = { n: 0, parts: {}, ready: null }; qrsBuffer = { sid: null, n: 0, parts: {} }; render();
});
async function handleRun() {
report.filled = []; report.manual = []; report.notes = [];

let raw = panel.querySelector('#paf-json').value.trim();
if (!raw && paeBuffer.ready) { raw = paeBuffer.ready; paeBuffer.ready = null; }
const qrs = raw.match(/^QRS\|([A-Za-z0-9_-]{1,12})\|(\d+)\|(\d+)\|([\s\S]*)$/);
if (qrs) {
const sid = qrs[1]; const qk = Number(qrs[2]); const qn = Number(qrs[3]); const qbody = qrs[4];
if (qrsBuffer.sid !== sid || qrsBuffer.n !== qn) qrsBuffer = { sid: sid, n: qn, parts: {} };
qrsBuffer.parts[qk] = qbody;
const qgot = Object.keys(qrsBuffer.parts).length;
panel.querySelector('#paf-json').value = '';
if (qgot < qn) {
note('QRパート ' + qk + '/' + qn + '（セッション ' + sid + '）を受け取りました（' + qgot + '/' + qn + '）。残りを貼ってください（順番は問いません）');
render();
return;
}
raw = Array.from({ length: qn }, function (_, i) { return qrsBuffer.parts[i + 1]; }).join('');
qrsBuffer = { sid: null, n: 0, parts: {} };
note('QRパートがそろいました');
}
const frame = raw.match(PAE_FRAME_RE);
if (frame) {
const k = Number(frame[1]); const n = Number(frame[2]);
if (paeBuffer.n !== n) paeBuffer = { n: n, parts: {}, ready: null };
paeBuffer.parts[k] = raw.replace(PAE_FRAME_RE, '');
const got = Object.keys(paeBuffer.parts).length;
panel.querySelector('#paf-json').value = '';
if (got < n) {
note('暗号文パート ' + k + '/' + n + ' を受け取りました（' + got + '/' + n + '）。残りのQRを読み取って貼り付けてください（順番は問いません）');
render();
return;
}
raw = Array.from({ length: n }, function (_, i) { return paeBuffer.parts[i + 1]; }).join('');
paeBuffer = { n: 0, parts: {}, ready: null };
note('暗号文がそろいました');
}
if (raw.indexOf(PAE_PREFIX) === 0) {
const pass = panel.querySelector('#paf-pass').value;
if (!pass) {
paeBuffer.ready = raw;
note('暗号文を受け取りました。合言葉を入力してから、もう一度「自動入力」を押してください');
render();
return;
}
try {
raw = await paeDecrypt(raw, pass);
note('復号しました');
} catch (e) {
note('復号できませんでした。合言葉が違うか、暗号文が壊れています');
render();
return;
}
}
let data = null;
try {
data = JSON.parse(raw.replace(/^```(?:json)?/i, '').replace(/```$/, '').trim());
} catch (e) {
note('JSONの形式が正しくありません：' + e.message);
render();
return;
}
await runFill(data, render);
}
panel.querySelector('#paf-run').addEventListener('click', async () => {
const btn = panel.querySelector('#paf-run');
btn.disabled = true;
btn.textContent = '処理中…';
try { await handleRun(); } catch (e) { note('エラーで中断しました：' + e.message); render(); }
btn.disabled = false;
btn.textContent = '自動入力';
});
}

if (document.readyState === 'loading') {
document.addEventListener('DOMContentLoaded', buildPanel);
} else {
buildPanel();
}
})();

/**
 * FreeFormer Zero-Trust Admin UI
 * Zero-build, server-rendered administration dashboard powered by hono/html.
 * Allows authenticated staff to browse submissions, inspect protected fields,
 * view metadata/Turnstile scores, and preview/download R2 attachments.
 */

import { Hono } from 'hono';
import { html } from 'hono/html';
import type { AuthenticatedUser } from '../auth';
import {
  getSubmissions,
  getSubmission,
  updateSubmissionMetadata,
  deleteSubmission,
  getSubmissionStats,
  listDistinctSitesAndForms,
  type StoredSubmission,
} from '../storage';
import { isFieldProtected } from '../templates';
import { resolveSiteEnv, resolveSiteEmailConfig } from '../index';
import { runPerSiteWeeklyDigests } from '../spam/digest';
import { sendEmailNotification } from '../email';
import { createLogger } from '../logger';

type AdminBindings = {
  KV?: KVNamespace;
  DB?: D1Database;
  ATTACHMENTS?: R2Bucket;
  STORAGE_ENGINE?: string;
  PROTECTED_FIELDS?: string;
  [key: string]: any;
};

type AdminVariables = {
  user: AuthenticatedUser;
};

export const adminApp = new Hono<{ Bindings: AdminBindings; Variables: AdminVariables }>();

// Base layout with responsive dark-mode styling
function adminLayout(title: string, user: AuthenticatedUser, content: any) {
  return html`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${title} • FreeFormer Admin</title>
  <style>
    :root {
      --bg: #0f172a;
      --card-bg: #1e293b;
      --card-border: #334155;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --primary: #6366f1;
      --primary-hover: #4f46e5;
      --success: #10b981;
      --warning: #f59e0b;
      --danger: #ef4444;
      --badge-bg: #312e81;
      --badge-text: #c7d2fe;
      --protected-bg: #701a75;
      --protected-text: #f5d0fe;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 0 0 40px 0;
    }
    header {
      background: var(--card-bg);
      border-bottom: 1px solid var(--card-border);
      padding: 16px 24px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      font-size: 18px;
      font-weight: 700;
      color: var(--text);
      text-decoration: none;
    }
    .user-pill {
      background: #0f172a;
      border: 1px solid var(--card-border);
      padding: 6px 14px;
      border-radius: 9999px;
      font-size: 13px;
      color: var(--text-muted);
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .status-dot {
      width: 8px;
      height: 8px;
      background: var(--success);
      border-radius: 50%;
    }
    main {
      max-width: 1200px;
      margin: 24px auto;
      padding: 0 20px;
    }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 20px;
    }
    .filter-bar {
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      align-items: center;
      margin-bottom: 20px;
    }
    input, select {
      background: #0f172a;
      border: 1px solid var(--card-border);
      color: var(--text);
      padding: 8px 12px;
      border-radius: 6px;
      font-size: 14px;
    }
    input:focus, select:focus {
      outline: 2px solid var(--primary);
    }
    .btn {
      background: var(--primary);
      color: #fff;
      border: none;
      padding: 8px 16px;
      border-radius: 6px;
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .btn:hover { background: var(--primary-hover); }
    .btn-secondary {
      background: #334155;
      color: #cbd5e1;
    }
    .btn-secondary:hover { background: #475569; }
    .btn-success { background: #059669; color: #fff; }
    .btn-success:hover { background: #047857; }
    .btn-danger { background: #dc2626; color: #fff; }
    .btn-danger:hover { background: #b91c1c; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 14px;
      margin-bottom: 20px;
    }
    @media (max-width: 768px) {
      .kpi-grid { grid-template-columns: repeat(2, 1fr); }
    }
    .kpi-card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 10px;
      padding: 16px 18px;
    }
    .kpi-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-muted);
      font-weight: 600;
    }
    .kpi-value {
      font-size: 26px;
      font-weight: 700;
      margin-top: 4px;
    }
    .notice {
      background: #064e3b;
      border: 1px solid #059669;
      color: #d1fae5;
      padding: 12px 16px;
      border-radius: 8px;
      margin-bottom: 16px;
      font-size: 14px;
    }
    .notice-warn {
      background: #78350f;
      border: 1px solid #d97706;
      color: #fef3c7;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 14px;
    }
    th, td {
      padding: 12px 14px;
      text-align: left;
      border-bottom: 1px solid var(--card-border);
    }
    th {
      color: var(--text-muted);
      font-weight: 600;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }
    tr:hover td {
      background: rgba(255, 255, 255, 0.02);
    }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 4px;
      font-size: 12px;
      font-weight: 500;
      background: var(--badge-bg);
      color: var(--badge-text);
    }
    .badge-protected {
      background: var(--protected-bg);
      color: var(--protected-text);
    }
    .badge-success { background: #064e3b; color: #a7f3d0; }
    .badge-warning { background: #78350f; color: #fde68a; }
    .badge-danger { background: #7f1d1d; color: #fecaca; }
    .grid-2 {
      display: grid;
      grid-template-columns: 2fr 1fr;
      gap: 20px;
    }
    @media (max-width: 800px) {
      .grid-2 { grid-template-columns: 1fr; }
    }
    pre {
      background: #090d16;
      border: 1px solid var(--card-border);
      padding: 14px;
      border-radius: 6px;
      overflow-x: auto;
      font-size: 13px;
      color: #38bdf8;
    }
  </style>
</head>
<body>
  <header>
    <a href="/admin" class="brand">
      <span>⚡</span> FreeFormer Admin
    </a>
    <div class="user-pill">
      <span class="status-dot"></span>
      <span>${user.email}</span>
      <span style="font-size: 11px; color: #64748b;">(${user.authMethod})</span>
    </div>
  </header>
  <main>
    ${content}
  </main>
</body>
</html>`;
}

// 1. Submissions List View
adminApp.get('/', async (c) => {
  const user = c.get('user');
  const siteId = c.req.query('siteId') || '';
  const formId = c.req.query('formId') || '';
  const filter = (c.req.query('filter') || 'all') as 'all' | 'clean' | 'spam';
  const notice = c.req.query('notice') || '';
  const limit = parseInt(c.req.query('limit') || '50', 10);
  const offset = parseInt(c.req.query('offset') || '0', 10);

  const storageEngine = (c.env.STORAGE_ENGINE || (c.env.DB ? 'd1' : 'kv')).toLowerCase();
  const activeKv = storageEngine === 'kv' ? c.env.KV : undefined;
  const activeDb = storageEngine === 'd1' ? c.env.DB : undefined;

  const [submissions, stats, facets] = await Promise.all([
    getSubmissions(activeKv, activeDb, formId, siteId, limit, offset, filter),
    getSubmissionStats(activeKv, activeDb, siteId || undefined),
    listDistinctSitesAndForms(activeKv, activeDb),
  ]);

  const sys1popActive = !!(c.env.SYS1POP || Object.keys(c.env).some((k) => k === 'SYS1POP' || k.startsWith('SYS1POP_')));
  const exportQuery = `siteId=${encodeURIComponent(siteId)}&formId=${encodeURIComponent(formId)}&filter=${encodeURIComponent(filter)}`;

  const noticeText =
    notice === 'deleted'
      ? '🗑️ Submission deleted.'
      : notice === 'released'
      ? '✅ Submission marked as clean and notification email sent.'
      : notice === 'released_no_email'
      ? '✅ Submission marked as clean (no email provider configured for this site).'
      : notice === 'marked_spam'
      ? '🛡️ Submission moved to quarantine (spam).'
      : '';

  const content = html`
    ${noticeText ? html`<div class="notice">${noticeText}</div>` : ''}

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Total Submissions${siteId ? ` (${siteId})` : ''}</div>
        <div class="kpi-value">${stats.total}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Clean Inquiries</div>
        <div class="kpi-value" style="color: var(--success);">${stats.clean}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Quarantined Spam</div>
        <div class="kpi-value" style="color: var(--danger);">${stats.spam}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Last 7 Days</div>
        <div class="kpi-value" style="color: #38bdf8;">${stats.last7Days}</div>
      </div>
    </div>

    <div class="card">
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 16px;">
        <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
          <h2 style="margin: 0; font-size: 20px;">Form Submissions</h2>
          <span class="badge">${storageEngine.toUpperCase()}</span>
          <span class="badge ${sys1popActive ? 'badge-success' : 'badge-warning'}">Sys1Pop: ${sys1popActive ? 'On' : 'Off'}</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap;">
          <button type="button" class="btn btn-secondary" onclick="triggerDigest(true)">Preview Digest</button>
          <button type="button" class="btn btn-secondary" onclick="triggerDigest(false)">Send Digest Now</button>
          <a href="/admin/export?format=csv&${exportQuery}" class="btn btn-secondary">Export CSV</a>
          <a href="/admin/export?format=json&${exportQuery}" class="btn btn-secondary">Export JSON</a>
        </div>
      </div>

      <div id="digest-result" style="display: none; margin-bottom: 16px;"></div>

      <form method="GET" action="/admin" class="filter-bar">
        <select name="siteId" onchange="this.form.submit()">
          <option value="">All Sites</option>
          ${facets.sites.map((s) => html`<option value="${s}" ${siteId === s ? 'selected' : ''}>${s}</option>`)}
          ${siteId && !facets.sites.includes(siteId) ? html`<option value="${siteId}" selected>${siteId}</option>` : ''}
        </select>
        <select name="formId" onchange="this.form.submit()">
          <option value="">All Forms</option>
          ${facets.forms.map((f) => html`<option value="${f}" ${formId === f ? 'selected' : ''}>${f}</option>`)}
          ${formId && !facets.forms.includes(formId) ? html`<option value="${formId}" selected>${formId}</option>` : ''}
        </select>
        <select name="filter" onchange="this.form.submit()">
          <option value="all" ${filter === 'all' ? 'selected' : ''}>Status: All</option>
          <option value="clean" ${filter === 'clean' ? 'selected' : ''}>Inbox (Clean)</option>
          <option value="spam" ${filter === 'spam' ? 'selected' : ''}>Quarantine (Spam)</option>
        </select>
        <button type="submit" class="btn">Filter</button>
        ${siteId || formId || filter !== 'all' ? html`<a href="/admin" class="btn btn-secondary">Clear</a>` : ''}
      </form>

      <script>
        async function triggerDigest(dryRun) {
          const siteId = new URLSearchParams(window.location.search).get('siteId') || '';
          if (!dryRun && !confirm('Send weekly digest email now' + (siteId ? ' for ' + siteId : ' for all active sites') + '?')) {
            return;
          }
          const box = document.getElementById('digest-result');
          box.style.display = 'block';
          box.innerHTML = '<div class="notice notice-warn">Running ' + (dryRun ? 'dry-run preview' : 'live per-site digest') + '...</div>';
          try {
            const params = new URLSearchParams();
            if (dryRun) params.set('dryRun', 'true');
            if (siteId) params.set('siteId', siteId);
            const res = await fetch('/admin/spam-digest?' + params.toString(), { method: 'POST' });
            const data = await res.json();
            box.innerHTML = '<div class="notice"><strong>' + (dryRun ? 'Digest Preview' : 'Digest Dispatched') + ':</strong> ' +
              data.sitesProcessed + ' site(s) evaluated, ' + data.sentCount + ' digest(s) ' + (dryRun ? 'ready' : 'sent') +
              '.<details style="margin-top:8px;"><summary style="cursor:pointer;">Details</summary><pre style="margin-top:8px;">' +
              JSON.stringify(data.results, null, 2).replace(/</g, '&lt;') + '</pre></details></div>';
          } catch (err) {
            box.innerHTML = '<div class="notice notice-warn">Failed to run digest: ' + err.message + '</div>';
          }
        }
      </script>

      ${submissions.length === 0
        ? html`<p style="color: var(--text-muted); text-align: center; padding: 40px 0;">No submissions found.</p>`
        : html`
          <table>
            <thead>
              <tr>
                <th>Date / Time</th>
                <th>Site ID</th>
                <th>Form ID</th>
                <th>Primary Info</th>
                <th>Attachments</th>
                <th>Score</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${submissions.map((sub: StoredSubmission) => {
                const date = new Date(sub.metadata?.timestamp || Date.now()).toLocaleString();
                const primaryName = sub.data?.name || sub.data?.fullName || sub.data?.contact_name || '';
                const primaryEmail = sub.data?.email || sub.data?.email_address || '';
                const primary = [primaryName, primaryEmail].filter(Boolean).join(' • ') || '(No contact info)';
                const attCount = sub.attachments?.length || 0;
                const spamInfo = sub.metadata?.spam;
                const turnstileScore = sub.metadata?.turnstileScore;

                return html`
                  <tr style="${spamInfo?.isSpam ? 'background: rgba(239, 68, 68, 0.04);' : ''}">
                    <td style="white-space: nowrap; color: var(--text-muted);">${date}</td>
                    <td><span class="badge">${sub.siteId}</span></td>
                    <td><code>${sub.formId}</code></td>
                    <td><strong>${primary}</strong></td>
                    <td>
                      ${attCount > 0
                        ? html`<span class="badge" style="background:#0369a1; color:#bae6fd;">📎 ${attCount} file${attCount > 1 ? 's' : ''}</span>`
                        : html`<span style="color:#64748b;">None</span>`}
                    </td>
                    <td>
                      ${spamInfo
                        ? html`<span class="badge ${spamInfo.isSpam ? 'badge-danger' : 'badge-success'}">${spamInfo.isSpam ? '🛡️ Spam' : '✓ Clean'} (${spamInfo.score})</span>`
                        : turnstileScore !== undefined
                        ? html`<span class="badge ${turnstileScore >= 0.7 ? 'badge-success' : turnstileScore >= 0.4 ? 'badge-warning' : 'badge-danger'}">${turnstileScore.toFixed(2)}</span>`
                        : html`<span style="color:#64748b;">-</span>`}
                    </td>
                    <td>
                      <a href="/admin/submissions/${sub.id}?siteId=${encodeURIComponent(sub.siteId)}&formId=${encodeURIComponent(sub.formId)}" class="btn" style="padding: 4px 10px; font-size: 12px;">View</a>
                    </td>
                  </tr>
                `;
              })}
            </tbody>
          </table>
          <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 16px;">
            <span style="font-size: 13px; color: var(--text-muted);">
              Showing ${submissions.length} submission(s)
            </span>
            <div style="display: flex; gap: 8px;">
              ${offset > 0
                ? html`<a href="/admin?siteId=${encodeURIComponent(siteId)}&formId=${encodeURIComponent(formId)}&filter=${filter}&offset=${Math.max(0, offset - limit)}&limit=${limit}" class="btn btn-secondary">Previous</a>`
                : ''}
              ${submissions.length === limit
                ? html`<a href="/admin?siteId=${encodeURIComponent(siteId)}&formId=${encodeURIComponent(formId)}&filter=${filter}&offset=${offset + limit}&limit=${limit}" class="btn btn-secondary">Next</a>`
                : ''}
            </div>
          </div>
        `}
    </div>
  `;

  return c.html(adminLayout('Submissions', user, content));
});

// 2. Submission Detail Inspector
adminApp.get('/submissions/:id', async (c) => {
  const user = c.get('user');
  const id = c.req.param('id');
  const siteId = c.req.query('siteId');
  const formId = c.req.query('formId');

  const storageEngine = (c.env.STORAGE_ENGINE || (c.env.DB ? 'd1' : 'kv')).toLowerCase();
  const sub = await getSubmission(
    storageEngine === 'kv' ? c.env.KV : undefined,
    storageEngine === 'd1' ? c.env.DB : undefined,
    id,
    siteId,
    formId
  );

  if (!sub) {
    return c.html(
      adminLayout(
        'Submission Not Found',
        user,
        html`
          <div class="card" style="text-align: center; padding: 40px 20px;">
            <h2 style="color: var(--danger);">Submission Not Found</h2>
            <p style="color: var(--text-muted);">Could not find a submission with ID <code>${id}</code>.</p>
            <a href="/admin" class="btn">Return to Submissions</a>
          </div>
        `
      ),
      404
    );
  }

  // Resolve protected fields for this site to highlight protected data
  const envRecord = c.env as Record<string, string | undefined>;
  const rawProtected = resolveSiteEnv(envRecord, 'PROTECTED_FIELDS', sub.siteId) ||
    resolveSiteEnv(envRecord, 'EMAIL_PROTECTED_FIELDS', sub.siteId) ||
    resolveSiteEnv(envRecord, 'SENSITIVE_FIELDS', sub.siteId) || '';
  const protectedPatterns = rawProtected.split(',').map((s) => s.trim()).filter(Boolean);

  const entries = Object.entries(sub.data || {});
  const attachments = sub.attachments || [];
  const isSpam = !!(sub.metadata?.spam?.isSpam ?? sub.metadata?.isSpam);
  const notice = c.req.query('notice') || '';
  const detailQuery = `siteId=${encodeURIComponent(sub.siteId)}&formId=${encodeURIComponent(sub.formId)}`;

  const noticeText =
    notice === 'released'
      ? '✅ Marked as clean and forwarded via site email provider.'
      : notice === 'released_no_email'
      ? '✅ Marked as clean (no email provider configured for this site).'
      : notice === 'marked_spam'
      ? '🛡️ Marked as spam and quarantined.'
      : '';

  const content = html`
    ${noticeText ? html`<div class="notice">${noticeText}</div>` : ''}
    <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 20px;">
      <div>
        <a href="/admin" style="color: var(--text-muted); text-decoration: none; font-size: 13px;">← Back to Submissions</a>
        <h1 style="margin: 4px 0 0 0; font-size: 22px;">Submission <code>${sub.id}</code></h1>
      </div>
      <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
        <span class="badge" style="font-size: 13px; padding: 6px 12px;">${sub.siteId}</span>
        ${isSpam
          ? html`
            <form method="POST" action="/admin/submissions/${sub.id}/release?${detailQuery}" style="margin: 0;">
              <button type="submit" class="btn btn-success">✓ Not Spam — Release &amp; Send</button>
            </form>
          `
          : html`
            <form method="POST" action="/admin/submissions/${sub.id}/mark-spam?${detailQuery}" style="margin: 0;">
              <button type="submit" class="btn btn-secondary">🛡️ Mark as Spam</button>
            </form>
          `}
        <form method="POST" action="/admin/submissions/${sub.id}/delete?${detailQuery}" style="margin: 0;" onsubmit="return confirm('Permanently delete this submission?');">
          <button type="submit" class="btn btn-danger">Delete</button>
        </form>
      </div>
    </div>

    <div class="grid-2">
      <!-- Left Column: Form Payload -->
      <div>
        <div class="card">
          <h3 style="margin-top: 0; font-size: 16px;">Submitted Form Data</h3>
          <table>
            <thead>
              <tr>
                <th style="width: 35%;">Field</th>
                <th>Value</th>
              </tr>
            </thead>
            <tbody>
              ${entries.map(([key, val]) => {
                const isProtected = isFieldProtected(key, protectedPatterns);
                const displayVal = typeof val === 'object' ? JSON.stringify(val, null, 2) : String(val);
                return html`
                  <tr>
                    <td>
                      <div style="font-weight: 600;">${key}</div>
                      ${isProtected
                        ? html`<span class="badge badge-protected" title="This field was stripped from notification emails for security">🔒 Protected from Email</span>`
                        : ''}
                    </td>
                    <td>
                      <div style="white-space: pre-wrap; word-break: break-word;">${displayVal}</div>
                    </td>
                  </tr>
                `;
              })}
            </tbody>
          </table>
        </div>

        ${attachments.length > 0
          ? html`
            <div class="card">
              <h3 style="margin-top: 0; font-size: 16px;">📎 Uploaded Attachments (${attachments.length})</h3>
              <div style="display: flex; flex-direction: column; gap: 12px;">
                ${attachments.map((att) => {
                  const sizeKb = (att.size / 1024).toFixed(1);
                  const isImage = att.mimeType.startsWith('image/');
                  return html`
                    <div style="background: #090d16; border: 1px solid var(--card-border); padding: 12px 16px; border-radius: 8px; display: flex; justify-content: space-between; align-items: center;">
                      <div>
                        <div style="font-weight: 600; color: var(--text);">${att.filename}</div>
                        <div style="font-size: 12px; color: var(--text-muted);">${sizeKb} KB • ${att.mimeType}</div>
                      </div>
                      <a href="/files/${att.key}" target="_blank" class="btn btn-secondary" style="font-size: 12px; padding: 6px 12px;">
                        Download
                      </a>
                    </div>
                    ${isImage
                      ? html`<div style="margin-top: -6px; padding: 0 10px;"><img src="/files/${att.key}" alt="${att.filename}" style="max-height: 140px; border-radius: 6px; border: 1px solid var(--card-border); max-width: 100%;" /></div>`
                      : ''}
                  `;
                })}
              </div>
            </div>
          `
          : ''}
      </div>

      <!-- Right Column: Metadata & Security -->
      <div>
        ${sub.metadata?.spam
          ? html`
            <div class="card" style="border-left: 4px solid ${sub.metadata.spam.isSpam ? 'var(--danger)' : 'var(--success)'};">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                <h3 style="margin: 0; font-size: 16px;">🛡️ Spam Analysis</h3>
                <span class="badge ${sub.metadata.spam.isSpam ? 'badge-danger' : 'badge-success'}" style="font-size: 12px;">
                  ${sub.metadata.spam.isSpam ? 'Quarantined (Spam)' : 'Passed (Clean)'}
                </span>
              </div>
              <p style="font-size: 13px; margin: 0 0 12px 0; color: var(--text-muted); line-height: 1.6;">
                <strong style="color: var(--text);">Score:</strong> <strong style="font-size: 16px; color: ${sub.metadata.spam.isSpam ? 'var(--danger)' : 'var(--success)'};">${sub.metadata.spam.score}/100</strong> (Threshold: ${sub.metadata.spam.threshold})<br>
                <strong style="color: var(--text);">Engine Version:</strong> <code>v${sub.metadata.spam.engineVersion}</code>
              </p>

              ${sub.metadata.spam.reasons && sub.metadata.spam.reasons.length > 0
                ? html`
                  <div style="margin-bottom: 12px;">
                    <div style="font-size: 11px; font-weight: 600; text-transform: uppercase; color: var(--text-muted); margin-bottom: 6px;">Evaluation Triggers:</div>
                    <ul style="margin: 0; padding-left: 18px; font-size: 12px; color: #fca5a5; line-height: 1.5;">
                      ${sub.metadata.spam.reasons.map((r: string) => html`<li>${r}</li>`)}
                    </ul>
                  </div>
                `
                : ''}

              <details style="font-size: 12px; margin-top: 8px;">
                <summary style="cursor: pointer; color: var(--primary); font-weight: 500;">Inspect Evaluation Metrics</summary>
                <div style="background: #090d16; border: 1px solid var(--card-border); padding: 10px; border-radius: 6px; margin-top: 8px; font-family: monospace; font-size: 11px; line-height: 1.6; color: #94a3b8;">
                  <div>Links Found: <span style="color: var(--text);">${sub.metadata.spam.metrics?.linkCount ?? 0}</span> (Density: <span style="color: var(--text);">${sub.metadata.spam.metrics?.linkDensity ?? 0}</span>)</div>
                  <div>Honeypot: <span style="color: ${sub.metadata.spam.metrics?.hasHoneypot ? 'var(--danger)' : 'var(--text)'};">${sub.metadata.spam.metrics?.hasHoneypot ? '⚠️ Yes (' + sub.metadata.spam.metrics.honeypotFieldName + ')' : 'No'}</span></div>
                  <div>Disposable Email: <span style="color: ${sub.metadata.spam.metrics?.disposableEmail ? 'var(--danger)' : 'var(--text)'};">${sub.metadata.spam.metrics?.disposableEmail ? '⚠️ Yes' : 'No'}</span></div>
                  <div>Suspicious TLD: <span style="color: ${sub.metadata.spam.metrics?.suspiciousTld ? 'var(--danger)' : 'var(--text)'};">${sub.metadata.spam.metrics?.suspiciousTld ? '⚠️ Yes' : 'No'}</span></div>
                  ${sub.metadata.spam.metrics?.turnstileElapsedSeconds !== undefined
                    ? html`<div>Elapsed Time: <span style="color: var(--text);">${sub.metadata.spam.metrics.turnstileElapsedSeconds}s</span></div>`
                    : ''}
                  ${sub.metadata.spam.metrics?.keywordMatches && sub.metadata.spam.metrics.keywordMatches.length > 0
                    ? html`<div>Matches: <span style="color: var(--danger);">${sub.metadata.spam.metrics.keywordMatches.join(', ')}</span></div>`
                    : ''}
                </div>
              </details>
            </div>
          `
          : ''}

        <div class="card">
          <h3 style="margin-top: 0; font-size: 16px;">Metadata & Verification</h3>
          <p style="font-size: 13px; line-height: 1.8; margin: 0; color: var(--text-muted);">
            <strong style="color: var(--text);">Timestamp:</strong><br>
            ${new Date(sub.metadata?.timestamp || Date.now()).toUTCString()}<br><br>
            <strong style="color: var(--text);">Client IP:</strong><br>
            <code>${sub.metadata?.ip || 'Unknown'}</code><br><br>
            <strong style="color: var(--text);">Turnstile Bot Score:</strong><br>
            ${sub.metadata?.turnstileScore !== undefined
              ? html`<span class="badge ${sub.metadata.turnstileScore >= 0.7 ? 'badge-success' : 'badge-warning'}">${sub.metadata.turnstileScore.toFixed(2)}</span>`
              : html`<span>Not available</span>`}<br><br>
            <strong style="color: var(--text);">User Agent:</strong><br>
            <span style="font-size: 12px; word-break: break-all;">${sub.metadata?.userAgent || 'Unknown'}</span>
          </p>
        </div>

        <div class="card">
          <details>
            <summary style="cursor: pointer; font-size: 14px; font-weight: 600; color: var(--primary);">
              Raw JSON Payload
            </summary>
            <pre style="margin-top: 10px;">${JSON.stringify(sub, null, 2)}</pre>
          </details>
        </div>
      </div>
    </div>
  `;

  return c.html(adminLayout(`Submission ${sub.id}`, user, content));
});

// 3. Triage Actions: Release from Spam & Send Email
adminApp.post('/submissions/:id/release', async (c) => {
  const user = c.get('user');
  const logger = createLogger(c.env as Record<string, string | undefined>);
  const id = c.req.param('id');
  const siteId = c.req.query('siteId') || '';
  const formId = c.req.query('formId') || '';

  const storageEngine = (c.env.STORAGE_ENGINE || (c.env.DB ? 'd1' : 'kv')).toLowerCase();
  const activeKv = storageEngine === 'kv' ? c.env.KV : undefined;
  const activeDb = storageEngine === 'd1' ? c.env.DB : undefined;

  const sub = await getSubmission(activeKv, activeDb, id, siteId, formId);
  if (!sub) return c.json({ success: false, error: 'Submission not found' }, 404);

  await updateSubmissionMetadata(
    sub.id,
    sub.siteId,
    sub.formId,
    (prev) => ({
      ...prev,
      isSpam: false,
      spam: prev.spam ? { ...prev.spam, isSpam: false } : prev.spam,
      manualOverride: {
        action: 'released',
        by: user.email,
        at: new Date().toISOString(),
      },
    }),
    activeKv,
    activeDb,
    logger
  );

  const envRecord = c.env as Record<string, string | undefined>;
  const rawProtected =
    resolveSiteEnv(envRecord, 'PROTECTED_FIELDS', sub.siteId) ||
    resolveSiteEnv(envRecord, 'EMAIL_PROTECTED_FIELDS', sub.siteId) ||
    resolveSiteEnv(envRecord, 'SENSITIVE_FIELDS', sub.siteId) ||
    '';
  const protectedFields = rawProtected.split(',').map((s) => s.trim()).filter(Boolean);
  const emailConfig = resolveSiteEmailConfig(envRecord, sub.siteId, protectedFields);

  let sent = false;
  if (emailConfig.provider !== 'none' && emailConfig.to && emailConfig.from) {
    const emailRes = await sendEmailNotification(
      emailConfig,
      {
        formId: sub.formId,
        siteId: sub.siteId,
        submissionId: sub.id,
        data: sub.data,
        metadata: sub.metadata,
      },
      logger
    );
    sent = !!emailRes?.success;
  }

  const accept = c.req.header('accept') || '';
  if (accept.includes('application/json') && !accept.includes('text/html')) {
    return c.json({ success: true, id: sub.id, isSpam: false, emailSent: sent });
  }
  return c.redirect(
    `/admin/submissions/${sub.id}?siteId=${encodeURIComponent(sub.siteId)}&formId=${encodeURIComponent(sub.formId)}&notice=${sent ? 'released' : 'released_no_email'}`
  );
});

// 4. Triage Action: Mark as Spam
adminApp.post('/submissions/:id/mark-spam', async (c) => {
  const user = c.get('user');
  const logger = createLogger(c.env as Record<string, string | undefined>);
  const id = c.req.param('id');
  const siteId = c.req.query('siteId') || '';
  const formId = c.req.query('formId') || '';

  const storageEngine = (c.env.STORAGE_ENGINE || (c.env.DB ? 'd1' : 'kv')).toLowerCase();
  const activeKv = storageEngine === 'kv' ? c.env.KV : undefined;
  const activeDb = storageEngine === 'd1' ? c.env.DB : undefined;

  const sub = await getSubmission(activeKv, activeDb, id, siteId, formId);
  if (!sub) return c.json({ success: false, error: 'Submission not found' }, 404);

  await updateSubmissionMetadata(
    sub.id,
    sub.siteId,
    sub.formId,
    (prev) => ({
      ...prev,
      isSpam: true,
      spam: prev.spam
        ? { ...prev.spam, isSpam: true }
        : { engineVersion: 'manual', score: 100, isSpam: true, threshold: 60, reasons: ['Manually flagged as spam'], metrics: {} },
      manualOverride: {
        action: 'marked_spam',
        by: user.email,
        at: new Date().toISOString(),
      },
    }),
    activeKv,
    activeDb,
    logger
  );

  const accept = c.req.header('accept') || '';
  if (accept.includes('application/json') && !accept.includes('text/html')) {
    return c.json({ success: true, id: sub.id, isSpam: true });
  }
  return c.redirect(
    `/admin/submissions/${sub.id}?siteId=${encodeURIComponent(sub.siteId)}&formId=${encodeURIComponent(sub.formId)}&notice=marked_spam`
  );
});

// 5. Triage Action: Delete Submission
adminApp.post('/submissions/:id/delete', async (c) => {
  const logger = createLogger(c.env as Record<string, string | undefined>);
  const id = c.req.param('id');
  const siteId = c.req.query('siteId') || '';
  const formId = c.req.query('formId') || '';

  const storageEngine = (c.env.STORAGE_ENGINE || (c.env.DB ? 'd1' : 'kv')).toLowerCase();
  const activeKv = storageEngine === 'kv' ? c.env.KV : undefined;
  const activeDb = storageEngine === 'd1' ? c.env.DB : undefined;

  const deleted = await deleteSubmission(id, siteId, formId, activeKv, activeDb, logger);
  const accept = c.req.header('accept') || '';
  if (accept.includes('application/json') && !accept.includes('text/html')) {
    return c.json({ success: deleted, id }, deleted ? 200 : 404);
  }
  return c.redirect('/admin?notice=deleted');
});

// 6. Export Submissions (CSV / JSON)
adminApp.get('/export', async (c) => {
  const format = (c.req.query('format') || 'json').toLowerCase();
  const siteId = c.req.query('siteId') || '';
  const formId = c.req.query('formId') || '';
  const filter = (c.req.query('filter') || 'all') as 'all' | 'clean' | 'spam';
  const limit = Math.min(parseInt(c.req.query('limit') || '500', 10), 1000);

  const storageEngine = (c.env.STORAGE_ENGINE || (c.env.DB ? 'd1' : 'kv')).toLowerCase();
  const submissions = await getSubmissions(
    storageEngine === 'kv' ? c.env.KV : undefined,
    storageEngine === 'd1' ? c.env.DB : undefined,
    formId,
    siteId,
    limit,
    0,
    filter
  );

  const dateTag = new Date().toISOString().slice(0, 10);
  if (format === 'csv') {
    const escapeCsv = (val: any) => {
      const s = typeof val === 'object' && val !== null ? JSON.stringify(val) : String(val ?? '');
      return `"${s.replace(/"/g, '""')}"`;
    };
    const headers = ['id', 'timestamp', 'siteId', 'formId', 'isSpam', 'spamScore', 'ip', 'data'];
    const rows = submissions.map((sub) => [
      escapeCsv(sub.id),
      escapeCsv(sub.metadata?.timestamp || ''),
      escapeCsv(sub.siteId),
      escapeCsv(sub.formId),
      escapeCsv(sub.metadata?.spam?.isSpam ?? sub.metadata?.isSpam ?? false),
      escapeCsv(sub.metadata?.spam?.score ?? sub.metadata?.spamScore ?? ''),
      escapeCsv(sub.metadata?.ip || ''),
      escapeCsv(sub.data || {}),
    ].join(','));

    return new Response([headers.join(','), ...rows].join('\n'), {
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="freeformer-submissions-${dateTag}.csv"`,
      },
    });
  }

  return new Response(JSON.stringify(submissions, null, 2), {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': `attachment; filename="freeformer-submissions-${dateTag}.json"`,
    },
  });
});

// 7. Spam Digest On-Demand Trigger / Diagnostic Endpoint (Per-Site)
adminApp.post('/spam-digest', async (c) => {
  const logger = createLogger(c.env as Record<string, string | undefined>);
  const dryRun = c.req.query('dryRun') === 'true';
  const days = parseInt(c.req.query('days') || '7', 10);
  const siteId = c.req.query('siteId') || undefined;
  const mode = (c.req.query('mode') || c.env.SPAM_DIGEST_MODE || 'comprehensive') as 'comprehensive' | 'spam_only';

  const storageEngine = (c.env.STORAGE_ENGINE || (c.env.DB ? 'd1' : 'kv')).toLowerCase();
  const storage = {
    kv: storageEngine === 'kv' ? c.env.KV : undefined,
    db: storageEngine === 'd1' ? c.env.DB : undefined,
  };

  const workerOrigin = new URL(c.req.url).origin;
  const envRecord = c.env as Record<string, string | undefined>;

  const summary = await runPerSiteWeeklyDigests(
    storage,
    envRecord,
    resolveSiteEnv,
    {
      days,
      siteId,
      mode,
      adminBaseUrl: c.env.ADMIN_BASE_URL || workerOrigin,
      dryRun,
    },
    logger
  );

  return c.json(summary);
});


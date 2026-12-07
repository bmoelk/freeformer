import { nanoid } from 'nanoid';
import { type Logger } from './logger';
import { type SpamAnalysisResult } from './spam/types';

export interface FormSubmission {
    id?: string;
    formId: string;
    siteId: string;
    data: Record<string, any>;
    attachments?: Array<{
        filename: string;
        key: string;
        size: number;
        mimeType: string;
        uploadedAt: string;
    }>;
    metadata: {
        ip: string;
        userAgent: string;
        timestamp: string;
        turnstileScore?: number;
        isSpam?: boolean;
        spamScore?: number;
        spam?: SpamAnalysisResult;
        attachments?: Array<{
            filename: string;
            key: string;
            size: number;
            mimeType: string;
            uploadedAt: string;
        }>;
        [key: string]: any;
    };
}

export interface StoredSubmission extends FormSubmission {
    id: string;
}

/**
 * Store a form submission
 * Supports multi-tenant per-site KV partitioning and D1 database storage
 */
export async function storeSubmission(
    submission: FormSubmission,
    kv?: KVNamespace,
    db?: D1Database,
    logger?: Logger
): Promise<string> {
    const submissionId = (submission as any).id || (submission as any).submissionId || nanoid();
    const site = submission.siteId;
    
    // Ensure attachments are represented in metadata for D1 storage
    const metadataWithAttachments = {
        ...submission.metadata,
        ...(submission.attachments ? { attachments: submission.attachments } : {}),
    };

    const storedSubmission: StoredSubmission = {
        id: submissionId,
        ...submission,
        metadata: metadataWithAttachments,
    };

    // Prefer D1 if available, fallback to KV
    if (db) {
        await db
            .prepare(
                `INSERT INTO submissions (id, form_id, site_id, data, metadata, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
            )
            .bind(
                submissionId,
                submission.formId,
                site,
                JSON.stringify(submission.data),
                JSON.stringify(metadataWithAttachments),
                submission.metadata.timestamp
            )
            .run();
        logger?.debug('Storage', `Persisted submission ${submissionId} to D1`);
    } else if (kv) {
        // Multi-tenant hierarchical key: submission:<siteId>:<formId>:<submissionId>
        const key = `submission:${site}:${submission.formId}:${submissionId}`;
        await kv.put(key, JSON.stringify(storedSubmission), {
            metadata: {
                formId: submission.formId,
                siteId: site,
                timestamp: submission.metadata.timestamp,
            },
        });

        // Maintain multi-tenant index for the form: index:<siteId>:<formId>
        const indexKey = `index:${site}:${submission.formId}`;
        const existingIndex = (await kv.get(indexKey, 'json')) as string[] || [];
        existingIndex.unshift(submissionId); // Add to beginning

        // Keep only last 1000 submissions in index
        const trimmedIndex = existingIndex.slice(0, 1000);
        await kv.put(indexKey, JSON.stringify(trimmedIndex));
        logger?.debug('Storage', `Persisted submission ${submissionId} to KV key: ${key}`);
    } else {
        if (logger) {
            logger.warn('Storage', 'No storage backend (KV or D1) bound. Submission processed without persistence.');
        } else {
            console.warn('⚠️ No storage backend (KV or D1) bound. Submission processed without persistence.');
        }
    }

    return submissionId;
}

/**
 * Update the metadata of an existing submission (used for asynchronous triage e.g. Sys1Pop)
 */
export async function updateSubmissionMetadata(
    submissionId: string,
    siteId: string,
    formId: string,
    metadataUpdater: (prev: Record<string, any>) => Record<string, any>,
    kv?: KVNamespace,
    db?: D1Database,
    logger?: Logger
): Promise<boolean> {
    if (db) {
        const row: any = await db.prepare('SELECT metadata FROM submissions WHERE id = ?').bind(submissionId).first();
        if (row) {
            const prevMetadata = JSON.parse(row.metadata || '{}');
            const newMetadata = metadataUpdater(prevMetadata);
            await db.prepare('UPDATE submissions SET metadata = ? WHERE id = ?')
                .bind(JSON.stringify(newMetadata), submissionId)
                .run();
            logger?.debug('Storage', `Updated submission ${submissionId} metadata in D1`);
            return true;
        }
    } else if (kv) {
        const cleanSite = siteId ? siteId.trim().toLowerCase() : '';
        const cleanForm = formId ? formId.trim() : '';
        const key = `submission:${cleanSite}:${cleanForm}:${submissionId}`;
        const existing = (await kv.get(key, 'json')) as StoredSubmission | null;
        if (existing) {
            const newMetadata = metadataUpdater(existing.metadata || {});
            existing.metadata = newMetadata as any;
            await kv.put(key, JSON.stringify(existing), {
                metadata: {
                    formId: cleanForm,
                    siteId: cleanSite,
                    timestamp: existing.metadata.timestamp,
                },
            });
            logger?.debug('Storage', `Updated submission ${submissionId} metadata in KV`);
            return true;
        }
    }
    return false;
}

/**
 * Get submissions with flexible form and site filters
 */
export async function getSubmissions(
    kv: KVNamespace | undefined,
    db: D1Database | undefined,
    formId?: string,
    siteId?: string,
    limit: number = 100,
    offset: number = 0,
    spamFilter?: 'all' | 'clean' | 'spam'
): Promise<StoredSubmission[]> {
    const filterFn = (sub: StoredSubmission) => {
        if (!spamFilter || spamFilter === 'all') return true;
        const isSpam = sub.metadata?.spam?.isSpam ?? sub.metadata?.isSpam ?? false;
        return spamFilter === 'spam' ? isSpam : !isSpam;
    };

    if (db) {
        let query = `SELECT id, form_id, site_id, data, metadata, created_at FROM submissions`;
        const conditions: string[] = [];
        const params: any[] = [];

        if (formId && formId.trim()) {
            conditions.push(`form_id = ?`);
            params.push(formId.trim());
        }
        if (siteId && siteId.trim()) {
            conditions.push(`site_id = ?`);
            params.push(siteId.trim().toLowerCase());
        }

        if (spamFilter === 'spam') {
            conditions.push(`COALESCE(json_extract(metadata, '$.spam.isSpam'), json_extract(metadata, '$.isSpam'), 0) = 1`);
        } else if (spamFilter === 'clean') {
            conditions.push(`COALESCE(json_extract(metadata, '$.spam.isSpam'), json_extract(metadata, '$.isSpam'), 0) != 1`);
        }

        if (conditions.length > 0) {
            query += ` WHERE ` + conditions.join(' AND ');
        }

        query += ` ORDER BY created_at DESC LIMIT ? OFFSET ?`;
        params.push(limit, offset);

        const result = await db.prepare(query).bind(...params).all();

        return (result.results || []).map((row: any) => {
            const metadata = JSON.parse(row.metadata || '{}');
            return {
                id: row.id,
                formId: row.form_id,
                siteId: row.site_id,
                data: JSON.parse(row.data || '{}'),
                metadata,
                attachments: metadata.attachments || [],
            };
        });
    } else if (kv) {
        const cleanSite = siteId ? siteId.trim().toLowerCase() : '';
        const cleanForm = formId ? formId.trim() : '';

        if (cleanSite && cleanForm) {
            const indexKey = `index:${cleanSite}:${cleanForm}`;
            const index = (await kv.get(indexKey, 'json')) as string[] | null;
            if (!index) return [];

            const fetchLimit = (!spamFilter || spamFilter === 'all') ? (offset + limit) : Math.min(index.length, 500);
            const submissionIds = index.slice(0, fetchLimit);
            const submissions: StoredSubmission[] = [];

            for (const id of submissionIds) {
                const key = `submission:${cleanSite}:${cleanForm}:${id}`;
                const submission = (await kv.get(key, 'json')) as StoredSubmission | null;
                if (submission) {
                    submissions.push({
                        ...submission,
                        attachments: submission.attachments || submission.metadata?.attachments || [],
                    });
                }
            }
            return submissions.filter(filterFn).slice(offset, offset + limit);
        }

        // Prefix list fallback
        const prefix = cleanSite ? `submission:${cleanSite}:` : 'submission:';
        const list = await kv.list({ prefix, limit: Math.min(limit + offset + 200, 1000) });
        const submissions: StoredSubmission[] = [];

        for (const key of list.keys) {
            if (cleanForm) {
                const parts = key.name.split(':');
                if (parts[2] !== cleanForm) continue;
            }
            const submission = (await kv.get(key.name, 'json')) as StoredSubmission | null;
            if (submission) {
                submissions.push({
                    ...submission,
                    attachments: submission.attachments || submission.metadata?.attachments || [],
                });
            }
        }

        return submissions.filter(filterFn).slice(offset, offset + limit);
    }

    return [];
}

/**
 * Get a specific submission by ID with optional site and form routing
 */
export async function getSubmission(
    kv: KVNamespace | undefined,
    db: D1Database | undefined,
    submissionId: string,
    siteId?: string,
    formId?: string
): Promise<StoredSubmission | null> {
    if (db) {
        const result = await db
            .prepare(
                `SELECT id, form_id, site_id, data, metadata, created_at
         FROM submissions
         WHERE id = ?`
            )
            .bind(submissionId)
            .first();

        if (!result) return null;

        const metadata = JSON.parse(result.metadata as string || '{}');
        return {
            id: result.id as string,
            formId: result.form_id as string,
            siteId: result.site_id as string,
            data: JSON.parse(result.data as string || '{}'),
            metadata,
            attachments: metadata.attachments || [],
        };
    } else if (kv) {
        // Fast direct path if siteId and formId are supplied
        if (siteId && formId) {
            const directKey = `submission:${siteId}:${formId}:${submissionId}`;
            const directSub = (await kv.get(directKey, 'json')) as StoredSubmission | null;
            if (directSub) {
                return {
                    ...directSub,
                    attachments: directSub.attachments || directSub.metadata?.attachments || [],
                };
            }
        }

        // Fallback scan by prefix
        const prefix = siteId ? `submission:${siteId}:` : 'submission:';
        const list = await kv.list({ prefix });
        for (const key of list.keys) {
            if (key.name.endsWith(`:${submissionId}`)) {
                const submission = (await kv.get(key.name, 'json')) as StoredSubmission;
                if (submission) {
                    return {
                        ...submission,
                        attachments: submission.attachments || submission.metadata?.attachments || [],
                    };
                }
            }
        }
    }

    return null;
}

/**
 * Delete a submission by ID from D1 or KV
 */
export async function deleteSubmission(
    submissionId: string,
    siteId?: string,
    formId?: string,
    kv?: KVNamespace,
    db?: D1Database,
    logger?: Logger
): Promise<boolean> {
    if (db) {
        const res = await db.prepare(`DELETE FROM submissions WHERE id = ?`).bind(submissionId).run();
        const deleted = (res.meta?.changes ?? 0) > 0;
        if (deleted) {
            logger?.info('Storage', `Deleted submission ${submissionId} from D1`);
        }
        return deleted;
    } else if (kv) {
        let targetKey: string | null = null;
        let resolvedSite = siteId ? siteId.trim().toLowerCase() : '';
        let resolvedForm = formId ? formId.trim() : '';

        if (resolvedSite && resolvedForm) {
            targetKey = `submission:${resolvedSite}:${resolvedForm}:${submissionId}`;
        } else {
            const prefix = resolvedSite ? `submission:${resolvedSite}:` : 'submission:';
            const list = await kv.list({ prefix });
            const matched = list.keys.find((k) => k.name.endsWith(`:${submissionId}`));
            if (matched) {
                targetKey = matched.name;
                const parts = matched.name.split(':');
                resolvedSite = parts[1] || resolvedSite;
                resolvedForm = parts[2] || resolvedForm;
            }
        }

        if (!targetKey) return false;

        await kv.delete(targetKey);
        if (resolvedSite && resolvedForm) {
            const indexKey = `index:${resolvedSite}:${resolvedForm}`;
            const existingIndex = (await kv.get(indexKey, 'json')) as string[] | null;
            if (existingIndex) {
                const updated = existingIndex.filter((id) => id !== submissionId);
                await kv.put(indexKey, JSON.stringify(updated));
            }
        }
        logger?.info('Storage', `Deleted submission ${submissionId} from KV key: ${targetKey}`);
        return true;
    }
    return false;
}

export interface SubmissionStats {
    total: number;
    clean: number;
    spam: number;
    last7Days: number;
}

/**
 * Compute aggregate submission KPI counts for the Admin UI
 */
export async function getSubmissionStats(
    kv?: KVNamespace,
    db?: D1Database,
    siteId?: string
): Promise<SubmissionStats> {
    const cutoff7d = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();

    if (db) {
        const conditions: string[] = [];
        const params: any[] = [cutoff7d];
        if (siteId && siteId.trim()) {
            conditions.push(`site_id = ?`);
            params.push(siteId.trim().toLowerCase());
        }
        const whereClause = conditions.length > 0 ? ` WHERE ${conditions.join(' AND ')}` : '';
        const query = `
            SELECT
                COUNT(*) as total,
                COALESCE(SUM(CASE WHEN COALESCE(json_extract(metadata, '$.spam.isSpam'), json_extract(metadata, '$.isSpam'), 0) = 1 THEN 1 ELSE 0 END), 0) as spam,
                COALESCE(SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END), 0) as last7Days
            FROM submissions${whereClause}
        `;
        const row = (await db.prepare(query).bind(...params).first()) as any;
        const total = Number(row?.total || 0);
        const spam = Number(row?.spam || 0);
        const last7Days = Number(row?.last7Days || 0);
        return {
            total,
            spam,
            clean: Math.max(0, total - spam),
            last7Days,
        };
    } else if (kv) {
        const all = await getSubmissions(kv, undefined, undefined, siteId, 500, 0);
        let spam = 0;
        let last7Days = 0;
        for (const sub of all) {
            const isSpam = sub.metadata?.spam?.isSpam ?? sub.metadata?.isSpam ?? false;
            if (isSpam) spam++;
            if ((sub.metadata?.timestamp || '') >= cutoff7d) last7Days++;
        }
        return {
            total: all.length,
            spam,
            clean: Math.max(0, all.length - spam),
            last7Days,
        };
    }

    return { total: 0, clean: 0, spam: 0, last7Days: 0 };
}

/**
 * List distinct site IDs and form IDs for Admin UI filter dropdowns
 */
export async function listDistinctSitesAndForms(
    kv?: KVNamespace,
    db?: D1Database
): Promise<{ sites: string[]; forms: string[] }> {
    if (db) {
        const [siteRes, formRes] = await Promise.all([
            db.prepare(`SELECT DISTINCT site_id FROM submissions ORDER BY site_id ASC`).all(),
            db.prepare(`SELECT DISTINCT form_id FROM submissions ORDER BY form_id ASC`).all(),
        ]);
        return {
            sites: (siteRes.results || []).map((r: any) => String(r.site_id)).filter(Boolean),
            forms: (formRes.results || []).map((r: any) => String(r.form_id)).filter(Boolean),
        };
    } else if (kv) {
        const list = await kv.list({ prefix: 'submission:', limit: 1000 });
        const sites = new Set<string>();
        const forms = new Set<string>();
        for (const key of list.keys) {
            const parts = key.name.split(':');
            if (parts[1]) sites.add(parts[1]);
            if (parts[2]) forms.add(parts[2]);
        }
        return {
            sites: Array.from(sites).sort(),
            forms: Array.from(forms).sort(),
        };
    }

    return { sites: [], forms: [] };
}

/**
 * List distinct site IDs that have received submissions since cutoffIso (used by per-site weekly digest)
 */
export async function listActiveSitesSince(
    kv: KVNamespace | undefined,
    db: D1Database | undefined,
    cutoffIso: string
): Promise<string[]> {
    if (db) {
        const res = await db
            .prepare(`SELECT DISTINCT site_id FROM submissions WHERE created_at >= ? ORDER BY site_id ASC`)
            .bind(cutoffIso)
            .all();
        return (res.results || []).map((r: any) => String(r.site_id).toLowerCase()).filter(Boolean);
    } else if (kv) {
        const list = await kv.list({ prefix: 'submission:', limit: 1000 });
        const sites = new Set<string>();
        for (const key of list.keys) {
            const meta = key.metadata as { siteId?: string; timestamp?: string } | undefined;
            if (meta?.timestamp && meta.timestamp < cutoffIso) continue;
            const parts = key.name.split(':');
            const site = (meta?.siteId || parts[1] || '').toLowerCase();
            if (site) sites.add(site);
        }
        return Array.from(sites).sort();
    }

    return [];
}

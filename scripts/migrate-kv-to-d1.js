#!/usr/bin/env node

/**
 * FreeFormer KV -> D1 Backfill Migration Script
 *
 * Reads all `submission:*` records from a Cloudflare KV namespace via Wrangler CLI,
 * generates idempotent SQL (`INSERT OR IGNORE INTO submissions ...`), and optionally
 * applies it to the configured D1 database.
 *
 * Usage:
 *   node scripts/migrate-kv-to-d1.js                  # Dry-run (inspect & write SQL preview)
 *   node scripts/migrate-kv-to-d1.js --apply          # Execute SQL against remote D1
 *   node scripts/migrate-kv-to-d1.js --namespace-id <KV_ID> --db-name <D1_NAME> --apply
 */

const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT_DIR = path.join(__dirname, '..');
const WRANGLER_BIN = path.join(ROOT_DIR, 'node_modules', '.bin', 'wrangler');

function parseArgs(argv) {
  const opts = {
    apply: false,
    config: path.join(ROOT_DIR, 'wrangler.overrides.toml'),
    namespaceId: '',
    dbName: '',
    outFile: '',
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--apply') opts.apply = true;
    else if (arg === '--namespace-id' && argv[i + 1]) opts.namespaceId = argv[++i];
    else if (arg === '--db-name' && argv[i + 1]) opts.dbName = argv[++i];
    else if (arg === '--config' && argv[i + 1]) opts.config = path.resolve(argv[++i]);
    else if (arg === '--out' && argv[i + 1]) opts.outFile = path.resolve(argv[++i]);
  }
  return opts;
}

function parseBindingsFromToml(tomlPath) {
  if (!fs.existsSync(tomlPath)) return {};
  const content = fs.readFileSync(tomlPath, 'utf-8');
  const kvMatch = content.match(/\[\[kv_namespaces\]\][^\[]*?id\s*=\s*"([^"]+)"/);
  const d1Match = content.match(/\[\[d1_databases\]\][^\[]*?database_name\s*=\s*"([^"]+)"/);
  return {
    namespaceId: kvMatch ? kvMatch[1] : '',
    dbName: d1Match ? d1Match[1] : '',
  };
}

function runWrangler(args, capture = true) {
  const bin = fs.existsSync(WRANGLER_BIN) ? WRANGLER_BIN : 'npx';
  const finalArgs = bin === 'npx' ? ['wrangler', ...args] : args;
  return execFileSync(bin, finalArgs, {
    cwd: ROOT_DIR,
    encoding: 'utf-8',
    stdio: capture ? ['inherit', 'pipe', 'inherit'] : 'inherit',
  });
}

function sqlEscape(val) {
  return `'${String(val ?? '').replace(/'/g, "''")}'`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const tomlBindings = parseBindingsFromToml(opts.config);
  const namespaceId = opts.namespaceId || tomlBindings.namespaceId;
  const dbName = opts.dbName || tomlBindings.dbName;

  if (!namespaceId) {
    console.error('❌ Missing KV namespace ID. Pass --namespace-id <ID> or bind [[kv_namespaces]] in wrangler.overrides.toml.');
    process.exit(1);
  }
  if (!dbName) {
    console.error('❌ Missing D1 database name. Pass --db-name <NAME> or bind [[d1_databases]] in wrangler.overrides.toml.');
    process.exit(1);
  }

  console.log(`\n🔄 FreeFormer KV -> D1 Migration`);
  console.log(`   KV Namespace: ${namespaceId}`);
  console.log(`   Target D1 DB: ${dbName}`);
  console.log(`   Mode:         ${opts.apply ? 'APPLY (remote D1 write)' : 'DRY RUN (no DB changes)'}\n`);

  console.log('1. Listing submission:* keys from remote KV...');
  const rawList = runWrangler([
    'kv', 'key', 'list',
    '--namespace-id', namespaceId,
    '--prefix', 'submission:',
    '--remote',
  ]);

  const keys = JSON.parse(rawList || '[]');
  console.log(`   Found ${keys.length} submission key(s) in KV.`);

  if (keys.length === 0) {
    console.log('✅ Nothing to migrate.');
    return;
  }

  console.log('2. Fetching submission payloads from KV...');
  const statements = [];
  let skipped = 0;

  for (let i = 0; i < keys.length; i++) {
    const keyName = keys[i].name;
    const parts = keyName.split(':');
    const fallbackSiteId = (parts[1] || 'default').toLowerCase();
    const fallbackFormId = parts[2] || 'contact';
    const fallbackId = parts[3] || '';

    process.stdout.write(`   [${i + 1}/${keys.length}] ${keyName}\n`);
    const rawValue = runWrangler([
      'kv', 'key', 'get', keyName,
      '--namespace-id', namespaceId,
      '--remote',
    ]);

    let record;
    try {
      record = JSON.parse(rawValue);
    } catch {
      console.warn(`   ⚠️ Skipping invalid JSON at key: ${keyName}`);
      skipped++;
      continue;
    }

    const id = record.id || fallbackId;
    const formId = record.formId || fallbackFormId;
    const siteId = (record.siteId || fallbackSiteId).toLowerCase();
    const data = record.data || {};
    const metadata = {
      ...(record.metadata || {}),
      ...(record.attachments && !record.metadata?.attachments ? { attachments: record.attachments } : {}),
    };
    const createdAt = metadata.timestamp || keys[i].metadata?.timestamp || new Date().toISOString();

    if (!id) {
      console.warn(`   ⚠️ Skipping record without ID at key: ${keyName}`);
      skipped++;
      continue;
    }

    statements.push(
      `INSERT OR IGNORE INTO submissions (id, form_id, site_id, data, metadata, created_at) VALUES (${sqlEscape(id)}, ${sqlEscape(formId)}, ${sqlEscape(siteId)}, ${sqlEscape(JSON.stringify(data))}, ${sqlEscape(JSON.stringify(metadata))}, ${sqlEscape(createdAt)});`
    );
  }

  const sqlPath = opts.outFile || path.join(os.tmpdir(), `freeformer-kv-backfill-${Date.now()}.sql`);
  fs.writeFileSync(sqlPath, statements.join('\n') + '\n', 'utf-8');
  console.log(`\n3. Generated ${statements.length} idempotent INSERT statement(s) (${skipped} skipped).`);
  console.log(`   SQL file: ${sqlPath}`);

  if (!opts.apply) {
    console.log('\nℹ️  Dry run complete. Re-run with --apply to import into remote D1:');
    console.log(`   node scripts/migrate-kv-to-d1.js --apply\n`);
    return;
  }

  console.log(`\n4. Executing SQL backfill against remote D1 database "${dbName}"...`);
  const executeArgs = [
    'd1', 'execute', dbName,
    '--remote',
    '--file', sqlPath,
    '-y',
  ];
  if (fs.existsSync(opts.config)) {
    executeArgs.push('-c', opts.config);
  }
  runWrangler(executeArgs, false);
  console.log('\n✅ KV -> D1 backfill complete! Existing rows were preserved via INSERT OR IGNORE.\n');
}

main();

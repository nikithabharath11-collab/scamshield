/*
 * Report storage.
 *  - In AWS: DynamoDB table (env TABLE_NAME). pk = "REPORT", sk = "<ISO time>#<id>" so the
 *    newest reports come back with one Query (no Scan) — cheap and Free-plan friendly.
 *  - Locally (no TABLE_NAME): a JSON file under .localdata/, so the dev server behaves the same.
 * We store ONLY type, city, channel, score bucket and time — never the message text.
 * Reported UPI IDs / phone numbers / SMS senders are stored only as salted HMAC-SHA256 hashes with
 * counters (pk="ID#<hash>", sk="COUNT"): total reports, per-type counters (t_<type>), a set of
 * hashed reporter IDs (distinct-reporter threshold for "Known scam"), cities and disputes.
 * Per-device report quotas live at pk="RL#<reporter hash>" (rolling 24 h window, auto-expire).
 */
const fs = require("fs");
const path = require("path");
const TTL_DAYS = 180;

// stored counter item -> public summary (no reporter hashes leave the store)
function summarize(item) {
  if (!item) return { reports: 0, lastAt: null, distinctReporters: 0, types: {}, cities: [], disputes: 0 };
  const types = {};
  for (const [k, v] of Object.entries(item)) if (k.startsWith("t_") && typeof v === "number") types[k.slice(2)] = v;
  const reporters = item.reporters ? (item.reporters instanceof Set ? item.reporters.size : (Array.isArray(item.reporters) ? item.reporters.length : 0)) : 0;
  const reports = item.reports || 0;
  // legacy counters (before reporter tracking) count each old report as its own reporter
  const legacy = Math.max(0, reports - (item.withRep || 0));
  const cities = item.cities ? [...item.cities] : [];
  return { reports, lastAt: item.lastAt || null, distinctReporters: reporters + legacy, types, cities, disputes: item.disputes || 0 };
}

function dynamoStore(tableName) {
  // AWS SDK v3 is bundled in the Lambda Node.js runtime — no dependency to package.
  const { DynamoDBClient } = require("@aws-sdk/client-dynamodb");
  const { DynamoDBDocumentClient, PutCommand, QueryCommand, UpdateCommand, GetCommand } = require("@aws-sdk/lib-dynamodb");
  const doc = DynamoDBDocumentClient.from(new DynamoDBClient({}));
  const ttl = () => Math.floor(Date.now() / 1000) + TTL_DAYS * 86400;
  return {
    async add(r) {
      await doc.send(new PutCommand({ TableName: tableName, Item: { pk: "REPORT", sk: r.createdAt + "#" + r.id, ...r, ttl: ttl() } }));
      return r;
    },
    async list(limit = 500) {
      const out = await doc.send(new QueryCommand({
        TableName: tableName, KeyConditionExpression: "pk = :p", ExpressionAttributeValues: { ":p": "REPORT" },
        ScanIndexForward: false, Limit: limit,
      }));
      return (out.Items || []).map(({ pk, sk, ttl, ...r }) => r);
    },
    async bumpId(hash, kind, meta) {
      const m = meta || {};
      const now = new Date().toISOString();
      const names = { "#r": "reports", "#k": "kind", "#l": "lastAt", "#t": "ttl" };
      const values = { ":one": 1, ":k": kind, ":now": now, ":ttl": ttl() };
      const add = ["#r :one"];
      if (m.type && /^[a-z_]{2,20}$/.test(m.type)) { names["#ty"] = "t_" + m.type; add.push("#ty :one"); }
      if (m.reporter) { names["#rp"] = "reporters"; names["#wr"] = "withRep"; values[":rp"] = new Set([m.reporter]); add.push("#rp :rp", "#wr :one"); }
      if (m.city) { names["#c"] = "cities"; values[":c"] = new Set([m.city]); add.push("#c :c"); }
      const out = await doc.send(new UpdateCommand({
        TableName: tableName, Key: { pk: "ID#" + hash, sk: "COUNT" },
        UpdateExpression: "ADD " + add.join(", ") + " SET #k = :k, #l = :now, #t = :ttl",
        ExpressionAttributeNames: names, ExpressionAttributeValues: values, ReturnValues: "ALL_NEW",
      }));
      return summarize(out.Attributes);
    },
    async getId(hash) {
      const out = await doc.send(new GetCommand({ TableName: tableName, Key: { pk: "ID#" + hash, sk: "COUNT" } }));
      return summarize(out.Item);
    },
    async addDispute(hash, kind, rec) {
      const now = new Date().toISOString();
      await doc.send(new UpdateCommand({
        TableName: tableName, Key: { pk: "ID#" + hash, sk: "COUNT" },
        UpdateExpression: "ADD #d :one SET #k = if_not_exists(#k, :k), #da = :now, #t = if_not_exists(#t, :ttl)",
        ExpressionAttributeNames: { "#d": "disputes", "#k": "kind", "#da": "disputeAt", "#t": "ttl" },
        ExpressionAttributeValues: { ":one": 1, ":k": kind, ":now": now, ":ttl": ttl() },
      }));
      await doc.send(new PutCommand({ TableName: tableName, Item: { pk: "DISPUTE", sk: now + "#" + rec.id, idHash: hash, kind, note: rec.note, status: "open", createdAt: now, ttl: ttl() } }));
      return { ok: true, createdAt: now };
    },
    // rolling-window quota; returns { ok, count, retryAt }
    async takeQuota(key, max, windowMs) {
      for (let attempt = 0; attempt < 3; attempt++) {
        const got = await doc.send(new GetCommand({ TableName: tableName, Key: { pk: "RL#" + key, sk: "Q" } }));
        const now = Date.now();
        const ts = ((got.Item && got.Item.ts) || []).filter((x) => now - x < windowMs);
        if (ts.length >= max) return { ok: false, count: ts.length, retryAt: new Date(Math.min(...ts) + windowMs).toISOString() };
        const v = (got.Item && got.Item.v) || 0;
        try {
          await doc.send(new PutCommand({
            TableName: tableName, Item: { pk: "RL#" + key, sk: "Q", ts: [...ts, now], v: v + 1, ttl: Math.floor((now + windowMs) / 1000) + 3600 },
            ConditionExpression: got.Item ? "#v = :v" : "attribute_not_exists(pk)",
            ...(got.Item ? { ExpressionAttributeNames: { "#v": "v" }, ExpressionAttributeValues: { ":v": v } } : {}),
          }));
          return { ok: true, count: ts.length + 1 };
        } catch (e) { if (!e || e.name !== "ConditionalCheckFailedException") throw e; }
      }
      return { ok: false, count: max, retryAt: null };
    },
  };
}

function fileStore(file) {
  const read = () => { try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return []; } };
  const idFile = file.replace(/\.json$/, "") + ".ids.json";
  const readIds = () => { try { return JSON.parse(fs.readFileSync(idFile, "utf8")); } catch { return {}; } };
  const writeIds = (all) => { fs.mkdirSync(path.dirname(idFile), { recursive: true }); fs.writeFileSync(idFile, JSON.stringify(all)); };
  const quota = new Map();
  return {
    async add(r) { const all = read(); all.push(r); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, JSON.stringify(all, null, 1)); return r; },
    async list() { return read().sort((a, b) => b.createdAt.localeCompare(a.createdAt)); },
    async bumpId(hash, kind, meta) {
      const m = meta || {};
      const all = readIds(); const cur = all[hash] || { reports: 0, kind };
      cur.reports = (cur.reports || 0) + 1; cur.lastAt = new Date().toISOString();
      if (m.type && /^[a-z_]{2,20}$/.test(m.type)) cur["t_" + m.type] = (cur["t_" + m.type] || 0) + 1;
      if (m.reporter) { cur.reporters = [...new Set([...(cur.reporters || []), m.reporter])]; cur.withRep = (cur.withRep || 0) + 1; }
      if (m.city) cur.cities = [...new Set([...(cur.cities || []), m.city])];
      all[hash] = cur; writeIds(all);
      return summarize(cur);
    },
    async getId(hash) { return summarize(readIds()[hash]); },
    async addDispute(hash, kind, rec) {
      const all = readIds(); const cur = all[hash] || { reports: 0, kind };
      cur.disputes = (cur.disputes || 0) + 1; cur.disputeAt = new Date().toISOString();
      cur.disputeNotes = [...(cur.disputeNotes || []), { id: rec.id, note: rec.note, at: cur.disputeAt }].slice(-20);
      all[hash] = cur; writeIds(all);
      return { ok: true, createdAt: cur.disputeAt };
    },
    async takeQuota(key, max, windowMs) {
      const now = Date.now();
      const ts = (quota.get(key) || []).filter((x) => now - x < windowMs);
      if (ts.length >= max) { quota.set(key, ts); return { ok: false, count: ts.length, retryAt: new Date(Math.min(...ts) + windowMs).toISOString() }; }
      ts.push(now); quota.set(key, ts);
      return { ok: true, count: ts.length };
    },
  };
}

function makeStore() {
  if (process.env.TABLE_NAME) return dynamoStore(process.env.TABLE_NAME);
  return fileStore(process.env.LOCAL_STORE_FILE || path.join(__dirname, "../../.localdata/reports.json"));
}
module.exports = { makeStore, summarize };

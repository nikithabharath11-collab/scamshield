/*
 * Report storage.
 *  - In AWS: DynamoDB table (env TABLE_NAME). pk = "REPORT", sk = "<ISO time>#<id>" so the
 *    newest reports come back with one Query (no Scan) — cheap and Free-plan friendly.
 *  - Locally (no TABLE_NAME): a JSON file under .localdata/, so the dev server behaves the same.
 * We store ONLY type, city, channel, score bucket and time — never the message text.
 * Reported UPI IDs / phone numbers are stored only as salted HMAC-SHA256 hashes with a counter
 * (pk="ID#<hash>", sk="COUNT"), so a user can ask "how many times was this reported?" without
 * the raw number ever being saved.
 */
const fs = require("fs");
const path = require("path");

function dynamoStore(tableName) {
  // AWS SDK v3 is bundled in the Lambda Node.js runtime — no dependency to package.
  const { DynamoDBClient } = require("@aws-sdk/client-dynamodb");
  const { DynamoDBDocumentClient, PutCommand, QueryCommand, UpdateCommand, GetCommand } = require("@aws-sdk/lib-dynamodb");
  const doc = DynamoDBDocumentClient.from(new DynamoDBClient({}));
  return {
    async add(r) {
      await doc.send(new PutCommand({ TableName: tableName, Item: { pk: "REPORT", sk: r.createdAt + "#" + r.id, ...r, ttl: Math.floor(Date.now() / 1000) + 180 * 86400 } }));
      return r;
    },
    async list(limit = 500) {
      const out = await doc.send(new QueryCommand({
        TableName: tableName, KeyConditionExpression: "pk = :p", ExpressionAttributeValues: { ":p": "REPORT" },
        ScanIndexForward: false, Limit: limit,
      }));
      return (out.Items || []).map(({ pk, sk, ttl, ...r }) => r);
    },
    async bumpId(hash, kind) {
      const now = new Date().toISOString();
      const out = await doc.send(new UpdateCommand({
        TableName: tableName, Key: { pk: "ID#" + hash, sk: "COUNT" },
        UpdateExpression: "ADD #r :one SET #k = :k, #l = :now, #t = :ttl",
        ExpressionAttributeNames: { "#r": "reports", "#k": "kind", "#l": "lastAt", "#t": "ttl" },
        ExpressionAttributeValues: { ":one": 1, ":k": kind, ":now": now, ":ttl": Math.floor(Date.now() / 1000) + 180 * 86400 },
        ReturnValues: "ALL_NEW",
      }));
      return { reports: out.Attributes.reports, lastAt: out.Attributes.lastAt };
    },
    async getId(hash) {
      const out = await doc.send(new GetCommand({ TableName: tableName, Key: { pk: "ID#" + hash, sk: "COUNT" } }));
      return out.Item ? { reports: out.Item.reports, lastAt: out.Item.lastAt } : { reports: 0, lastAt: null };
    },
    async getMeta(key) {
      const out = await doc.send(new GetCommand({ TableName: tableName, Key: { pk: "META", sk: key } }));
      return out.Item && out.Item.n ? out.Item.n : 0;
    },
    async bumpMeta(key) {
      const out = await doc.send(new UpdateCommand({
        TableName: tableName, Key: { pk: "META", sk: key },
        UpdateExpression: "ADD #n :one",
        ExpressionAttributeNames: { "#n": "n" },
        ExpressionAttributeValues: { ":one": 1 },
        ReturnValues: "ALL_NEW",
      }));
      return out.Attributes.n || 0;
    },
  };
}

function fileStore(file) {
  const read = () => { try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return []; } };
  const idFile = file.replace(/\.json$/, "") + ".ids.json";
  const metaFile = file.replace(/\.json$/, "") + ".meta.json";
  const readIds = () => { try { return JSON.parse(fs.readFileSync(idFile, "utf8")); } catch { return {}; } };
  const readMeta = () => { try { return JSON.parse(fs.readFileSync(metaFile, "utf8")); } catch { return {}; } };
  return {
    async add(r) { const all = read(); all.push(r); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, JSON.stringify(all, null, 1)); return r; },
    async list() { return read().sort((a, b) => b.createdAt.localeCompare(a.createdAt)); },
    async bumpId(hash, kind) {
      const all = readIds(); const cur = all[hash] || { reports: 0, kind };
      cur.reports += 1; cur.lastAt = new Date().toISOString(); all[hash] = cur;
      fs.mkdirSync(path.dirname(idFile), { recursive: true }); fs.writeFileSync(idFile, JSON.stringify(all));
      return { reports: cur.reports, lastAt: cur.lastAt };
    },
    async getId(hash) { const c = readIds()[hash]; return c ? { reports: c.reports, lastAt: c.lastAt } : { reports: 0, lastAt: null }; },
    async getMeta(key) { return readMeta()[key] || 0; },
    async bumpMeta(key) {
      const all = readMeta(); all[key] = (all[key] || 0) + 1;
      fs.mkdirSync(path.dirname(metaFile), { recursive: true }); fs.writeFileSync(metaFile, JSON.stringify(all));
      return all[key];
    },
  };
}

function makeStore() {
  if (process.env.TABLE_NAME) return dynamoStore(process.env.TABLE_NAME);
  return fileStore(process.env.LOCAL_STORE_FILE || path.join(__dirname, "../../.localdata/reports.json"));
}
module.exports = { makeStore };

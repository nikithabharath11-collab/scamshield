/*
 * Report storage.
 *  - In AWS: DynamoDB table (env TABLE_NAME). pk = "REPORT", sk = "<ISO time>#<id>" so the
 *    newest reports come back with one Query (no Scan) — cheap and Free-plan friendly.
 *  - Locally (no TABLE_NAME): a JSON file under .localdata/, so the dev server behaves the same.
 * We store ONLY type, city, channel, score bucket and time — never the message text or phone numbers.
 */
const fs = require("fs");
const path = require("path");

function dynamoStore(tableName) {
  // AWS SDK v3 is bundled in the Lambda Node.js runtime — no dependency to package.
  const { DynamoDBClient } = require("@aws-sdk/client-dynamodb");
  const { DynamoDBDocumentClient, PutCommand, QueryCommand } = require("@aws-sdk/lib-dynamodb");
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
  };
}

function fileStore(file) {
  const read = () => { try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return []; } };
  return {
    async add(r) { const all = read(); all.push(r); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, JSON.stringify(all, null, 1)); return r; },
    async list() { return read().sort((a, b) => b.createdAt.localeCompare(a.createdAt)); },
  };
}

function makeStore() {
  if (process.env.TABLE_NAME) return dynamoStore(process.env.TABLE_NAME);
  return fileStore(process.env.LOCAL_STORE_FILE || path.join(__dirname, "../../.localdata/reports.json"));
}
module.exports = { makeStore };

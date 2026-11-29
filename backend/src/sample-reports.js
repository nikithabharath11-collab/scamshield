/*
 * SAMPLE / DEMO DATA — NOT REAL REPORTS.
 * 40 synthetic scam reports (generated with a fixed seed) so the trends dashboard
 * is not empty on day one. Every record has sample: true and the UI labels them "Sample".
 * Real user reports are stored in DynamoDB and shown separately.
 */
(function (root) {
  const SAMPLE_REPORTS = [{"id":"sample-06","type":"kyc","city":"Hyderabad","channel":"call","createdAt":"2026-11-01T23:54:00.000Z","sample":true},
    {"id":"sample-40","type":"job","city":"Kochi","channel":"whatsapp","createdAt":"2026-11-02T17:15:00.000Z","sample":true},
    {"id":"sample-21","type":"lottery","city":"Patna","channel":"call","createdAt":"2026-11-04T09:07:00.000Z","sample":true},
    {"id":"sample-19","type":"phishing_link","city":"Mumbai","channel":"whatsapp","createdAt":"2026-11-04T10:17:00.000Z","sample":true},
    {"id":"sample-27","type":"upi","city":"Delhi","channel":"sms","createdAt":"2026-11-04T17:24:00.000Z","sample":true},
    {"id":"sample-37","type":"refund","city":"Chennai","channel":"sms","createdAt":"2026-11-05T19:12:00.000Z","sample":true},
    {"id":"sample-09","type":"parcel","city":"Mumbai","channel":"whatsapp","createdAt":"2026-11-06T01:59:00.000Z","sample":true},
    {"id":"sample-23","type":"job","city":"Delhi","channel":"sms","createdAt":"2026-11-06T06:59:00.000Z","sample":true},
    {"id":"sample-28","type":"job","city":"Delhi","channel":"link","createdAt":"2026-11-06T20:54:00.000Z","sample":true},
    {"id":"sample-03","type":"upi","city":"Kochi","channel":"sms","createdAt":"2026-11-08T05:11:00.000Z","sample":true},
    {"id":"sample-13","type":"upi","city":"Chennai","channel":"sms","createdAt":"2026-11-08T12:31:00.000Z","sample":true},
    {"id":"sample-26","type":"upi","city":"Mumbai","channel":"whatsapp","createdAt":"2026-11-09T09:24:00.000Z","sample":true},
    {"id":"sample-17","type":"upi","city":"Delhi","channel":"call","createdAt":"2026-11-10T10:34:00.000Z","sample":true},
    {"id":"sample-08","type":"job","city":"Delhi","channel":"sms","createdAt":"2026-11-11T01:31:00.000Z","sample":true},
    {"id":"sample-39","type":"lottery","city":"Delhi","channel":"call","createdAt":"2026-11-11T09:50:00.000Z","sample":true},
    {"id":"sample-10","type":"apk","city":"Bengaluru","channel":"whatsapp","createdAt":"2026-11-13T16:11:00.000Z","sample":true},
    {"id":"sample-18","type":"lottery","city":"Bengaluru","channel":"whatsapp","createdAt":"2026-11-14T00:42:00.000Z","sample":true},
    {"id":"sample-36","type":"investment","city":"Hyderabad","channel":"sms","createdAt":"2026-11-14T15:30:00.000Z","sample":true},
    {"id":"sample-32","type":"electricity","city":"Pune","channel":"sms","createdAt":"2026-11-15T03:47:00.000Z","sample":true},
    {"id":"sample-29","type":"parcel","city":"Lucknow","channel":"call","createdAt":"2026-11-15T04:52:00.000Z","sample":true},
    {"id":"sample-02","type":"lottery","city":"Guwahati","channel":"call","createdAt":"2026-11-16T06:06:00.000Z","sample":true},
    {"id":"sample-04","type":"investment","city":"Bengaluru","channel":"sms","createdAt":"2026-11-16T20:44:00.000Z","sample":true},
    {"id":"sample-35","type":"electricity","city":"Lucknow","channel":"whatsapp","createdAt":"2026-11-17T14:20:00.000Z","sample":true},
    {"id":"sample-22","type":"kyc","city":"Delhi","channel":"whatsapp","createdAt":"2026-11-18T08:15:00.000Z","sample":true},
    {"id":"sample-07","type":"digital_arrest","city":"Pune","channel":"sms","createdAt":"2026-11-19T08:22:00.000Z","sample":true},
    {"id":"sample-30","type":"upi","city":"Guwahati","channel":"sms","createdAt":"2026-11-19T16:53:00.000Z","sample":true},
    {"id":"sample-11","type":"electricity","city":"Guwahati","channel":"call","createdAt":"2026-11-20T09:26:00.000Z","sample":true},
    {"id":"sample-20","type":"upi","city":"Hyderabad","channel":"whatsapp","createdAt":"2026-11-21T22:01:00.000Z","sample":true},
    {"id":"sample-01","type":"lottery","city":"Bengaluru","channel":"sms","createdAt":"2026-11-22T06:22:00.000Z","sample":true},
    {"id":"sample-33","type":"upi","city":"Hyderabad","channel":"whatsapp","createdAt":"2026-11-22T09:57:00.000Z","sample":true},
    {"id":"sample-16","type":"loan","city":"Lucknow","channel":"whatsapp","createdAt":"2026-11-22T13:49:00.000Z","sample":true},
    {"id":"sample-24","type":"lottery","city":"Kolkata","channel":"sms","createdAt":"2026-11-23T03:21:00.000Z","sample":true},
    {"id":"sample-14","type":"upi","city":"Guwahati","channel":"link","createdAt":"2026-11-23T06:39:00.000Z","sample":true},
    {"id":"sample-12","type":"investment","city":"Hyderabad","channel":"sms","createdAt":"2026-11-24T02:01:00.000Z","sample":true},
    {"id":"sample-05","type":"kyc","city":"Pune","channel":"whatsapp","createdAt":"2026-11-26T11:28:00.000Z","sample":true},
    {"id":"sample-15","type":"upi","city":"Mumbai","channel":"sms","createdAt":"2026-11-27T11:58:00.000Z","sample":true},
    {"id":"sample-34","type":"job","city":"Mumbai","channel":"sms","createdAt":"2026-11-28T11:27:00.000Z","sample":true},
    {"id":"sample-38","type":"digital_arrest","city":"Mumbai","channel":"call","createdAt":"2026-11-28T12:02:00.000Z","sample":true},
    {"id":"sample-25","type":"electricity","city":"Delhi","channel":"whatsapp","createdAt":"2026-11-28T17:35:00.000Z","sample":true},
    {"id":"sample-31","type":"apk","city":"Kolkata","channel":"sms","createdAt":"2026-11-29T03:22:00.000Z","sample":true}];
  const CITY_COORDS = {"Bengaluru":{"lat":12.97,"lon":77.59},"Hyderabad":{"lat":17.39,"lon":78.49},"Delhi":{"lat":28.61,"lon":77.21},"Mumbai":{"lat":19.08,"lon":72.88},"Pune":{"lat":18.52,"lon":73.86},"Chennai":{"lat":13.08,"lon":80.27},"Kolkata":{"lat":22.57,"lon":88.36},"Jaipur":{"lat":26.91,"lon":75.79},"Lucknow":{"lat":26.85,"lon":80.95},"Patna":{"lat":25.59,"lon":85.14},"Ahmedabad":{"lat":23.02,"lon":72.57},"Kochi":{"lat":9.93,"lon":76.27},"Indore":{"lat":22.72,"lon":75.86},"Bhubaneswar":{"lat":20.3,"lon":85.82},"Guwahati":{"lat":26.14,"lon":91.74}};
  const api = { SAMPLE_REPORTS, CITY_COORDS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else Object.assign(root, api);
})(typeof window !== "undefined" ? window : globalThis);

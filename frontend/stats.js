/* Aggregates scam reports into dashboard stats. Shared by Lambda and the browser (offline mode). */
(function (root) {
  function computeStats(reports, now) {
    const t = now ? new Date(now) : new Date();
    const byCity = {}, byType = {}, byChannel = {};
    const days = [];
    for (let i = 13; i >= 0; i--) days.push(new Date(t.getTime() - i * 86400000).toISOString().slice(0, 10));
    const daily = Object.fromEntries(days.map((d) => [d, 0]));
    let real = 0, sample = 0;
    for (const r of reports) {
      r.sample ? sample++ : real++;
      const c = (byCity[r.city] = byCity[r.city] || { city: r.city, count: 0, real: 0, sample: 0, types: {} });
      c.count++; r.sample ? c.sample++ : c.real++;
      c.types[r.type] = (c.types[r.type] || 0) + 1;
      byType[r.type] = (byType[r.type] || 0) + 1;
      byChannel[r.channel || "other"] = (byChannel[r.channel || "other"] || 0) + 1;
      const d = String(r.createdAt || "").slice(0, 10);
      if (d in daily) daily[d]++;
    }
    const cities = Object.values(byCity).map((c) => {
      const top = Object.entries(c.types).sort((a, b) => b[1] - a[1])[0];
      return { city: c.city, count: c.count, real: c.real, sample: c.sample, topType: top ? top[0] : null };
    }).sort((a, b) => b.count - a.count);
    const recent = [...reports].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt))).slice(0, 8)
      .map(({ id, type, city, channel, createdAt, sample }) => ({ id, type, city, channel, createdAt, sample: !!sample }));
    return {
      total: reports.length, real, sample,
      byCity: cities,
      byType: Object.entries(byType).map(([type, count]) => ({ type, count })).sort((a, b) => b.count - a.count),
      byChannel,
      daily: days.map((d) => ({ date: d, count: daily[d] })),
      recent,
    };
  }
  if (typeof module !== "undefined" && module.exports) module.exports = { computeStats };
  else root.computeStats = computeStats;
})(typeof window !== "undefined" ? window : globalThis);

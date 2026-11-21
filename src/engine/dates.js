// Calendar dates as ISO strings (YYYY-MM-DD), computed in UTC so time zones never move a date.

const DAY = 86400000;

export function toDate(iso) {
  const [y, m, d] = String(iso).slice(0, 10).split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, d));
}

export const iso = (date) => date.toISOString().slice(0, 10);
export const todayIso = (now = new Date()) => iso(now);
export const addDays = (isoDate, n) => iso(new Date(toDate(isoDate).getTime() + n * DAY));
export const daysBetween = (a, b) => Math.round((toDate(b) - toDate(a)) / DAY);

/** R5: m calendar months back, clamped to the month's last day (2026-08-31 - 6 months = 2026-02-28). */
export function minusMonths(isoDate, m) {
  const d = toDate(isoDate);
  let y = d.getUTCFullYear();
  let mo = d.getUTCMonth() + 1 - m;
  while (mo <= 0) {
    mo += 12;
    y -= 1;
  }
  const last = new Date(Date.UTC(y, mo, 0)).getUTCDate();
  return iso(new Date(Date.UTC(y, mo - 1, Math.min(d.getUTCDate(), last))));
}

/** Python's round() (half to even), so generated release dates match the oracle exactly. */
export function roundHalfEven(x) {
  const f = Math.floor(x);
  const diff = x - f;
  if (Math.abs(diff - 0.5) < 1e-9) return f % 2 === 0 ? f : f + 1;
  return Math.round(x);
}

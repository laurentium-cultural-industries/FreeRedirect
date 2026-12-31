// Pure-JS 5-field cron expression parser (minute hour dom month dow) & next-run calculator.
// Zero external dependencies.

const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
const DOWS = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 };

function parseField(raw, min, max, names = null, isDow = false) {
  const values = new Set();
  for (const part of String(raw || "*").split(",")) {
    const seg = part.trim().toLowerCase();
    if (!seg) throw new Error(`Empty cron segment in "${raw}"`);
    const [rangePart, stepStr] = seg.split("/");
    const step = stepStr !== undefined ? Number(stepStr) : 1;
    if (!Number.isInteger(step) || step <= 0) throw new Error(`Invalid cron step "${stepStr}"`);

    const toNum = (tok) => {
      if (names && Object.prototype.hasOwnProperty.call(names, tok)) return names[tok];
      const n = Number(tok);
      if (!Number.isInteger(n)) throw new Error(`Invalid cron token "${tok}"`);
      if (isDow && n === 7) return 0;
      return n;
    };

    let lo = min;
    let hi = max;
    if (rangePart === "*") {
      // keep [min, max]
    } else if (rangePart.includes("-")) {
      const [a, b] = rangePart.split("-");
      lo = toNum(a);
      hi = toNum(b);
    } else {
      lo = toNum(rangePart);
      hi = stepStr !== undefined ? max : lo;
    }
    if (lo < min || hi > max || lo > hi) throw new Error(`Cron range out of bounds: "${seg}" (${min}..${max})`);
    for (let v = lo; v <= hi; v += step) values.add(v);
  }
  return values;
}

export function parseCron(expr) {
  const trimmed = String(expr || "").trim();
  const aliasMap = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@hourly": "0 * * * *",
  };
  const resolved = aliasMap[trimmed.toLowerCase()] || trimmed;
  const fields = resolved.split(/\s+/);
  if (fields.length !== 5) {
    throw new Error(`Expected 5-field cron expression ("min hour dom month dow"), got ${fields.length} field(s).`);
  }
  return {
    expression: resolved,
    minutes: parseField(fields[0], 0, 59),
    hours: parseField(fields[1], 0, 23),
    doms: parseField(fields[2], 1, 31),
    months: parseField(fields[3], 1, 12, MONTHS),
    dows: parseField(fields[4], 0, 6, DOWS, true),
    domWild: fields[2] === "*",
    dowWild: fields[4] === "*",
  };
}

export function nextCronDate(exprOrParsed, fromDate = new Date()) {
  const spec = typeof exprOrParsed === "string" ? parseCron(exprOrParsed) : exprOrParsed;
  const d = new Date(fromDate instanceof Date ? fromDate.getTime() : fromDate);
  d.setSeconds(0, 0);
  d.setMinutes(d.getMinutes() + 1);

  const maxIter = 366 * 24 * 60 * 4; // up to 4 years
  for (let i = 0; i < maxIter; i++) {
    if (!spec.months.has(d.getMonth() + 1)) {
      d.setMonth(d.getMonth() + 1, 1);
      d.setHours(0, 0, 0, 0);
      continue;
    }
    const domMatch = spec.doms.has(d.getDate());
    const dowMatch = spec.dows.has(d.getDay());
    const dayOk = (spec.domWild && spec.dowWild)
      ? true
      : spec.domWild ? dowMatch
      : spec.dowWild ? domMatch
      : (domMatch || dowMatch);
    if (!dayOk) {
      d.setDate(d.getDate() + 1);
      d.setHours(0, 0, 0, 0);
      continue;
    }
    if (!spec.hours.has(d.getHours())) {
      d.setHours(d.getHours() + 1, 0, 0, 0);
      continue;
    }
    if (!spec.minutes.has(d.getMinutes())) {
      d.setMinutes(d.getMinutes() + 1);
      continue;
    }
    return d;
  }
  throw new Error(`No matching cron run time found within 4 years for "${spec.expression}".`);
}

export function describeCron(expr) {
  try {
    const next = nextCronDate(expr);
    return `Valid · next run: ${next.toISOString()}`;
  } catch (e) {
    return `Invalid: ${e.message}`;
  }
}

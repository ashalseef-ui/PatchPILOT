import type { MaintenanceWindow } from './types/index.ts';

const WEEKDAYS = [
  'Sunday',
  'Monday',
  'Tuesday',
  'Wednesday',
  'Thursday',
  'Friday',
  'Saturday',
] as const;

interface MaintenanceWindowEligibilityResult {
  valid: boolean;
  reason?: string;
  inActiveSlot: boolean;
  resolvedTimeZone: string;
  localDate: string;
  localWeekday: string;
  localTime: string;
  slotNotice?: string;
}

export function isValidIanaTimeZone(tz: string | undefined): boolean {
  const candidate = (tz || '').trim();
  if (!candidate) return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: candidate });
    return true;
  } catch {
    return false;
  }
}

function resolveTimeZone(tz: string | undefined): { timeZone: string; fellBackToUtc: boolean } {
  const candidate = (tz || 'UTC').trim() || 'UTC';
  if (isValidIanaTimeZone(candidate)) {
    return { timeZone: candidate, fellBackToUtc: false };
  }
  return { timeZone: 'UTC', fellBackToUtc: true };
}

function parseHhMm(value: string | undefined): number | null {
  if (!value) return null;
  const m = /^(\d{1,2}):(\d{2})$/.exec(value.trim());
  if (!m) return null;
  const hh = Number(m[1]);
  const mm = Number(m[2]);
  if (!Number.isInteger(hh) || !Number.isInteger(mm) || hh < 0 || hh > 23 || mm < 0 || mm > 59) {
    return null;
  }
  return hh * 60 + mm;
}

function previousCalendarDate(isoDate: string): string {
  const parts = isoDate.split('-').map(Number);
  if (parts.length !== 3 || parts.some((n) => !Number.isFinite(n))) return isoDate;
  const [y, m, d] = parts;
  return new Date(Date.UTC(y, m - 1, d - 1)).toISOString().slice(0, 10);
}

function getZonedClockParts(
  date: Date,
  requestedTimeZone: string | undefined
): {
  resolvedTimeZone: string;
  fellBackToUtc: boolean;
  localDate: string;
  localWeekday: string;
  weekdayIndex: number;
  minutesOfDay: number;
  localTime: string;
} {
  const { timeZone, fellBackToUtc } = resolveTimeZone(requestedTimeZone);
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    weekday: 'long',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  });
  const parts = fmt.formatToParts(date);
  const lookup = (type: Intl.DateTimeFormatPartTypes) =>
    parts.find((p) => p.type === type)?.value ?? '';

  const year = lookup('year').padStart(4, '0');
  const month = lookup('month').padStart(2, '0');
  const day = lookup('day').padStart(2, '0');
  const rawHour = Number(lookup('hour')) % 24;
  const rawMinute = Number(lookup('minute')) % 60;
  const localWeekday = lookup('weekday') || WEEKDAYS[date.getUTCDay()];
  const weekdayIndex = Math.max(
    0,
    WEEKDAYS.findIndex((w) => w.toLowerCase() === localWeekday.toLowerCase())
  );
  const hh = String(rawHour).padStart(2, '0');
  const mm = String(rawMinute).padStart(2, '0');

  return {
    resolvedTimeZone: timeZone,
    fellBackToUtc,
    localDate: `${year}-${month}-${day}`,
    localWeekday: WEEKDAYS[weekdayIndex],
    weekdayIndex,
    minutesOfDay: rawHour * 60 + rawMinute,
    localTime: `${hh}:${mm}`,
  };
}

const WEEKDAY_INDEX_BY_TOKEN: Record<string, number> = {
  sun: 0,
  sunday: 0,
  mon: 1,
  monday: 1,
  tue: 2,
  tuesday: 2,
  wed: 3,
  wednesday: 3,
  thu: 4,
  thursday: 4,
  fri: 5,
  friday: 5,
  sat: 6,
  saturday: 6,
};

function doesWeekdayMatchRule(weekday: string, rule: string | undefined): boolean {
  const normalizedRule = (rule || '').trim().toLowerCase();
  if (!normalizedRule || normalizedRule === 'daily' || normalizedRule === 'every day' || normalizedRule === 'all') {
    return true;
  }
  if (normalizedRule === 'weekdays' || normalizedRule === 'mon-fri') {
    return ['monday', 'tuesday', 'wednesday', 'thursday', 'friday'].includes(weekday.toLowerCase());
  }
  if (normalizedRule === 'weekends' || normalizedRule === 'sat-sun') {
    return ['saturday', 'sunday'].includes(weekday.toLowerCase());
  }
  const targetIdx = WEEKDAY_INDEX_BY_TOKEN[weekday.toLowerCase()];
  const tokens = normalizedRule
    .split(/[,/;&|]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const targetLower = weekday.toLowerCase();
  const targetShort = targetLower.slice(0, 3);
  return tokens.some((tok) => {
    if (tok === targetLower || tok === targetShort) return true;
    const rangeParts = tok.split(/\s*-\s*/);
    if (rangeParts.length === 2 && targetIdx !== undefined) {
      const startIdx = WEEKDAY_INDEX_BY_TOKEN[rangeParts[0]];
      const endIdx = WEEKDAY_INDEX_BY_TOKEN[rangeParts[1]];
      if (startIdx !== undefined && endIdx !== undefined) {
        return startIdx <= endIdx
          ? targetIdx >= startIdx && targetIdx <= endIdx
          : targetIdx >= startIdx || targetIdx <= endIdx;
      }
    }
    return false;
  });
}

export function validateMaintenanceWindowEligibility(
  mw: MaintenanceWindow | null | undefined,
  outsideWindowOverride: boolean,
  referenceIsoDate?: string,
  options?: { checkTimeWindow?: boolean }
): MaintenanceWindowEligibilityResult {
  const refDate = referenceIsoDate ? new Date(referenceIsoDate) : new Date();
  const validRefDate = Number.isNaN(refDate.getTime()) ? new Date() : refDate;
  const clock = getZonedClockParts(validRefDate, mw?.timezone);

  if (outsideWindowOverride || !mw) {
    return {
      valid: true,
      inActiveSlot: true,
      resolvedTimeZone: clock.resolvedTimeZone,
      localDate: clock.localDate,
      localWeekday: clock.localWeekday,
      localTime: clock.localTime,
    };
  }

  if (!mw.active) {
    return {
      valid: false,
      inActiveSlot: false,
      resolvedTimeZone: clock.resolvedTimeZone,
      localDate: clock.localDate,
      localWeekday: clock.localWeekday,
      localTime: clock.localTime,
      reason: `Maintenance window "${mw.name}" is inactive/paused. Activate the window or use an Administrator outside-window override.`,
    };
  }

  const prevWeekday = WEEKDAYS[(clock.weekdayIndex + 6) % 7];
  const prevDate = previousCalendarDate(clock.localDate);

  if (mw.blackoutDates.includes(clock.localDate)) {
    return {
      valid: false,
      inActiveSlot: false,
      resolvedTimeZone: clock.resolvedTimeZone,
      localDate: clock.localDate,
      localWeekday: clock.localWeekday,
      localTime: clock.localTime,
      reason: `Deployment blocked: ${clock.localDate} (${clock.resolvedTimeZone}) is a configured blackout date on maintenance window "${mw.name}".`,
    };
  }

  const startMin = parseHhMm(mw.startTime);
  const endMin = parseHhMm(mw.endTime);

  let inActiveSlot = true;
  if (startMin !== null && endMin !== null) {
    if (endMin < startMin) {
      // Overnight schedule (e.g. Saturday 22:00 - 04:00)
      if (clock.minutesOfDay >= startMin) {
        inActiveSlot = doesWeekdayMatchRule(clock.localWeekday, mw.dayOfWeek);
      } else if (clock.minutesOfDay < endMin) {
        inActiveSlot =
          doesWeekdayMatchRule(prevWeekday, mw.dayOfWeek) && !mw.blackoutDates.includes(prevDate);
      } else {
        inActiveSlot = false;
      }
    } else if (endMin === startMin) {
      inActiveSlot = doesWeekdayMatchRule(clock.localWeekday, mw.dayOfWeek);
    } else {
      inActiveSlot =
        doesWeekdayMatchRule(clock.localWeekday, mw.dayOfWeek) &&
        clock.minutesOfDay >= startMin &&
        clock.minutesOfDay < endMin;
    }
  } else {
    inActiveSlot = doesWeekdayMatchRule(clock.localWeekday, mw.dayOfWeek);
  }

  const scheduleDesc = `${mw.dayOfWeek} ${mw.startTime}–${mw.endTime} ${clock.resolvedTimeZone}`;
  const tzNotice = clock.fellBackToUtc
    ? `Unrecognized timezone "${mw.timezone}" defaulted to UTC.`
    : undefined;
  const slotNotice = inActiveSlot
    ? tzNotice
    : `${tzNotice ? `${tzNotice} ` : ''}Currently outside "${mw.name}" schedule (${scheduleDesc}; current window time is ${clock.localWeekday} ${clock.localDate} ${clock.localTime}). Execution will be blocked until inside the window unless Administrator emergency override is used.`;

  const checkTimeWindow = options?.checkTimeWindow ?? true;
  if (checkTimeWindow && !inActiveSlot) {
    return {
      valid: false,
      inActiveSlot: false,
      resolvedTimeZone: clock.resolvedTimeZone,
      localDate: clock.localDate,
      localWeekday: clock.localWeekday,
      localTime: clock.localTime,
      slotNotice,
      reason: `Deployment blocked outside maintenance window "${mw.name}" (${scheduleDesc}; current window time is ${clock.localWeekday} ${clock.localDate} ${clock.localTime}). Wait for the window or use an Administrator outside-window override.`,
    };
  }

  return {
    valid: true,
    inActiveSlot,
    resolvedTimeZone: clock.resolvedTimeZone,
    localDate: clock.localDate,
    localWeekday: clock.localWeekday,
    localTime: clock.localTime,
    slotNotice,
  };
}

import { Pipe, PipeTransform } from '@angular/core';

/** Shows "N/A" for values the backend does not provide, instead of inventing one. */
export function na(value: unknown, suffix = ''): string {
  if (value === null || value === undefined || value === '') return 'N/A';
  if (typeof value === 'number') return `${value.toLocaleString('en-US')}${suffix}`;
  return `${String(value)}${suffix}`;
}

@Pipe({ name: 'na' })
export class NaPipe implements PipeTransform {
  transform(value: unknown, suffix = ''): string {
    return na(value, suffix);
  }
}

/** 3725 -> "1 h 2 min"; null -> "N/A". */
export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return 'N/A';
  const s = Math.floor(seconds);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86_400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86_400)} d ${Math.floor((s % 86_400) / 3600)} h`;
}

@Pipe({ name: 'duration' })
export class DurationPipe implements PipeTransform {
  transform(seconds: number | null | undefined): string {
    return duration(seconds);
  }
}

/** First characters of a 64-character identifier. */
@Pipe({ name: 'shortId' })
export class ShortIdPipe implements PipeTransform {
  transform(value: string | null | undefined, length = 12): string {
    return value ? `${value.slice(0, length)}…` : 'N/A';
  }
}

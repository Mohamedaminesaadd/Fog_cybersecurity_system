import { Pipe, PipeTransform } from '@angular/core';

/** "12 s ago", "3 min ago", "2 h ago"; "never" for no date. Pass the current time so the text refreshes. */
export function ago(value: Date | null | undefined, now: Date): string {
  if (!value) return 'never';
  const seconds = Math.max(0, Math.round((now.getTime() - value.getTime()) / 1000));
  if (seconds < 60) return `${seconds} s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 172_800) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86_400)} days ago`;
}

@Pipe({ name: 'ago' })
export class AgoPipe implements PipeTransform {
  transform(value: Date | null | undefined, now: Date): string {
    return ago(value, now);
  }
}

import { ChangeDetectionStrategy, Component, input } from '@angular/core';

import { Severity } from '../../core/models/alert.model';

@Component({
  selector: 'app-severity-badge',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<span [class]="'severity severity-' + (severity() ?? 'none')">{{ severity() ?? 'N/A' }}</span>`,
  styleUrl: './badges.scss',
})
export class SeverityBadgeComponent {
  readonly severity = input<Severity | null>(null);
}
